//! Browser sessions (server-side rows), cookies and CSRF checks (design §4.3).

use std::fmt;

use axum::extract::{FromRequestParts, OptionalFromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{IntoResponse, Redirect, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;

use super::AppState;
use super::client_ip::ClientIp;
use super::error::{AppError, Code};
use crate::config::SessionConfig;
use crate::storage::now_ms;
use crate::users::{self, User};

pub const SESSION_COOKIE: &str = "__Host-ikepass-session";
pub const FLOW_COOKIE: &str = "__Host-ikepass-flow";
/// A step-up login allows issuance (or approval) for this long.
pub const FRESH_WINDOW_MS: i64 = 10 * 60 * 1000;
pub const FLOW_TTL_SECS: i64 = 600;
const TOUCH_AFTER_MS: i64 = 60 * 1000;

pub const PURPOSE_ISSUE: &str = "issue";
/// Step-up before approving a device (design §2.5).
pub const PURPOSE_APPROVE: &str = "approve";

/// 32 random bytes, base64url.
pub fn random_token() -> Result<String, AppError> {
    let mut b = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(b.as_mut()).map_err(AppError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(b.as_ref()))
}

pub fn sha256(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

pub fn get_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// `__Host-` cookies: Secure, Path=/, no Domain (design §4.3).
pub fn set_cookie(name: &str, value: &str, max_age_secs: i64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age_secs}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("invalid=; Max-Age=0"))
}

pub fn clear_cookie(name: &str) -> HeaderValue {
    set_cookie(name, "", 0)
}

#[derive(Clone, sqlx::FromRow)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub csrf_token: String,
    pub is_admin: bool,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: String,
    pub fresh_purpose: Option<String>,
    pub fresh_until: Option<i64>,
    pub last_seen_at: i64,
    pub expires_at: i64,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("user_id", &self.user_id)
            .field("csrf_token", &"[REDACTED]")
            .field("is_admin", &self.is_admin)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl Session {
    pub fn is_fresh_for(&self, purpose: &str, now: i64) -> bool {
        self.fresh_purpose.as_deref() == Some(purpose) && self.fresh_until.is_some_and(|t| t > now)
    }

    pub fn amr_list(&self) -> Vec<String> {
        serde_json::from_str(&self.amr).unwrap_or_default()
    }
}

pub struct NewSession<'a> {
    pub user_id: Uuid,
    pub is_admin: bool,
    pub auth_time: Option<i64>,
    pub acr: Option<&'a str>,
    pub amr: &'a [String],
    pub fresh_purpose: Option<&'a str>,
    pub ip: Option<String>,
    pub user_agent: Option<&'a str>,
}

/// Absolute lifetime for a new session: admins get the shorter `[session] admin_absolute_secs` (S-6).
pub fn absolute_ms(cfg: &SessionConfig, is_admin: bool) -> i64 {
    let secs = if is_admin {
        cfg.admin_absolute_secs
    } else {
        cfg.absolute_secs
    };
    i64::from(secs) * 1000
}

/// Inserts a session and returns its id and the cookie token (only the hash is stored).
pub async fn create(
    conn: &mut SqliteConnection,
    s: &NewSession<'_>,
    absolute_ms: i64,
) -> Result<(Uuid, String), AppError> {
    let now = now_ms();
    let id = Uuid::now_v7();
    let token = random_token()?;
    let csrf = random_token()?;
    let ua: Option<String> = s.user_agent.map(|u| u.chars().take(256).collect());
    sqlx::query(
        "INSERT INTO web_sessions (id, token_sha256, user_id, csrf_token, is_admin, auth_time, acr, amr, \
         fresh_purpose, fresh_until, ip, user_agent, created_at, last_seen_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?13, ?14)",
    )
    .bind(id)
    .bind(sha256(&token).as_slice())
    .bind(s.user_id)
    .bind(&csrf)
    .bind(s.is_admin)
    .bind(s.auth_time)
    .bind(s.acr)
    .bind(serde_json::to_string(s.amr).unwrap_or_else(|_| "[]".into()))
    .bind(s.fresh_purpose)
    .bind(s.fresh_purpose.map(|_| now + FRESH_WINDOW_MS))
    .bind(&s.ip)
    .bind(ua)
    .bind(now)
    .bind(now + absolute_ms)
    .execute(&mut *conn)
    .await?;
    Ok((id, token))
}

pub async fn delete_by_token(conn: &mut SqliteConnection, token: &str) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM web_sessions WHERE token_sha256 = ?1")
        .bind(sha256(token).as_slice())
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// A signed-in request: the session row and its user.
#[derive(Debug, Clone)]
pub struct Authed {
    pub session: Session,
    pub user: User,
    pub ip: Option<String>,
}

async fn load(state: &AppState, parts: &Parts) -> Result<Option<Authed>, AppError> {
    let Some(token) = get_cookie(&parts.headers, SESSION_COOKIE) else {
        return Ok(None);
    };
    let now = now_ms();
    let mut conn = state.pool.acquire().await?;
    let session: Option<Session> = sqlx::query_as(
        "SELECT id, user_id, csrf_token, is_admin, auth_time, acr, amr, fresh_purpose, fresh_until, \
         last_seen_at, expires_at FROM web_sessions WHERE token_sha256 = ?1",
    )
    .bind(sha256(token).as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    let Some(session) = session else {
        return Ok(None);
    };
    let idle_ms = i64::from(state.config.session.idle_secs) * 1000;
    if session.expires_at <= now || session.last_seen_at + idle_ms <= now {
        sqlx::query("DELETE FROM web_sessions WHERE id = ?1")
            .bind(session.id)
            .execute(&mut *conn)
            .await?;
        return Ok(None);
    }
    if now - session.last_seen_at > TOUCH_AFTER_MS {
        sqlx::query("UPDATE web_sessions SET last_seen_at = ?2 WHERE id = ?1")
            .bind(session.id)
            .bind(now)
            .execute(&mut *conn)
            .await?;
    }
    let Some(user) = users::get(&mut conn, session.user_id).await? else {
        return Ok(None);
    };
    let ip = parts.extensions.get::<ClientIp>().map(|c| c.0.to_string());
    Ok(Some(Authed { session, user, ip }))
}

/// Path-only `next` for sign-in redirects.
fn login_redirect(parts: &Parts) -> Response {
    let next = parts.uri.path();
    let target = if safe_return_path(next) {
        format!(
            "/login?next={}",
            url::form_urlencoded::byte_serialize(next.as_bytes()).collect::<String>()
        )
    } else {
        "/login".to_owned()
    };
    Redirect::to(&target).into_response()
}

impl FromRequestParts<AppState> for Authed {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        match load(state, parts).await {
            Ok(Some(a)) => Ok(a),
            // Browsers navigating to a page are sent to sign in; anything else gets 401.
            Ok(None) if parts.method == Method::GET && !parts.uri.path().starts_with("/p/") => {
                Err(login_redirect(parts))
            }
            Ok(None) => Err(AppError::new(Code::AuthRequired)
                .with_action("/login")
                .into_response()),
            Err(e) => Err(e.into_response()),
        }
    }
}

impl OptionalFromRequestParts<AppState> for Authed {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Option<Self>, Response> {
        load(state, parts).await.map_err(IntoResponse::into_response)
    }
}

/// Only local application paths are valid return targets (no open redirects).
pub fn safe_return_path(p: &str) -> bool {
    let ok_shape = p.starts_with('/')
        && !p.starts_with("//")
        && !p.contains('\\')
        && p.len() <= 200
        && p.bytes().all(|b| b.is_ascii_graphic());
    ok_shape
        && (p == "/devices"
            || p == "/devices/new"
            || p.starts_with("/devices/")
            || p == "/admin"
            || p.starts_with("/admin/"))
}

/// Origin check plus synchronizer token (design §4.3, threat-model §4.2).
pub fn verify_csrf(
    headers: &HeaderMap,
    public_url: &Url,
    session: &Session,
    form_token: &str,
) -> Result<(), AppError> {
    if let Some(origin) = headers.get(header::ORIGIN) {
        let expected = public_url.origin().ascii_serialization();
        if origin.to_str().ok() != Some(expected.as_str()) {
            return Err(Code::Csrf.into());
        }
    }
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site != "same-origin"
        && site != "none"
    {
        return Err(Code::Csrf.into());
    }
    let ok = !form_token.is_empty() && bool::from(form_token.as_bytes().ct_eq(session.csrf_token.as_bytes()));
    if ok { Ok(()) } else { Err(Code::Csrf.into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-ikepass-session=tok; b=2"),
        );
        assert_eq!(get_cookie(&h, SESSION_COOKIE), Some("tok"));
        assert_eq!(get_cookie(&h, "c"), None);
        let c = set_cookie(SESSION_COOKIE, "v", 60);
        let s = c.to_str().unwrap();
        assert!(s.starts_with("__Host-ikepass-session=v;"));
        for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age=60"] {
            assert!(s.contains(attr), "{s}");
        }
        assert!(!s.contains("Domain"));
    }

    #[test]
    fn return_paths() {
        assert!(safe_return_path("/devices"));
        assert!(safe_return_path("/devices/new"));
        assert!(safe_return_path("/devices/0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"));
        assert!(safe_return_path("/admin/audit"));
        for bad in [
            "//evil.example.net",
            "https://evil.example.net",
            "/\\evil",
            "/administrator",
            "devices",
            "/p/x",
        ] {
            assert!(!safe_return_path(bad), "{bad}");
        }
    }

    fn session() -> Session {
        Session {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            csrf_token: "csrf-value".into(),
            is_admin: false,
            auth_time: None,
            acr: None,
            amr: "[]".into(),
            fresh_purpose: None,
            fresh_until: None,
            last_seen_at: 0,
            expires_at: 0,
        }
    }

    #[test]
    fn csrf_checks() {
        let url: Url = "https://vpn.example.com".parse().unwrap();
        let s = session();
        let mut h = HeaderMap::new();
        assert!(verify_csrf(&h, &url, &s, "csrf-value").is_ok());
        assert!(verify_csrf(&h, &url, &s, "wrong").is_err());
        assert!(verify_csrf(&h, &url, &s, "").is_err());
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://vpn.example.com"),
        );
        assert!(verify_csrf(&h, &url, &s, "csrf-value").is_ok());
        h.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.net"),
        );
        assert!(verify_csrf(&h, &url, &s, "csrf-value").is_err());
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(verify_csrf(&h, &url, &s, "csrf-value").is_err());
        let mut h = HeaderMap::new();
        h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert!(verify_csrf(&h, &url, &s, "csrf-value").is_err());
    }

    #[test]
    fn admin_sessions_are_shorter() {
        let cfg = SessionConfig::default();
        assert_eq!(absolute_ms(&cfg, false), 8 * 3600 * 1000);
        assert_eq!(absolute_ms(&cfg, true), 3600 * 1000);
        let cfg = SessionConfig {
            admin_absolute_secs: 900,
            ..SessionConfig::default()
        };
        assert_eq!(absolute_ms(&cfg, true), 900 * 1000);
    }

    #[test]
    fn debug_redacts_csrf() {
        assert!(!format!("{:?}", session()).contains("csrf-value"));
    }
}
