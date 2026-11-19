//! `/login`, `/oidc/callback`, `/logout` (design §2.4, §4.3).

use axum::Form;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use secrecy::ExposeSecret;
use serde::Deserialize;
use serde_json::json;
use subtle::ConstantTimeEq;

use super::AppState;
use super::client_ip::ClientIp;
use super::error::{AppError, Code};
use super::session::{self, Authed, FLOW_COOKIE, PURPOSE_APPROVE, PURPOSE_ISSUE, SESSION_COOKIE};
use crate::audit::{self, Actor, Entry};
use crate::config::Reauth;
use crate::oidc::{self, AuthRequest, Expect, OidcError};
use crate::storage::now_ms;
use crate::users::{self, Profile, UserError};

#[derive(Debug, Deserialize)]
pub(super) struct LoginQuery {
    #[serde(default)]
    purpose: Option<String>,
    #[serde(default)]
    next: Option<String>,
    /// Set by the callback when it restarts a sign-in (once).
    #[serde(default)]
    restart: Option<String>,
}

fn ip_key(ip: &Option<axum::Extension<ClientIp>>) -> String {
    ip.as_ref()
        .map(|c| c.0.0.to_string())
        .unwrap_or_else(|| "unknown".into())
}

fn oidc_unavailable(e: impl std::fmt::Display) -> AppError {
    tracing::warn!(error = %e, "OIDC provider unavailable");
    AppError::new(Code::Unavailable)
}

pub(super) async fn login(
    State(state): State<AppState>,
    ip: Option<axum::Extension<ClientIp>>,
    Query(q): Query<LoginQuery>,
) -> Result<Response, AppError> {
    state
        .limits
        .login
        .check(&ip_key(&ip))
        .map_err(AppError::rate_limited)?;
    let oidc = state.oidc.as_ref().ok_or(Code::Unavailable)?;
    oidc.refresh().await.map_err(oidc_unavailable)?;

    let purpose = match q.purpose.as_deref() {
        Some(PURPOSE_ISSUE) => PURPOSE_ISSUE,
        Some(PURPOSE_APPROVE) => PURPOSE_APPROVE,
        _ => "login",
    };
    let return_to = q
        .next
        .filter(|n| session::safe_return_path(n))
        .unwrap_or_else(|| {
            if purpose == PURPOSE_ISSUE {
                "/devices/new".into()
            } else {
                "/devices".into()
            }
        });
    let policy = &state.config.policy;
    // Issuance and approval re-authenticate: prompt=login (or only acr_values, policy.reauth),
    // or max_age when configured (design §2.4, §2.5).
    let step_up_max_age = match purpose {
        PURPOSE_ISSUE => Some(policy.issuance_max_age_secs),
        PURPOSE_APPROVE => Some(policy.approval_max_age_secs),
        _ => None,
    };
    let (prompt_login, max_age, acr_values) = match step_up_max_age {
        Some(secs) => {
            let max_age = (secs > 0).then_some(secs);
            let prompt = max_age.is_none() && policy.reauth == Reauth::PromptLogin;
            (prompt, max_age, policy.acr_values.clone())
        }
        None => (false, None, Vec::new()),
    };

    let state_param = session::random_token()?;
    let nonce = session::random_token()?;
    let verifier = session::random_token()?;
    let now = now_ms();
    sqlx::query(
        "INSERT INTO oidc_flows (state_sha256, nonce, pkce_verifier, purpose, return_to, max_age_secs, \
         prompt_login, acr_values, created_at, expires_at, restarted) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(session::sha256(&state_param).as_slice())
    .bind(&nonce)
    .bind(&verifier)
    .bind(purpose)
    .bind(&return_to)
    .bind(max_age)
    .bind(prompt_login)
    .bind(serde_json::to_string(&acr_values).unwrap_or_else(|_| "[]".into()))
    .bind(now)
    .bind(now + session::FLOW_TTL_SECS * 1000)
    .bind(q.restart.as_deref() == Some("1"))
    .execute(&state.pool)
    .await?;

    let url = oidc
        .authorization_url(&AuthRequest {
            state: &state_param,
            nonce: &nonce,
            pkce_challenge: &oidc::pkce_challenge(&verifier),
            prompt_login,
            max_age_secs: max_age,
            acr_values: &acr_values,
        })
        .map_err(oidc_unavailable)?;
    let mut resp = Redirect::to(url.as_str()).into_response();
    let h = resp.headers_mut();
    h.append(
        header::SET_COOKIE,
        session::set_cookie(FLOW_COOKIE, &state_param, session::FLOW_TTL_SECS),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Flow {
    nonce: String,
    pkce_verifier: String,
    purpose: String,
    return_to: String,
    max_age_secs: Option<i64>,
    prompt_login: bool,
    acr_values: String,
    created_at: i64,
    expires_at: i64,
    restarted: bool,
}

fn login_path(purpose: &str) -> &'static str {
    match purpose {
        PURPOSE_ISSUE => "/login?purpose=issue",
        PURPOSE_APPROVE => "/login?purpose=approve",
        _ => "/login",
    }
}

/// `/login` again for the same purpose and return path, marked so it restarts only once.
fn restart_path(flow: &Flow) -> String {
    let base = login_path(&flow.purpose);
    let sep = if base.contains('?') { '&' } else { '?' };
    let next: String = url::form_urlencoded::byte_serialize(flow.return_to.as_bytes()).collect();
    format!("{base}{sep}next={next}&restart=1")
}

async fn audit_login_failure(state: &AppState, ip: Option<String>, reason: &str) {
    let e = Entry::new(Actor::User, "login", "fail")
        .ip(ip)
        .details(json!({ "reason": reason }));
    if let Err(err) = audit::record(&state.pool, &e).await {
        tracing::error!(error = %err, "audit write failed");
    }
}

/// Error codes from the IdP are short ASCII tokens; anything else is dropped.
fn sanitize_idp_error(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
        .take(64)
        .collect()
}

pub(super) async fn callback(
    State(state): State<AppState>,
    ip: Option<axum::Extension<ClientIp>>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Result<Response, AppError> {
    state
        .limits
        .login
        .check(&ip_key(&ip))
        .map_err(AppError::rate_limited)?;
    let client_ip = ip.as_ref().map(|c| c.0.0.to_string());
    let oidc = state.oidc.as_ref().ok_or(Code::Unavailable)?;

    // The state must match the cookie set on this browser by /login. The flow it names is
    // consumed either way, so its code is never redeemed after a refusal.
    let cookie_state = session::get_cookie(&headers, FLOW_COOKIE).unwrap_or_default();
    let query_state = q.state.as_deref().unwrap_or_default();
    let cookie_ok =
        !cookie_state.is_empty() && bool::from(cookie_state.as_bytes().ct_eq(query_state.as_bytes()));
    let flow: Option<Flow> = if query_state.is_empty() {
        None
    } else {
        sqlx::query_as(
            "DELETE FROM oidc_flows WHERE state_sha256 = ?1 RETURNING nonce, pkce_verifier, purpose, \
             return_to, max_age_secs, prompt_login, acr_values, created_at, expires_at, restarted",
        )
        .bind(session::sha256(query_state).as_slice())
        .fetch_optional(&state.pool)
        .await?
    };
    let flow = match flow {
        Some(f) if cookie_ok && f.expires_at > now_ms() => f,
        flow => {
            let reason = if cookie_ok {
                "unknown_or_expired_state"
            } else {
                "state_mismatch"
            };
            // A sign-in this server started came back to an older tab (another tab replaced
            // the flow cookie) or after the flow expired: start it again once without using
            // the code. Someone else's state only sends this browser to its own sign-in.
            if let Some(f) = flow.as_ref().filter(|f| !f.restarted) {
                let e = Entry::new(Actor::User, "login", "fail")
                    .ip(client_ip)
                    .details(json!({ "reason": reason, "restarted": true }));
                if let Err(err) = audit::record(&state.pool, &e).await {
                    tracing::error!(error = %err, "audit write failed");
                }
                tracing::info!(reason, purpose = %f.purpose, "sign-in restarted");
                let mut resp = Redirect::to(&restart_path(f)).into_response();
                resp.headers_mut()
                    .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                return Ok(resp);
            }
            audit_login_failure(&state, client_ip, reason).await;
            let (action, why) = match &flow {
                Some(f) => (login_path(&f.purpose), "already restarted once"),
                None => ("/login", "no such sign-in flow"),
            };
            return Err(AppError::new(Code::Csrf)
                .with_action(action)
                .with_detail(format!("{reason} ({why})")));
        }
    };
    let retry = login_path(&flow.purpose);
    if let Some(err) = &q.error {
        audit_login_failure(
            &state,
            client_ip,
            &format!("idp_error:{}", sanitize_idp_error(err)),
        )
        .await;
        return Err(AppError::new(Code::AuthRequired).with_action(retry));
    }
    let code = q
        .code
        .as_deref()
        .filter(|c| !c.is_empty())
        .ok_or(Code::BadRequest)?;

    let tokens = oidc
        .exchange_code(code, &flow.pkce_verifier)
        .await
        .map_err(oidc_unavailable)?;
    let acr_values: Vec<String> = serde_json::from_str(&flow.acr_values).unwrap_or_default();
    let now_secs = now_ms() / 1000;
    let expect = Expect {
        issuer: "",
        client_id: &oidc.config().client_id,
        nonce: &flow.nonce,
        now_secs,
        max_age_secs: flow.max_age_secs,
        // A step-up without max_age must sign in after the request, whether it sent prompt=login
        // or only acr_values: an IdP that answers from its SSO session keeps the old auth_time.
        reauth_since_secs: (flow.prompt_login
            || (matches!(flow.purpose.as_str(), PURPOSE_ISSUE | PURPOSE_APPROVE)
                && flow.max_age_secs.is_none()))
        .then_some(flow.created_at / 1000),
        acr_values: &acr_values,
    };
    let claims = match oidc
        .verify_id_token(tokens.id_token.expose_secret(), &expect)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(error = %e, "ID token rejected");
            let reason = match &e {
                OidcError::Jwt(j) => format!("id_token:{j}"),
                OidcError::Claims(c) => format!("id_token:{c}"),
                _ => "id_token:unavailable".into(),
            };
            audit_login_failure(&state, client_ip, &reason).await;
            let code = if e.is_freshness() {
                Code::FreshAuthRequired
            } else if matches!(e, OidcError::Jwt(_) | OidcError::Claims(_)) {
                Code::AuthRequired
            } else {
                Code::Unavailable
            };
            return Err(AppError::new(code).with_action(retry));
        }
    };

    let cfg = oidc.config();
    let mut groups_value = oidc::claims::lookup(&claims.raw, &cfg.groups_claim).cloned();
    let mut username = claims.string(&cfg.username_claim).map(str::to_owned);
    // UserInfo also fills in what the sign-in restrictions need (S-7).
    let need_email = !cfg.allowed_email_domains.is_empty() && claims.string("email").is_none();
    let need_claims = cfg
        .required_claims
        .keys()
        .any(|k| oidc::claims::lookup(&claims.raw, k).is_none());
    let mut info = None;
    if (groups_value.is_none() || username.is_none() || need_email || need_claims)
        && let Some(at) = &tokens.access_token
    {
        match oidc.userinfo(at, &claims.sub).await {
            Ok(i) => info = i,
            Err(e) => tracing::warn!(error = %e, "userinfo request failed"),
        }
    }
    drop(tokens);
    if let Some(info) = &info {
        if groups_value.is_none() {
            groups_value = oidc::claims::lookup(info, &cfg.groups_claim).cloned();
        }
        if username.is_none() {
            username = oidc::claims::lookup(info, &cfg.username_claim)
                .and_then(|v| v.as_str())
                .map(str::to_owned);
        }
    }
    // email and email_verified come from the same source.
    let email_source = std::iter::once(&claims.raw)
        .chain(info.as_ref())
        .find(|m| m.get("email").and_then(|v| v.as_str()).is_some());
    let email_claim = oidc::allow::Email {
        address: email_source.and_then(|m| m.get("email")).and_then(|v| v.as_str()),
        verified: oidc::allow::is_verified(email_source.and_then(|m| m.get("email_verified"))),
    };
    let allowed = oidc::allow::check(cfg, email_claim, |name| {
        oidc::claims::lookup(&claims.raw, name)
            .or_else(|| info.as_ref().and_then(|i| oidc::claims::lookup(i, name)))
    });
    if let Err(denied) = allowed {
        tracing::info!(
            reason = denied.reason(),
            "sign-in refused by the [oidc] restrictions"
        );
        metrics::counter!(
            crate::telemetry::names::LOGIN_DENIED_TOTAL,
            "reason" => denied.reason()
        )
        .increment(1);
        let mut details = denied.details();
        details["sub"] = claims.sub.clone().into();
        details["purpose"] = flow.purpose.clone().into();
        let e = Entry::new(Actor::User, "login.denied", "fail")
            .ip(client_ip)
            .details(details);
        if let Err(err) = audit::record(&state.pool, &e).await {
            tracing::error!(error = %err, "audit write failed");
        }
        return Err(AppError::new(Code::AccountNotAllowed)
            .with_action(retry)
            .with_detail(denied.reason()));
    }
    let groups = oidc::claims::string_list(groups_value.as_ref());
    // Stored for notifications: an explicit email_verified=false drops it, a missing one keeps it.
    let email = email_claim
        .address
        .filter(|_| {
            email_source.and_then(|m| m.get("email_verified")) != Some(&serde_json::Value::Bool(false))
        })
        .map(str::to_owned);
    let display_name = claims.string("name").map(str::to_owned);
    let vpn_class = users::map_class(
        &groups,
        &state.config.class_map,
        &state.config.policy.default_class,
    );
    let is_admin = groups.iter().any(|g| cfg.admin_groups.contains(g));

    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let user = match users::upsert(
        &mut tx,
        &Profile {
            iss: &claims.iss,
            sub: &claims.sub,
            username: username.as_deref(),
            email: email.as_deref(),
            display_name: display_name.as_deref(),
            groups: &groups,
            vpn_class: vpn_class.as_deref(),
            locale: Some(super::i18n::resolve(&headers, state.config.server.default_locale)),
        },
    )
    .await
    {
        Ok(u) => u,
        Err(UserError::Db(e)) => return Err(e.into()),
        Err(e) => {
            drop(tx);
            tracing::warn!(error = %e, "cannot provision user");
            audit_login_failure(&state, client_ip, "login_name_unavailable").await;
            return Err(AppError::new(Code::LoginNameUnavailable));
        }
    };
    if let Some(old) = session::get_cookie(&headers, SESSION_COOKIE) {
        // New session id on every login (fixation).
        session::delete_by_token(&mut tx, old).await?;
    }
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok());
    let fresh = match flow.purpose.as_str() {
        PURPOSE_ISSUE => Some(PURPOSE_ISSUE),
        PURPOSE_APPROVE => Some(PURPOSE_APPROVE),
        _ => None,
    };
    let lifetime_ms = session::absolute_ms(&state.config.session, is_admin);
    let (session_id, token) = session::create(
        &mut tx,
        &session::NewSession {
            user_id: user.id,
            is_admin,
            auth_time: claims.auth_time,
            acr: claims.acr.as_deref(),
            amr: &claims.amr,
            fresh_purpose: fresh,
            ip: client_ip.clone(),
            user_agent: ua,
        },
        lifetime_ms,
    )
    .await?;
    audit::append(
        &mut tx,
        &Entry::new(Actor::User, "login", "ok")
            .actor(user.id.to_string())
            .ip(client_ip)
            .details(json!({
                "sub": claims.sub,
                "auth_time": claims.auth_time,
                "acr": claims.acr,
                "amr": claims.amr,
                "ua": ua.map(|u| u.chars().take(256).collect::<String>()),
                "purpose": flow.purpose,
                "session_id": session_id.to_string(),
                "vpn_class": vpn_class,
                "admin": is_admin,
            })),
    )
    .await?;
    tx.commit().await?;
    tracing::info!(user = %user.id, purpose = %flow.purpose, "signed in");

    let mut resp = Redirect::to(&flow.return_to).into_response();
    let h = resp.headers_mut();
    h.append(
        header::SET_COOKIE,
        session::set_cookie(SESSION_COOKIE, &token, lifetime_ms / 1000),
    );
    h.append(header::SET_COOKIE, session::clear_cookie(FLOW_COOKIE));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

#[derive(Deserialize)]
pub(super) struct CsrfForm {
    #[serde(default)]
    csrf: String,
}

pub(super) async fn logout(
    State(state): State<AppState>,
    auth: Authed,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Result<Response, AppError> {
    session::verify_csrf(&headers, &state.config.server.public_url, &auth.session, &f.csrf)?;
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM web_sessions WHERE id = ?1")
        .bind(auth.session.id)
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &Entry::new(Actor::User, "logout", "ok")
            .actor(auth.user.id.to_string())
            .ip(auth.ip.clone()),
    )
    .await?;
    tx.commit().await?;
    let mut resp = Redirect::to("/").into_response();
    resp.headers_mut()
        .append(header::SET_COOKIE, session::clear_cookie(SESSION_COOKIE));
    Ok(resp)
}
