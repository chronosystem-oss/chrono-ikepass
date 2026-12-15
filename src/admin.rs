/*
 * chrono-ikepass
 * admin.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Administrator operations (design §4.4, §8.5) shared by the admin UI and the admin API,
//! and the API tokens managed by `ikepass admin token`.
//!
//! Administrators are members of `oidc.admin_groups` (recorded on the browser session at
//! sign-in) or holders of an API token. Every change is audited with the administrator as
//! the actor; the device owner is notified as for their own actions (threat-model §5).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};
use uuid::Uuid;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::{Config, NotifyEvent};
use crate::dae::{self, Cause};
use crate::devices::{self, DeviceError, Revoker};
use crate::domain::device::{DeviceStatus, Os, RevokeReason};
use crate::domain::text_enum::text_enum;
use crate::outbox;
use crate::storage::now_ms;
use crate::users;

/// Who acts.
#[derive(Debug, Clone)]
pub enum By {
    /// A signed-in member of `admin_groups`.
    Admin { user_id: Uuid, ip: Option<String> },
    /// An admin API token.
    Api {
        token_id: Uuid,
        name: String,
        ip: Option<String>,
    },
}

impl By {
    fn actor(&self) -> (Actor, String) {
        match self {
            By::Admin { user_id, .. } => (Actor::Admin, user_id.to_string()),
            By::Api { token_id, .. } => (Actor::Api, token_id.to_string()),
        }
    }
    fn ip(&self) -> Option<String> {
        match self {
            By::Admin { ip, .. } | By::Api { ip, .. } => ip.clone(),
        }
    }
    fn revoker(&self) -> Revoker {
        match self {
            By::Admin { user_id, .. } => Revoker::Admin(*user_id),
            By::Api { token_id, .. } => Revoker::Api(*token_id),
        }
    }
    /// `ui` / `api` for the metric.
    pub fn via(&self) -> &'static str {
        match self {
            By::Admin { .. } => "ui",
            By::Api { .. } => "api",
        }
    }
    fn entry(&self, action: &'static str, result: AuditResult) -> Entry {
        let (actor, id) = self.actor();
        let mut e = Entry::new(actor, action, result).actor(id).ip(self.ip());
        if let By::Api { name, .. } = self {
            e.details = json!({ "token": name });
        }
        e
    }
}

pub fn count(action: &'static str, by: &By) {
    metrics::counter!(crate::telemetry::names::ADMIN_ACTIONS_TOTAL, "action" => action, "via" => by.via())
        .increment(1);
}

/// One device in the admin list (no secrets: the NT hash never leaves the devices table).
#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct DeviceRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub user: String,
    pub email: Option<String>,
    pub login_name: String,
    pub label: String,
    pub os: Os,
    pub status: DeviceStatus,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub revoked_by: Option<String>,
    pub revoke_reason: Option<String>,
    pub last_connect_at: Option<i64>,
    pub approval_until: Option<i64>,
    pub open_sessions: i64,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceFilter {
    /// Substring of the login name, label, user or email (case-insensitive).
    pub q: String,
    /// Exact status, or `None` for any.
    pub status: Option<DeviceStatus>,
    pub limit: i64,
    pub offset: i64,
}

/// `%`, `_` and `\` match literally.
fn like_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.to_lowercase().chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

pub async fn list_devices(pool: &SqlitePool, f: &DeviceFilter) -> Result<Vec<DeviceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.user_id, u.login_base AS user, u.email, d.login_name, d.label, d.os, d.status, \
         d.created_at, d.expires_at, d.revoked_at, d.revoked_by, d.revoke_reason, d.last_connect_at, \
         (SELECT MAX(a.expires_at) FROM approvals a WHERE a.device_id = d.id AND a.revoked_at IS NULL \
           AND a.expires_at > ?3) AS approval_until, \
         (SELECT COUNT(*) FROM sessions s WHERE s.device_id = d.id AND s.stopped_at IS NULL) AS open_sessions \
         FROM devices d JOIN users u ON u.id = d.user_id \
         WHERE (?1 IS NULL OR d.status = ?1) AND (?2 = '%%' OR lower(d.login_name) LIKE ?2 ESCAPE '\\' \
           OR lower(d.label) LIKE ?2 ESCAPE '\\' OR lower(u.login_base) LIKE ?2 ESCAPE '\\' \
           OR lower(COALESCE(u.email, '')) LIKE ?2 ESCAPE '\\') \
         ORDER BY CASE d.status WHEN ?6 THEN 0 ELSE 1 END, d.created_at DESC LIMIT ?4 OFFSET ?5",
    )
    .bind(f.status)
    .bind(like_pattern(f.q.trim()))
    .bind(now_ms())
    .bind(f.limit.clamp(1, 1000))
    .bind(f.offset.max(0))
    .bind(DeviceStatus::PendingAdmin)
    .fetch_all(pool)
    .await
}

#[derive(Debug, thiserror::Error)]
pub enum AdminError {
    #[error("device not found")]
    NotFound,
    #[error("device is not awaiting approval")]
    NotPending,
    #[error("session not found or already closed")]
    SessionNotFound,
    #[error(transparent)]
    Device(DeviceError),
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
}

impl From<DeviceError> for AdminError {
    fn from(e: DeviceError) -> Self {
        match e {
            DeviceError::NotFound => AdminError::NotFound,
            DeviceError::Db(d) => AdminError::Db(d),
            other => AdminError::Device(other),
        }
    }
}

async fn owner(
    conn: &mut SqliteConnection,
    id: Uuid,
) -> Result<(users::User, DeviceStatus, String, String), AdminError> {
    let row: Option<(Uuid, DeviceStatus, String, String)> =
        sqlx::query_as("SELECT user_id, status, login_name, label FROM devices WHERE id = ?1")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    let (user_id, status, login, label) = row.ok_or(AdminError::NotFound)?;
    let user = users::get(conn, user_id).await?.ok_or(AdminError::NotFound)?;
    Ok((user, status, login, label))
}

/// `pending_admin` → `active` (design §2.3). The owner approves it afterwards with a fresh
/// sign-in; allowing grants no approval. Idempotent: `false` when already active.
pub async fn allow(conn: &mut SqliteConnection, cfg: &Config, by: &By, id: Uuid) -> Result<bool, AdminError> {
    let (user, status, login, label) = owner(conn, id).await?;
    match status {
        DeviceStatus::PendingAdmin => {}
        DeviceStatus::Active => return Ok(false),
        DeviceStatus::Revoked | DeviceStatus::Expired => return Err(AdminError::NotPending),
    }
    let now = now_ms();
    sqlx::query("UPDATE devices SET status = ?2 WHERE id = ?1 AND status = ?3")
        .bind(id)
        .bind(DeviceStatus::Active)
        .bind(DeviceStatus::PendingAdmin)
        .execute(&mut *conn)
        .await?;
    let mut e = by.entry("device.allow", AuditResult::Ok).target(id.to_string());
    e.details["device_id"] = json!(id.to_string());
    e.details["login_name"] = json!(login);
    audit::append(conn, &e).await?;
    outbox::enqueue(
        conn,
        cfg,
        NotifyEvent::DeviceAllowed,
        (&user).into(),
        &json!({
            "event": "device_allowed",
            "device_id": id.to_string(),
            "login_name": login,
            "label": label,
            "user": user.login_base,
            "at": now,
        }),
    )
    .await?;
    Ok(true)
}

/// `pending_admin` → `revoked` (design §2.3 "却下"). Only for pending devices.
pub async fn reject(
    conn: &mut SqliteConnection,
    cfg: &Config,
    by: &By,
    id: Uuid,
) -> Result<bool, AdminError> {
    let (user, status, ..) = owner(conn, id).await?;
    match status {
        DeviceStatus::PendingAdmin => {}
        DeviceStatus::Revoked => return Ok(false),
        DeviceStatus::Active | DeviceStatus::Expired => return Err(AdminError::NotPending),
    }
    Ok(devices::revoke_as(
        conn,
        cfg,
        &user,
        id,
        RevokeReason::AdminReject,
        by.revoker(),
        by.ip(),
    )
    .await?)
}

/// Revokes any live device and disconnects it (design §2.8). Idempotent.
pub async fn revoke(
    conn: &mut SqliteConnection,
    cfg: &Config,
    by: &By,
    id: Uuid,
) -> Result<bool, AdminError> {
    let (user, ..) = owner(conn, id).await?;
    Ok(devices::revoke_as(conn, cfg, &user, id, RevokeReason::Admin, by.revoker(), by.ip()).await?)
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct SessionRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub login_name: String,
    pub label: String,
    pub user: String,
    pub nas_id: String,
    pub framed_ip: Option<String>,
    pub calling_station: Option<String>,
    pub started_at: i64,
    pub last_interim_at: Option<i64>,
    pub flags: String,
    /// A Disconnect-Request is queued and not answered yet.
    pub disconnecting: bool,
}

pub async fn list_sessions(pool: &SqlitePool, q: &str) -> Result<Vec<SessionRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT s.id, s.device_id, d.login_name, d.label, u.login_base AS user, s.nas_id, s.framed_ip, \
         s.calling_station, s.started_at, s.last_interim_at, s.flags, \
         EXISTS (SELECT 1 FROM dae_requests q WHERE q.session_id = s.id AND q.done_at IS NULL) AS disconnecting \
         FROM sessions s JOIN devices d ON d.id = s.device_id JOIN users u ON u.id = d.user_id \
         WHERE s.stopped_at IS NULL AND (?1 = '%%' OR lower(d.login_name) LIKE ?1 ESCAPE '\\' \
           OR lower(u.login_base) LIKE ?1 ESCAPE '\\' OR lower(s.nas_id) LIKE ?1 ESCAPE '\\') \
         ORDER BY s.started_at DESC LIMIT 1000",
    )
    .bind(like_pattern(q.trim()))
    .fetch_all(pool)
    .await
}

/// Queues a Disconnect-Request for one open session (design §8.5). The device keeps its
/// approval, so it may connect again; revoke the device to keep it out. The caller wakes
/// the DAE worker after commit.
pub async fn disconnect(conn: &mut SqliteConnection, by: &By, session: Uuid) -> Result<u64, AdminError> {
    let row: Option<(Uuid, String, String)> = sqlx::query_as(
        "SELECT device_id, nas_id, acct_session_id FROM sessions WHERE id = ?1 AND stopped_at IS NULL",
    )
    .bind(session)
    .fetch_optional(&mut *conn)
    .await?;
    let (device, nas, acct) = row.ok_or(AdminError::SessionNotFound)?;
    let pending: Option<i64> =
        sqlx::query_scalar("SELECT 1 FROM dae_requests WHERE session_id = ?1 AND done_at IS NULL")
            .bind(session)
            .fetch_optional(&mut *conn)
            .await?;
    let queued = if pending.is_some() {
        0
    } else {
        dae::enqueue_session(conn, session, Cause::AdminDisconnect).await?
    };
    let mut e = by
        .entry("session.disconnect", AuditResult::Ok)
        .target(device.to_string());
    e.details["session_id"] = json!(session.to_string());
    e.details["nas"] = json!(nas);
    e.details["acct_session_id"] = json!(acct);
    e.details["dae_queued"] = json!(queued);
    audit::append(conn, &e).await?;
    Ok(queued)
}

/// Records an audit CSV / API export by an administrator.
pub async fn record_export(pool: &SqlitePool, by: &By, filter: serde_json::Value, rows: usize) {
    let mut e = by.entry("admin.audit_export", AuditResult::Ok);
    e.details["filter"] = filter;
    e.details["rows"] = json!(rows);
    if let Err(err) = audit::record(pool, &e).await {
        tracing::error!(error = %err, "audit write failed");
    }
}

// --- API tokens -------------------------------------------------------------------------

pub const TOKEN_PREFIX: &str = "ikp_";

text_enum! {
    /// What an API token may do. The spellings are stored in `admin_tokens.scopes` and given to
    /// `ikepass admin token create --scope`.
    pub enum Scope {
        DevicesRead = "devices:read",
        DevicesRevoke = "devices:revoke",
        AuditRead = "audit:read",
    }
}

/// A new token, shown once. `Debug` is redacted.
pub struct NewToken {
    pub id: Uuid,
    pub token: SecretString,
}

impl fmt::Debug for NewToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewToken")
            .field("id", &self.id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("token name must be 1..=64 characters of A-Z a-z 0-9 . _ -")]
    BadName,
    #[error("unknown scope {0:?} (known: devices:read, devices:revoke, audit:read)")]
    BadScope(String),
    #[error("a token named {0:?} already exists")]
    Exists(String),
    #[error("no such token")]
    NotFound,
    #[error("random: {0}")]
    Random(String),
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
}

fn valid_name(n: &str) -> bool {
    (1..=64).contains(&n.len())
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Creates a token: 256 random bits, only its SHA-256 is stored (design §4.4).
pub async fn create_token(
    pool: &SqlitePool,
    name: &str,
    scopes: &[String],
    expires_days: Option<u32>,
) -> Result<NewToken, TokenError> {
    if !valid_name(name) {
        return Err(TokenError::BadName);
    }
    let scopes: Vec<Scope> = if scopes.is_empty() {
        Scope::ALL.to_vec()
    } else {
        scopes
            .iter()
            .map(|s| s.parse().map_err(|_| TokenError::BadScope(s.clone())))
            .collect::<Result<_, _>>()?
    };
    let mut raw = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(raw.as_mut()).map_err(|e| TokenError::Random(e.to_string()))?;
    let token = SecretString::from(format!("{TOKEN_PREFIX}{}", URL_SAFE_NO_PAD.encode(raw.as_ref())));
    let id = Uuid::now_v7();
    let now = now_ms();
    let expires = expires_days.map(|d| now + i64::from(d) * 86_400_000);
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM admin_tokens WHERE name = ?1")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
    if exists.is_some() {
        return Err(TokenError::Exists(name.to_owned()));
    }
    sqlx::query(
        "INSERT INTO admin_tokens (id, name, token_sha256, scopes, created_at, created_by, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, 'cli', ?6)",
    )
    .bind(id)
    .bind(name)
    .bind(token_hash(token.expose_secret()).as_slice())
    .bind(serde_json::to_string(&scopes).unwrap_or_else(|_| "[]".into()))
    .bind(now)
    .bind(expires)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &Entry::new(Actor::System, "admin.token_create", AuditResult::Ok)
            .actor("cli")
            .target(id.to_string())
            .details(json!({ "name": name, "scopes": scopes, "expires_at": expires })),
    )
    .await?;
    tx.commit().await?;
    Ok(NewToken { id, token })
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct TokenInfo {
    pub id: Uuid,
    pub name: String,
    pub scopes: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
}

pub async fn list_tokens(pool: &SqlitePool) -> Result<Vec<TokenInfo>, sqlx::Error> {
    sqlx::query_as(
        "SELECT id, name, scopes, created_at, expires_at, last_used_at, revoked_at FROM admin_tokens \
         ORDER BY created_at",
    )
    .fetch_all(pool)
    .await
}

/// Revokes by name or id. Idempotent: `false` when it was already revoked.
pub async fn revoke_token(pool: &SqlitePool, name_or_id: &str) -> Result<bool, TokenError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let id_param = Uuid::parse_str(name_or_id).ok();
    let row: Option<(Uuid, String, Option<i64>)> =
        sqlx::query_as("SELECT id, name, revoked_at FROM admin_tokens WHERE name = ?1 OR id = ?2")
            .bind(name_or_id)
            .bind(id_param)
            .fetch_optional(&mut *tx)
            .await?;
    let (id, name, revoked) = row.ok_or(TokenError::NotFound)?;
    if revoked.is_some() {
        return Ok(false);
    }
    sqlx::query("UPDATE admin_tokens SET revoked_at = ?2 WHERE id = ?1")
        .bind(id)
        .bind(now_ms())
        .execute(&mut *tx)
        .await?;
    audit::append(
        &mut tx,
        &Entry::new(Actor::System, "admin.token_revoke", AuditResult::Ok)
            .actor("cli")
            .target(id.to_string())
            .details(json!({ "name": name })),
    )
    .await?;
    tx.commit().await?;
    Ok(true)
}

/// A valid token presented to the API.
#[derive(Debug, Clone)]
pub struct ApiToken {
    pub id: Uuid,
    pub name: String,
    pub scopes: Vec<Scope>,
}

/// Looks the token up by its hash. Unknown, revoked and expired tokens give `None`.
pub async fn authenticate(pool: &SqlitePool, presented: &str) -> Result<Option<ApiToken>, sqlx::Error> {
    if !presented.starts_with(TOKEN_PREFIX) || presented.len() > 128 {
        return Ok(None);
    }
    let now = now_ms();
    let row: Option<(Uuid, String, String, Option<i64>)> = sqlx::query_as(
        "SELECT id, name, scopes, last_used_at FROM admin_tokens WHERE token_sha256 = ?1 \
         AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?2)",
    )
    .bind(token_hash(presented).as_slice())
    .bind(now)
    .fetch_optional(pool)
    .await?;
    let Some((id, name, scopes, last_used)) = row else {
        return Ok(None);
    };
    if last_used.is_none_or(|t| now - t > 60_000) {
        sqlx::query("UPDATE admin_tokens SET last_used_at = ?2 WHERE id = ?1")
            .bind(id)
            .bind(now)
            .execute(pool)
            .await?;
    }
    Ok(Some(ApiToken {
        id,
        name,
        scopes: serde_json::from_str::<Vec<String>>(&scopes)
            .unwrap_or_default()
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_escapes() {
        assert_eq!(like_pattern("Al_ice%"), "%al\\_ice\\%%");
        assert_eq!(like_pattern(""), "%%");
    }

    #[test]
    fn token_names() {
        assert!(valid_name("siem-1"));
        assert!(!valid_name(""));
        assert!(!valid_name("a b"));
        assert!(!valid_name(&"x".repeat(65)));
    }
}
