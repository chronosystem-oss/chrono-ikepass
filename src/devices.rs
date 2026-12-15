/*
 * chrono-ikepass
 * devices.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Device issuance, listing, rename, revocation and one-time pickup (design §2.4, §2.8, §2.9).

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::approvals;
use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::{Config, NotifyEvent};
use crate::crypto::{CryptoError, Keyring, Sealed, nonce_from_slice};
use crate::dae::{self, Cause};
use crate::domain::device::{DeviceStatus, Os, RevokeReason};
use crate::domain::login::{LoginBase, LoginName};
use crate::domain::nthash::NtHash;
use crate::domain::secret::{DeviceSecret, generate_suffix};
use crate::outbox;
use crate::storage::now_ms;
use crate::users::User;

/// Pickup URLs live for 10 minutes (design §2.4).
pub const PICKUP_TTL_MS: i64 = 10 * 60 * 1000;
/// Idempotency keys are kept for 24 hours (design §4.7).
pub const IDEMPOTENCY_TTL_MS: i64 = 24 * 3600 * 1000;
pub const MAX_LABEL_CHARS: usize = 64;

const PURPOSE_DOWNLOAD: &str = "download";
const PURPOSE_IDEMPOTENCY: &str = "idempotency";
const SUFFIX_ATTEMPTS: usize = 8;

#[derive(Debug, thiserror::Error)]
pub enum DeviceError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("internal: {0}")]
    Internal(String),
    #[error("device label must be 1..={MAX_LABEL_CHARS} printable characters")]
    InvalidLabel,
    #[error("unknown operating system")]
    InvalidOs,
    #[error("no VPN class for this user")]
    NoVpnClass,
    #[error("device limit reached")]
    Limit,
    #[error("device not found")]
    NotFound,
    #[error("device is not active")]
    NotActive,
    #[error("idempotency key reused with a different request")]
    IdempotencyConflict,
    #[error("idempotency key is missing or malformed")]
    BadIdempotencyKey,
}

/// Trims and checks a user-chosen label.
pub fn clean_label(s: &str) -> Result<String, DeviceError> {
    let t = s.trim();
    if t.is_empty() || t.chars().count() > MAX_LABEL_CHARS || t.chars().any(char::is_control) {
        return Err(DeviceError::InvalidLabel);
    }
    Ok(t.to_owned())
}

/// Parses the operating system a client sent.
pub fn check_os(os: &str) -> Result<Os, DeviceError> {
    os.parse().map_err(|_| DeviceError::InvalidOs)
}

pub fn valid_idempotency_key(k: &str) -> bool {
    (8..=128).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A random 256-bit pickup token (base64url). Only its SHA-256 is stored.
pub struct PickupToken(SecretString);

impl PickupToken {
    fn generate() -> Result<Self, DeviceError> {
        let mut b = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(b.as_mut()).map_err(|e| DeviceError::Internal(e.to_string()))?;
        Ok(Self(SecretString::from(URL_SAFE_NO_PAD.encode(b.as_ref()))))
    }
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for PickupToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PickupToken([REDACTED])")
    }
}

pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Who issues and from where.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    pub user: &'a User,
    pub session_id: Uuid,
    pub ip: Option<String>,
    /// ID token `auth_time` in seconds (recorded on the approval).
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    /// Country / ASN of `ip` when `[geo]` is on (design §8.4); recorded on approvals.
    pub geo: crate::radius::geo::GeoInfo,
    /// Set when an operator acts on the host (`ikepass admin device`): audited as `cli`.
    pub operator: Option<String>,
}

impl Context<'_> {
    /// The audit actor: the user themselves, or the operator on the command line.
    pub fn audit_actor(&self) -> (Actor, String) {
        match &self.operator {
            Some(op) => (Actor::Cli, op.clone()),
            None => (Actor::User, self.user.id.to_string()),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct IssueRequest {
    pub label: String,
    pub os: Os,
    pub replaces: Option<Uuid>,
}

#[derive(Debug)]
pub struct Issued {
    pub device_id: Uuid,
    pub token: PickupToken,
    pub replayed: bool,
}

#[derive(Serialize, Deserialize)]
struct StoredResponse {
    device_id: Uuid,
    login_name: String,
    ct: String,
    nonce: String,
    key_id: String,
}

fn request_hash(r: &IssueRequest) -> [u8; 32] {
    let mut h = Sha256::new();
    for part in [r.label.as_str(), r.os.as_str()] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.update(r.replaces.map_or_default(|u| *u.as_bytes()));
    h.finalize().into()
}

/// Issues a device inside the caller's `BEGIN IMMEDIATE` transaction.
///
/// Repeating the same `idem_key` with the same request returns the same pickup token.
pub async fn issue(
    conn: &mut SqliteConnection,
    cfg: &Config,
    keyring: &Keyring,
    ctx: &Context<'_>,
    req: &IssueRequest,
    idem_key: &str,
) -> Result<Issued, DeviceError> {
    if !valid_idempotency_key(idem_key) {
        return Err(DeviceError::BadIdempotencyKey);
    }
    let now = now_ms();
    let user = ctx.user;
    let req_hash = request_hash(req);

    sqlx::query("DELETE FROM idempotency_keys WHERE user_id = ?1 AND idem_key = ?2 AND expires_at <= ?3")
        .bind(user.id)
        .bind(idem_key)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    let prior: Option<(Vec<u8>, Option<String>)> = sqlx::query_as(
        "SELECT request_sha256, response FROM idempotency_keys WHERE user_id = ?1 AND idem_key = ?2",
    )
    .bind(user.id)
    .bind(idem_key)
    .fetch_optional(&mut *conn)
    .await?;
    if let Some((hash, response)) = prior {
        if hash.as_slice() != req_hash.as_slice() {
            return Err(DeviceError::IdempotencyConflict);
        }
        let stored: StoredResponse = response
            .as_deref()
            .and_then(|r| serde_json::from_str(r).ok())
            .ok_or_else(|| DeviceError::Internal("idempotency response unreadable".into()))?;
        let sealed = Sealed {
            ciphertext: STANDARD
                .decode(&stored.ct)
                .map_err(|e| DeviceError::Internal(e.to_string()))?,
            nonce: nonce_from_slice(
                &STANDARD
                    .decode(&stored.nonce)
                    .map_err(|e| DeviceError::Internal(e.to_string()))?,
            )?,
            key_id: stored.key_id,
        };
        let token = keyring.open_for(PURPOSE_IDEMPOTENCY, stored.device_id, &stored.login_name, &sealed)?;
        let token = String::from_utf8(token.to_vec()).map_err(|e| DeviceError::Internal(e.to_string()))?;
        return Ok(Issued {
            device_id: stored.device_id,
            token: PickupToken(SecretString::from(token)),
            replayed: true,
        });
    }

    let NewDevice {
        device_id,
        login,
        secret,
        status,
        expires_at,
        label,
        os,
        vpn_class,
    } = insert(conn, cfg, keyring, ctx, req, now).await?;
    let policy = &cfg.policy;

    // Design §2.4: issuance may grant the first approval, but only when its step-up also
    // satisfies the approval policy (otherwise the user approves separately).
    if status == DeviceStatus::Active
        && policy.issue_grants_approval
        && approvals::issuance_covers_approval(policy)
    {
        approvals::grant(
            conn,
            ctx,
            device_id,
            expires_at,
            &vpn_class,
            policy.approval_hours,
            now,
        )
        .await?;
    }

    let token = PickupToken::generate()?;
    let payload = keyring.seal_for(
        PURPOSE_DOWNLOAD,
        device_id,
        login.as_str(),
        secret.expose().as_bytes(),
    )?;
    sqlx::query(
        "INSERT INTO download_tokens (token_sha256, device_id, session_id, payload_ct, payload_nonce, key_id, \
         created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
    )
    .bind(token_hash(token.expose()).as_slice())
    .bind(device_id)
    .bind(ctx.session_id.to_string())
    .bind(&payload.ciphertext)
    .bind(payload.nonce.as_slice())
    .bind(&payload.key_id)
    .bind(now)
    .bind(now + PICKUP_TTL_MS)
    .execute(&mut *conn)
    .await?;

    notify_issued(conn, cfg, user, device_id, &login, &label, os, status, now).await?;

    let sealed_token = keyring.seal_for(
        PURPOSE_IDEMPOTENCY,
        device_id,
        login.as_str(),
        token.expose().as_bytes(),
    )?;
    let stored = StoredResponse {
        device_id,
        login_name: login.as_str().to_owned(),
        ct: STANDARD.encode(&sealed_token.ciphertext),
        nonce: STANDARD.encode(sealed_token.nonce),
        key_id: sealed_token.key_id,
    };
    sqlx::query(
        "INSERT INTO idempotency_keys (user_id, idem_key, request_sha256, response, created_at, expires_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )
    .bind(user.id)
    .bind(idem_key)
    .bind(req_hash.as_slice())
    .bind(serde_json::to_string(&stored).map_err(|e| DeviceError::Internal(e.to_string()))?)
    .bind(now)
    .bind(now + IDEMPOTENCY_TTL_MS)
    .execute(&mut *conn)
    .await?;

    Ok(Issued {
        device_id,
        token,
        replayed: false,
    })
}

/// What [`insert`] created. `Debug` is not derived: it holds the secret.
pub struct NewDevice {
    pub device_id: Uuid,
    pub login: LoginName,
    pub secret: DeviceSecret,
    pub status: DeviceStatus,
    pub expires_at: i64,
    pub label: String,
    pub os: Os,
    pub vpn_class: String,
}

/// Checks the request and the limits, then inserts the device with its sealed NT hash and
/// audits `device.issue`. Shared by the web flow ([`issue`]) and `ikepass admin device issue`.
pub async fn insert(
    conn: &mut SqliteConnection,
    cfg: &Config,
    keyring: &Keyring,
    ctx: &Context<'_>,
    req: &IssueRequest,
    now: i64,
) -> Result<NewDevice, DeviceError> {
    let user = ctx.user;
    let label = clean_label(&req.label)?;
    let os = req.os;
    let vpn_class = user.vpn_class.clone().ok_or(DeviceError::NoVpnClass)?;
    let policy = &cfg.policy;

    let live: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND status IN (?3, ?4) \
         AND (?2 IS NULL OR id != ?2)",
    )
    .bind(user.id)
    .bind(req.replaces)
    .bind(DeviceStatus::Active)
    .bind(DeviceStatus::PendingAdmin)
    .fetch_one(&mut *conn)
    .await?;
    if live >= i64::from(policy.max_devices_per_user) {
        return Err(DeviceError::Limit);
    }
    let mut profile_id: Option<Uuid> = None;
    if let Some(old) = req.replaces {
        let row: Option<(DeviceStatus, Uuid)> = sqlx::query_as(
            "SELECT status, COALESCE(profile_id, id) FROM devices WHERE id = ?1 AND user_id = ?2",
        )
        .bind(old)
        .bind(user.id)
        .fetch_optional(&mut *conn)
        .await?;
        match row {
            None => return Err(DeviceError::NotFound),
            Some((DeviceStatus::Active, lineage)) => profile_id = Some(lineage),
            Some(_) => return Err(DeviceError::NotActive),
        }
    }

    let base = LoginBase::parse(&user.login_base).map_err(|e| DeviceError::Internal(e.to_string()))?;
    let mut suffix = None;
    for _ in 0..SUFFIX_ATTEMPTS {
        let candidate = generate_suffix().map_err(|e| DeviceError::Internal(e.to_string()))?;
        let taken: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM devices WHERE user_id = ?1 AND suffix = ?2")
                .bind(user.id)
                .bind(&candidate)
                .fetch_optional(&mut *conn)
                .await?;
        if taken.is_none() {
            suffix = Some(candidate);
            break;
        }
    }
    let suffix = suffix.ok_or_else(|| DeviceError::Internal("no free login suffix".into()))?;
    let login = LoginName::build(&base, &suffix, &cfg.vpn.domain)
        .map_err(|e| DeviceError::Internal(e.to_string()))?;

    let device_id = Uuid::now_v7();
    let secret = DeviceSecret::generate().map_err(|e| DeviceError::Internal(e.to_string()))?;
    let nt = NtHash::from_password(secret.expose());
    let sealed_nt = keyring.seal(device_id, login.as_str(), nt.as_bytes())?;
    let status = if policy.require_admin_approval {
        DeviceStatus::PendingAdmin
    } else {
        DeviceStatus::Active
    };
    let expires_at = now + i64::from(policy.credential_days) * 86_400_000;
    sqlx::query(
        "INSERT INTO devices (id, user_id, login_name, suffix, label, os, status, nt_hash_ct, nt_hash_nonce, \
         key_id, created_at, expires_at, replaces_device_id, profile_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )
    .bind(device_id)
    .bind(user.id)
    .bind(login.as_str())
    .bind(&suffix)
    .bind(&label)
    .bind(os)
    .bind(status)
    .bind(&sealed_nt.ciphertext)
    .bind(sealed_nt.nonce.as_slice())
    .bind(&sealed_nt.key_id)
    .bind(now)
    .bind(expires_at)
    .bind(req.replaces)
    .bind(profile_id)
    .execute(&mut *conn)
    .await?;

    let (actor, actor_id) = ctx.audit_actor();
    audit::append(
        conn,
        &Entry::new(actor, "device.issue", AuditResult::Ok)
            .actor(actor_id)
            .target(device_id.to_string())
            .ip(ctx.ip.clone())
            .details(json!({
                "device_id": device_id.to_string(),
                "login_name": login.as_str(),
                "os": os,
                "status": status,
                "replaces": req.replaces.map(|u| u.to_string()),
                "country": ctx.geo.country,
                "asn": ctx.geo.asn,
            })),
    )
    .await?;

    Ok(NewDevice {
        device_id,
        login,
        secret,
        status,
        expires_at,
        label,
        os,
        vpn_class,
    })
}

/// Queues the `device_issued` (and `pending_admin`) notifications.
#[allow(
    clippy::too_many_arguments,
    reason = "plain values for one notification payload"
)]
pub async fn notify_issued(
    conn: &mut SqliteConnection,
    cfg: &Config,
    user: &User,
    device_id: Uuid,
    login: &LoginName,
    label: &str,
    os: Os,
    status: DeviceStatus,
    now: i64,
) -> Result<(), sqlx::Error> {
    let note = json!({
        "event": "device_issued",
        "device_id": device_id.to_string(),
        "login_name": login.as_str(),
        "label": label,
        "os": os,
        "status": status,
        "user": user.login_base,
        "at": now,
        "review_url": cfg.server.public_url.join(&format!("/devices/{device_id}")).map(|u| u.to_string()).ok(),
    });
    outbox::enqueue(conn, cfg, NotifyEvent::DeviceIssued, user.into(), &note).await?;
    if status == DeviceStatus::PendingAdmin {
        outbox::enqueue(conn, cfg, NotifyEvent::PendingAdmin, user.into(), &note).await?;
    }
    Ok(())
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Device {
    pub id: Uuid,
    pub login_name: String,
    pub label: String,
    pub os: Os,
    pub status: DeviceStatus,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
    pub replaces_device_id: Option<Uuid>,
    /// Profile identity carried across rotations (NULL = `id`).
    pub profile_id: Option<Uuid>,
    pub last_connect_at: Option<i64>,
    /// Latest unrevoked approval end, if still in the future.
    pub approval_until: Option<i64>,
}

impl Device {
    /// The first device of this device's rotation chain (Apple `PayloadIdentifier`).
    pub fn lineage_id(&self) -> Uuid {
        self.profile_id.unwrap_or(self.id)
    }
}

/// `?1` = user id, `?2` = now (ms).
macro_rules! select_devices {
    ($tail:literal) => {
        concat!(
            "SELECT d.id, d.login_name, d.label, d.os, d.status, d.created_at, d.expires_at, ",
            "d.revoked_at, d.replaces_device_id, d.profile_id, d.last_connect_at, ",
            "(SELECT MAX(a.expires_at) FROM approvals a WHERE a.device_id = d.id AND a.revoked_at IS NULL ",
            "AND a.expires_at > ?2) AS approval_until FROM devices d WHERE d.user_id = ?1 ",
            $tail
        )
    };
}

pub async fn list(conn: &mut SqliteConnection, user_id: Uuid) -> Result<Vec<Device>, sqlx::Error> {
    sqlx::query_as(select_devices!("ORDER BY d.created_at DESC"))
        .bind(user_id)
        .bind(now_ms())
        .fetch_all(&mut *conn)
        .await
}

/// Owner-scoped lookup: another user's device is reported as not found.
pub async fn get(
    conn: &mut SqliteConnection,
    user_id: Uuid,
    id: Uuid,
) -> Result<Option<Device>, sqlx::Error> {
    sqlx::query_as(select_devices!("AND d.id = ?3"))
        .bind(user_id)
        .bind(now_ms())
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
}

pub async fn count_live(conn: &mut SqliteConnection, user_id: Uuid) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE user_id = ?1 AND status IN (?2, ?3)")
        .bind(user_id)
        .bind(DeviceStatus::Active)
        .bind(DeviceStatus::PendingAdmin)
        .fetch_one(&mut *conn)
        .await
}

pub async fn rename(
    conn: &mut SqliteConnection,
    user: &User,
    id: Uuid,
    label: &str,
    ip: Option<String>,
) -> Result<(), DeviceError> {
    let label = clean_label(label)?;
    let old: Option<String> = sqlx::query_scalar("SELECT label FROM devices WHERE id = ?1 AND user_id = ?2")
        .bind(id)
        .bind(user.id)
        .fetch_optional(&mut *conn)
        .await?;
    let old = old.ok_or(DeviceError::NotFound)?;
    if old == label {
        return Ok(());
    }
    sqlx::query("UPDATE devices SET label = ?3 WHERE id = ?1 AND user_id = ?2")
        .bind(id)
        .bind(user.id)
        .bind(&label)
        .execute(&mut *conn)
        .await?;
    audit::append(
        conn,
        &Entry::new(Actor::User, "device.rename", AuditResult::Ok)
            .actor(user.id.to_string())
            .target(id.to_string())
            .ip(ip)
            .details(json!({ "device_id": id.to_string(), "from": old, "to": label })),
    )
    .await?;
    Ok(())
}

/// Who revokes a device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revoker {
    User(Uuid),
    /// ikepass itself, e.g. the replaced device after a rotation (design §2.9).
    System,
    /// A signed-in administrator (M5).
    Admin(Uuid),
    /// An admin API token (M5).
    Api(Uuid),
    /// An operator on the host (`ikepass admin device revoke`), by login name.
    Cli(String),
}

impl Revoker {
    fn label(&self) -> String {
        match self {
            Revoker::User(id) => format!("user:{id}"),
            Revoker::System => "system".into(),
            Revoker::Admin(id) => format!("admin:{id}"),
            Revoker::Api(id) => format!("api:{id}"),
            Revoker::Cli(op) => format!("cli:{op}"),
        }
    }
}

/// Revokes a device: status, crypto-shred of the NT hash and pending pickup payloads,
/// end of every approval, and a queued Disconnect-Request for each open session.
/// Idempotent: returns false when it was already inactive. The caller wakes the DAE
/// worker after commit ([`crate::dae::Dae::wake`]).
pub async fn revoke(
    conn: &mut SqliteConnection,
    cfg: &Config,
    user: &User,
    id: Uuid,
    reason: RevokeReason,
    ip: Option<String>,
) -> Result<bool, DeviceError> {
    revoke_as(conn, cfg, user, id, reason, Revoker::User(user.id), ip).await
}

/// [`revoke`] on behalf of `by`. `user` is the owner of the device.
pub async fn revoke_as(
    conn: &mut SqliteConnection,
    cfg: &Config,
    user: &User,
    id: Uuid,
    reason: RevokeReason,
    by: Revoker,
    ip: Option<String>,
) -> Result<bool, DeviceError> {
    let now = now_ms();
    let row: Option<(DeviceStatus, String, String)> =
        sqlx::query_as("SELECT status, login_name, label FROM devices WHERE id = ?1 AND user_id = ?2")
            .bind(id)
            .bind(user.id)
            .fetch_optional(&mut *conn)
            .await?;
    let (status, login_name, label) = row.ok_or(DeviceError::NotFound)?;
    if !status.is_live() {
        return Ok(false);
    }
    sqlx::query(
        "UPDATE devices SET status = ?5, revoked_at = ?2, revoked_by = ?3, revoke_reason = ?4, \
         nt_hash_ct = NULL, nt_hash_nonce = NULL, key_id = NULL WHERE id = ?1",
    )
    .bind(id)
    .bind(now)
    .bind(by.label())
    .bind(reason.as_str())
    .bind(DeviceStatus::Revoked)
    .execute(&mut *conn)
    .await?;
    sqlx::query("UPDATE approvals SET revoked_at = ?2 WHERE device_id = ?1 AND revoked_at IS NULL")
        .bind(id)
        .bind(now)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "UPDATE download_tokens SET payload_ct = NULL, payload_nonce = NULL, key_id = NULL WHERE device_id = ?1",
    )
    .bind(id)
    .execute(&mut *conn)
    .await?;
    let cause = if reason.is_rotation() {
        Cause::Rotated
    } else {
        Cause::DeviceRevoked
    };
    let dae_queued = dae::enqueue_device(conn, id, cause).await?;
    audit::append(
        conn,
        &Entry {
            actor_type: match by {
                Revoker::User(_) => Actor::User,
                Revoker::System => Actor::System,
                Revoker::Admin(_) => Actor::Admin,
                Revoker::Api(_) => Actor::Api,
                Revoker::Cli(_) => Actor::Cli,
            },
            actor_id: match &by {
                Revoker::User(id) | Revoker::Admin(id) | Revoker::Api(id) => Some(id.to_string()),
                Revoker::Cli(op) => Some(op.clone()),
                Revoker::System => None,
            },
            ..Entry::new(Actor::System, "device.revoke", AuditResult::Ok)
        }
        .target(id.to_string())
        .ip(ip)
        .details(json!({
            "device_id": id.to_string(),
            "login_name": login_name,
            "actor": by.label(),
            "reason": reason,
            "dae_queued": dae_queued,
        })),
    )
    .await?;
    let note = json!({
        "event": "device_revoked",
        "device_id": id.to_string(),
        "login_name": login_name,
        "label": label,
        "user": user.login_base,
        "reason": reason,
        "by": match by {
            Revoker::User(_) => "user",
            Revoker::System => "system",
            Revoker::Admin(_) | Revoker::Api(_) | Revoker::Cli(_) => "admin",
        },
        "at": now,
    });
    outbox::enqueue(conn, cfg, NotifyEvent::DeviceRevoked, user.into(), &note).await?;
    Ok(true)
}

/// Revokes every live device of the user (lost device). Returns the revoked ids.
pub async fn revoke_all(
    conn: &mut SqliteConnection,
    cfg: &Config,
    user: &User,
    ip: Option<String>,
) -> Result<Vec<Uuid>, DeviceError> {
    let ids: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM devices WHERE user_id = ?1 AND status IN (?2, ?3)")
            .bind(user.id)
            .bind(DeviceStatus::Active)
            .bind(DeviceStatus::PendingAdmin)
            .fetch_all(&mut *conn)
            .await?;
    let mut done = Vec::new();
    for id in ids {
        if revoke(conn, cfg, user, id, RevokeReason::RevokeAll, ip.clone()).await? {
            done.push(id);
        }
    }
    Ok(done)
}

#[derive(Debug, thiserror::Error)]
pub enum PickupError {
    #[error("pickup token used")]
    Used,
    #[error("pickup token expired or unknown")]
    Expired,
    #[error("pickup token belongs to another session")]
    WrongSession,
    #[error("device is not active")]
    NotActive,
    #[error(transparent)]
    Device(#[from] DeviceError),
}

impl From<sqlx::Error> for PickupError {
    fn from(e: sqlx::Error) -> Self {
        PickupError::Device(DeviceError::Db(e))
    }
}

/// Secret released by a pickup. `Debug` is redacted.
pub struct Released {
    pub device: Device,
    pub secret: SecretString,
}

impl fmt::Debug for Released {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Released")
            .field("device", &self.device.id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickupStep {
    /// The receive page: shows the secret once.
    Page,
    /// A profile download (e.g. `.mobileconfig`): embeds the secret once.
    Profile,
}

/// Releases the secret for one pickup step. The page and the profile download are
/// each allowed once; the payload is destroyed once nothing can still need it.
pub async fn pickup(
    conn: &mut SqliteConnection,
    keyring: &Keyring,
    token: &str,
    session_id: Uuid,
    user: &User,
    step: PickupStep,
    ip: Option<String>,
) -> Result<Released, PickupError> {
    type Row = (
        Uuid,
        String,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<String>,
        i64,
        Option<i64>,
    );
    let now = now_ms();
    let row: Option<Row> = sqlx::query_as(
        "SELECT device_id, session_id, payload_ct, payload_nonce, key_id, expires_at, used_at \
         FROM download_tokens WHERE token_sha256 = ?1",
    )
    .bind(token_hash(token).as_slice())
    .fetch_optional(&mut *conn)
    .await?;
    let Some((device_id, bound_session, ct, nonce, key_id, expires_at, used_at)) = row else {
        return Err(PickupError::Expired);
    };
    if bound_session != session_id.to_string() {
        return Err(PickupError::WrongSession);
    }
    if expires_at <= now {
        return Err(PickupError::Expired);
    }
    let (Some(ct), Some(nonce), Some(key_id)) = (ct, nonce, key_id) else {
        return Err(PickupError::Used);
    };
    if step == PickupStep::Page && used_at.is_some() {
        return Err(PickupError::Used);
    }
    let device = get(conn, user.id, device_id)
        .await?
        .ok_or(PickupError::Device(DeviceError::NotFound))?;
    if !device.status.is_live() {
        return Err(PickupError::NotActive);
    }
    let profile_possible = crate::profile::Format::for_os(device.os).is_some();
    if step == PickupStep::Profile && !profile_possible {
        return Err(PickupError::Expired);
    }
    let sealed = Sealed {
        ciphertext: ct,
        nonce: nonce_from_slice(&nonce).map_err(DeviceError::from)?,
        key_id,
    };
    let secret = keyring
        .open_for(PURPOSE_DOWNLOAD, device_id, &device.login_name, &sealed)
        .map_err(DeviceError::from)?;
    let secret = String::from_utf8(secret.to_vec()).map_err(|e| DeviceError::Internal(e.to_string()))?;

    // The page and the profile are each single-use: viewing the page marks the token used;
    // the profile download (or a page for an OS without a profile) destroys the payload.
    let shred = step == PickupStep::Profile || !profile_possible;
    sqlx::query(
        "UPDATE download_tokens SET used_at = COALESCE(used_at, ?2), \
         payload_ct = CASE WHEN ?3 THEN NULL ELSE payload_ct END, \
         payload_nonce = CASE WHEN ?3 THEN NULL ELSE payload_nonce END, \
         key_id = CASE WHEN ?3 THEN NULL ELSE key_id END \
         WHERE token_sha256 = ?1",
    )
    .bind(token_hash(token).as_slice())
    .bind(now)
    .bind(shred)
    .execute(&mut *conn)
    .await?;
    audit::append(
        conn,
        &Entry::new(Actor::User, "device.download", AuditResult::Ok)
            .actor(user.id.to_string())
            .target(device_id.to_string())
            .ip(ip)
            .details(json!({
                "device_id": device_id.to_string(),
                "format": match step { PickupStep::Page => "page", PickupStep::Profile => "profile" },
            })),
    )
    .await?;
    Ok(Released {
        device,
        secret: SecretString::from(secret),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_and_os() {
        assert_eq!(clean_label("  My phone ").unwrap(), "My phone");
        assert!(clean_label("").is_err());
        assert!(clean_label("   ").is_err());
        assert!(clean_label("a\nb").is_err());
        assert!(clean_label(&"x".repeat(65)).is_err());
        assert!(clean_label(&"携".repeat(64)).is_ok());
        assert_eq!(check_os("ios").unwrap(), Os::Ios);
        assert!(check_os("IOS").is_err());
        assert!(check_os("beos").is_err());
    }

    #[test]
    fn idempotency_keys() {
        assert!(valid_idempotency_key("0190a1b2-c3d4-7e5f"));
        assert!(!valid_idempotency_key("short"));
        assert!(!valid_idempotency_key("has space in it"));
    }

    #[test]
    fn request_hash_distinguishes_fields() {
        let r = |l: &str, o: Os| IssueRequest {
            label: l.into(),
            os: o,
            replaces: None,
        };
        assert_ne!(request_hash(&r("ab", Os::Ios)), request_hash(&r("a", Os::Ios)));
        assert_ne!(request_hash(&r("a", Os::Ios)), request_hash(&r("a", Os::Ipados)));
        assert_eq!(request_hash(&r("a", Os::Ios)), request_hash(&r("a", Os::Ios)));
    }

    #[test]
    fn token_debug_redacts() {
        let t = PickupToken::generate().unwrap();
        assert_eq!(t.expose().len(), 43);
        assert!(!format!("{t:?}").contains(t.expose()));
    }
}
