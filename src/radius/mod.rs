/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Decisions behind the `rlm_rest` internal API (design §2.6, §4.2, §8.4).
//!
//! - authorize: read only. Returns the NT hash for an active device with a live approval.
//! - post-auth: re-checks, computes Session-Timeout / Class, records the accept and
//!   retires the device replaced by a rotation (design §2.9).
//! - post-auth-reject: records one `radius.reject` with the reason remembered earlier;
//!   identical rejects within a window are merged into one row ([`coalesce`]).
//! - accounting: maintains `sessions` and the device's last-seen time.
//!
//! Reasons never leave ikepass except through the audit log and metric labels.

pub mod attrs;
pub mod coalesce;
pub mod geo;
pub mod memo;
pub mod nas;

use std::sync::{Arc, RwLock};

use serde_json::json;
use sqlx::{SqliteConnection, SqlitePool};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::{Config, NotifyEvent};
use crate::crypto::{CryptoError, Keyring, Sealed, nonce_from_slice};
use crate::devices::{self, DeviceError, Revoker};
use crate::domain::device::{DeviceStatus, RevokeReason};
use crate::domain::nthash::{NT_HASH_LEN, NtHash};
use crate::storage::now_ms;
use crate::telemetry::names;
use crate::{outbox, users};
use attrs::Attrs;
use coalesce::{Coalescer, Decision, Key, Repeated};
use geo::{GeoInfo, GeoLookup};
use memo::Memo;
use nas::Nas;

/// Design §4.2: refuse when less than this is left of the approval.
pub const MIN_SESSION_SECS: i64 = 60;

/// Why a login was refused. Audit and metric labels only; never sent to RADIUS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    Unknown,
    Revoked,
    Expired,
    PendingAdmin,
    NoApproval,
    ApprovalTooShort,
    NoClass,
    NasDenied,
    MissingUserName,
    /// Too many accepts in a short time: a reauthentication loop ([`memo::ACCEPT_BURST`]).
    ReauthLoop,
    /// Rejected after authorize said yes: wrong secret or an aborted EAP exchange.
    AuthenticationFailed,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Unknown => "unknown",
            Reason::Revoked => "revoked",
            Reason::Expired => "expired",
            Reason::PendingAdmin => "pending_admin",
            Reason::NoApproval => "no_approval",
            Reason::ApprovalTooShort => "approval_too_short",
            Reason::NoClass => "no_class",
            Reason::NasDenied => "nas_denied",
            Reason::MissingUserName => "missing_user_name",
            Reason::ReauthLoop => "reauth_loop",
            Reason::AuthenticationFailed => "authentication_failed",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RadiusError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("crypto: {0}")]
    Crypto(#[from] CryptoError),
    #[error("device: {0}")]
    Device(#[from] DeviceError),
    #[error("inconsistent data: {0}")]
    Inconsistent(&'static str),
}

/// Per-process state of the internal API.
pub struct RadiusState {
    pub memo: Memo,
    /// Repeated `radius.reject` rows waiting to be written as one.
    pub rejects: Coalescer,
    /// Opened on every refusal so unknown and refused logins cost about as much as a
    /// successful lookup.
    decoy: Sealed,
    geo: RwLock<Option<Arc<dyn GeoLookup>>>,
}

impl std::fmt::Debug for RadiusState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadiusState").finish_non_exhaustive()
    }
}

impl RadiusState {
    /// `reject_window_secs`: `[radius] reject_audit_window_secs` (0 writes every reject).
    pub fn new(keyring: &Keyring, reject_window_secs: u32) -> Result<Self, CryptoError> {
        Ok(Self {
            memo: Memo::default(),
            rejects: Coalescer::new(reject_window_secs),
            decoy: keyring.seal(Uuid::nil(), "decoy", &[0u8; NT_HASH_LEN])?,
            geo: RwLock::new(None),
        })
    }

    /// Enables mismatch flags (design §8.4). `None` disables them.
    pub fn set_geo(&self, geo: Option<Arc<dyn GeoLookup>>) {
        if let Ok(mut g) = self.geo.write() {
            *g = geo;
        }
    }

    pub fn geo(&self) -> Option<Arc<dyn GeoLookup>> {
        self.geo.read().ok().and_then(|g| g.clone())
    }

    fn burn(&self, keyring: &Keyring) {
        let _ = keyring.open(Uuid::nil(), "decoy", &self.decoy);
    }
}

/// Request fields every endpoint looks at.
#[derive(Debug, Clone)]
pub struct Request {
    /// Lowercased `User-Name`.
    pub login: Option<String>,
    pub nas: Nas,
    pub calling_station: Option<String>,
}

impl Request {
    pub fn from_attrs(cfg: &Config, a: &Attrs) -> Self {
        Self {
            login: a.user_name().map(|u| u.to_ascii_lowercase()),
            nas: nas::identify(
                &cfg.nas,
                a.str("NAS-Identifier").as_deref(),
                a.ip("NAS-IP-Address"),
            ),
            calling_station: a.str("Calling-Station-Id"),
        }
    }

    fn nas_name(&self) -> Option<&str> {
        match &self.nas {
            Nas::Allowed(n) => Some(n),
            Nas::Denied => None,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct DeviceRow {
    id: Uuid,
    user_id: Uuid,
    login_name: String,
    status: DeviceStatus,
    expires_at: i64,
    nt_hash_ct: Option<Vec<u8>>,
    nt_hash_nonce: Option<Vec<u8>>,
    key_id: Option<String>,
    replaces_device_id: Option<Uuid>,
    first_connect_at: Option<i64>,
    approval_id: Option<Uuid>,
    approval_until: Option<i64>,
    approval_class: Option<String>,
}

async fn load(conn: &mut SqliteConnection, login: &str, now: i64) -> Result<Option<DeviceRow>, sqlx::Error> {
    sqlx::query_as(
        "SELECT d.id, d.user_id, d.login_name, d.status, d.expires_at, d.nt_hash_ct, d.nt_hash_nonce, \
         d.key_id, d.replaces_device_id, d.first_connect_at, \
         a.id AS approval_id, a.expires_at AS approval_until, a.vpn_class AS approval_class \
         FROM devices d LEFT JOIN approvals a ON a.id = ( \
           SELECT x.id FROM approvals x WHERE x.device_id = d.id AND x.revoked_at IS NULL \
           AND x.expires_at > ?2 ORDER BY x.expires_at DESC LIMIT 1) \
         WHERE d.login_name = ?1",
    )
    .bind(login)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await
}

/// Design §2.3: active, within the credential lifetime and with a live approval.
fn check(row: &DeviceRow, now: i64) -> Result<(), Reason> {
    match row.status {
        DeviceStatus::Active => {}
        DeviceStatus::PendingAdmin => return Err(Reason::PendingAdmin),
        DeviceStatus::Revoked => return Err(Reason::Revoked),
        DeviceStatus::Expired => return Err(Reason::Expired),
    }
    if row.expires_at <= now {
        return Err(Reason::Expired);
    }
    if row.approval_until.is_none() {
        return Err(Reason::NoApproval);
    }
    Ok(())
}

pub enum Authorized {
    /// `control:NT-Password` value (`0x` + 32 hex).
    Accept(Zeroizing<String>),
    Reject(Reason),
}

impl std::fmt::Debug for Authorized {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Authorized::Accept(_) => f.write_str("Accept([REDACTED])"),
            Authorized::Reject(r) => f.debug_tuple("Reject").field(r).finish(),
        }
    }
}

fn refuse(state: &RadiusState, login: Option<&str>, reason: Reason) {
    if let Some(l) = login {
        state.memo.remember(l, reason);
    }
}

/// authorize: read only and idempotent (called on every EAP round).
pub async fn authorize(
    pool: &SqlitePool,
    keyring: &Keyring,
    state: &RadiusState,
    req: &Request,
) -> Result<Authorized, RadiusError> {
    let outcome = authorize_inner(pool, keyring, state, req).await;
    let label = match &outcome {
        Ok(Authorized::Accept(_)) => "ok",
        Ok(Authorized::Reject(r)) => r.as_str(),
        Err(_) => "error",
    };
    metrics::counter!(names::RADIUS_AUTHORIZE_TOTAL, "result" => label).increment(1);
    outcome
}

async fn authorize_inner(
    pool: &SqlitePool,
    keyring: &Keyring,
    state: &RadiusState,
    req: &Request,
) -> Result<Authorized, RadiusError> {
    let Some(login) = req.login.as_deref() else {
        state.burn(keyring);
        return Ok(Authorized::Reject(Reason::MissingUserName));
    };
    let now = now_ms();
    let mut conn = pool.acquire().await?;
    let row = load(&mut conn, login, now).await?;
    drop(conn);
    let verdict = match (&req.nas, &row) {
        (Nas::Denied, _) => Err(Reason::NasDenied),
        (_, None) => Err(Reason::Unknown),
        (_, Some(r)) => check(r, now),
    };
    if let Err(reason) = verdict {
        state.burn(keyring);
        refuse(state, Some(login), reason);
        return Ok(Authorized::Reject(reason));
    }
    let row = row.ok_or(RadiusError::Inconsistent("device row vanished"))?;
    let nt = open_nt_hash(keyring, &row)?;
    state.memo.forget(login);
    Ok(Authorized::Accept(nt.to_radius_hex()))
}

fn open_nt_hash(keyring: &Keyring, row: &DeviceRow) -> Result<NtHash, RadiusError> {
    let (Some(ct), Some(nonce), Some(key_id)) = (&row.nt_hash_ct, &row.nt_hash_nonce, &row.key_id) else {
        return Err(RadiusError::Inconsistent("active device without an NT hash"));
    };
    let sealed = Sealed {
        ciphertext: ct.clone(),
        nonce: nonce_from_slice(nonce)?,
        key_id: key_id.clone(),
    };
    let plain = keyring.open(row.id, &row.login_name, &sealed)?;
    let bytes: [u8; NT_HASH_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| RadiusError::Inconsistent("NT hash has the wrong length"))?;
    Ok(NtHash::from_bytes(bytes))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostAuth {
    Accept {
        session_timeout: i64,
        class: String,
        interim: u32,
    },
    Reject(Reason),
}

/// post-auth: last check before Access-Accept. Writes only when accepting.
pub async fn post_auth(
    pool: &SqlitePool,
    cfg: &Config,
    state: &RadiusState,
    req: &Request,
) -> Result<PostAuth, RadiusError> {
    let outcome = post_auth_inner(pool, cfg, state, req).await;
    let label = match &outcome {
        Ok(PostAuth::Accept { .. }) => "ok",
        Ok(PostAuth::Reject(r)) => r.as_str(),
        Err(_) => "error",
    };
    metrics::counter!(names::RADIUS_POSTAUTH_TOTAL, "result" => label).increment(1);
    outcome
}

async fn post_auth_inner(
    pool: &SqlitePool,
    cfg: &Config,
    state: &RadiusState,
    req: &Request,
) -> Result<PostAuth, RadiusError> {
    let Some(login) = req.login.as_deref() else {
        return Ok(PostAuth::Reject(Reason::MissingUserName));
    };
    let Some(nas) = req.nas_name() else {
        refuse(state, Some(login), Reason::NasDenied);
        return Ok(PostAuth::Reject(Reason::NasDenied));
    };
    let now = now_ms();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let Some(row) = load(&mut tx, login, now).await? else {
        refuse(state, Some(login), Reason::Unknown);
        return Ok(PostAuth::Reject(Reason::Unknown));
    };
    let decided = check(&row, now).and_then(|()| {
        let until = row.approval_until.unwrap_or(now).min(row.expires_at);
        let remaining = (until - now) / 1000;
        if remaining < MIN_SESSION_SECS {
            return Err(Reason::ApprovalTooShort);
        }
        let class = row.approval_class.clone().ok_or(Reason::NoClass)?;
        Ok((remaining, class))
    });
    let (session_timeout, class) = match decided {
        Ok(v) => v,
        Err(reason) => {
            refuse(state, Some(login), reason);
            return Ok(PostAuth::Reject(reason));
        }
    };
    if !state.memo.allow_accept(login) {
        refuse(state, Some(login), Reason::ReauthLoop);
        return Ok(PostAuth::Reject(Reason::ReauthLoop));
    }

    sqlx::query(
        "UPDATE devices SET first_connect_at = COALESCE(first_connect_at, ?2), last_connect_at = ?2 WHERE id = ?1",
    )
    .bind(row.id)
    .bind(now)
    .execute(&mut *tx)
    .await?;
    audit::append(
        &mut tx,
        &Entry::new(Actor::Radius, "radius.accept", AuditResult::Ok)
            .actor(nas)
            .target(row.id.to_string())
            .details(json!({
                "login_name": row.login_name,
                "nas": nas,
                "calling_station": req.calling_station,
                "approval_id": row.approval_id.map(|u| u.to_string()),
                "session_timeout": session_timeout,
                "class": class,
                "first_connect": row.first_connect_at.is_none(),
            })),
    )
    .await?;
    let retired = retire_replaced(&mut tx, cfg, &row).await?;
    tx.commit().await?;
    if let Some(old) = retired {
        tracing::info!(device = %old, "rotation: the replaced device was revoked");
    }
    state.memo.forget(login);
    Ok(PostAuth::Accept {
        session_timeout,
        class,
        interim: cfg.radius.acct_interim_secs,
    })
}

/// Design §2.9: the first successful login of a rotated device revokes the old one.
async fn retire_replaced(
    conn: &mut SqliteConnection,
    cfg: &Config,
    row: &DeviceRow,
) -> Result<Option<Uuid>, RadiusError> {
    let Some(old) = row.replaces_device_id else {
        return Ok(None);
    };
    let owner = users::get(conn, row.user_id)
        .await?
        .ok_or(RadiusError::Inconsistent("device without an owner"))?;
    match devices::revoke_as(
        conn,
        cfg,
        &owner,
        old,
        RevokeReason::Rotated,
        Revoker::System,
        None,
    )
    .await
    {
        Ok(true) => Ok(Some(old)),
        Ok(false) | Err(DeviceError::NotFound) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// post-auth-reject: one audit row per refused login, or one per window for identical
/// refusals ([`coalesce`]). Always succeeds unless the write fails.
pub async fn post_auth_reject(
    pool: &SqlitePool,
    state: &RadiusState,
    req: &Request,
) -> Result<Reason, RadiusError> {
    let reason =
        req.login
            .as_deref()
            .and_then(|l| state.memo.take(l))
            .unwrap_or(match (&req.nas, &req.login) {
                (Nas::Denied, _) => Reason::NasDenied,
                (_, None) => Reason::MissingUserName,
                _ => Reason::AuthenticationFailed,
            });
    metrics::counter!(names::RADIUS_REJECTS_TOTAL, "reason" => reason.as_str()).increment(1);
    if let Some(l) = req.login.as_deref() {
        let n = state.memo.count_failure(l);
        if n == memo::FAILURE_WARN_AT {
            tracing::warn!(
                login = l,
                failures = n,
                "repeated RADIUS failures for one login name in 10 minutes"
            );
        }
    }
    let key = Key {
        login: req.login.clone(),
        reason,
        nas: req.nas_name().map(str::to_owned),
    };
    let calling = req.calling_station.as_deref();
    match state.rejects.observe(&key, calling, now_ms()) {
        Decision::Suppress => {}
        Decision::Write(rep) => {
            if let Err(e) = write_reject(pool, &key, calling, rep).await {
                state.rejects.forget(&key);
                return Err(e);
            }
        }
    }
    Ok(reason)
}

async fn write_reject(
    pool: &SqlitePool,
    key: &Key,
    calling_station: Option<&str>,
    repeated: Option<Repeated>,
) -> Result<(), RadiusError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let device: Option<Uuid> = match key.login.as_deref() {
        Some(l) => {
            sqlx::query_scalar("SELECT id FROM devices WHERE login_name = ?1")
                .bind(l)
                .fetch_optional(&mut *tx)
                .await?
        }
        None => None,
    };
    let mut details = json!({
        "login_name": key.login,
        "nas": key.nas,
        "calling_station": calling_station,
        "reason": key.reason.as_str(),
    });
    if let (Some(r), Some(obj)) = (repeated, details.as_object_mut()) {
        obj.insert("repeated".into(), r.count.into());
        obj.insert("first_at".into(), r.first_at.into());
        obj.insert("last_at".into(), r.last_at.into());
    }
    let mut entry = Entry::new(Actor::Radius, "radius.reject", AuditResult::Reject).details(details);
    if let Some(n) = &key.nas {
        entry = entry.actor(n.clone());
    }
    if let Some(d) = device {
        entry = entry.target(d.to_string());
    }
    audit::append(&mut tx, &entry).await?;
    tx.commit().await?;
    Ok(())
}

/// Writes the merged rejects of windows that ended (scheduler pass) or, with `all`, every
/// count not yet written (shutdown). Returns the rows written.
pub async fn flush_rejects(pool: &SqlitePool, state: &RadiusState, now: i64, all: bool) -> u64 {
    let pending = if all {
        state.rejects.drain()
    } else {
        state.rejects.due(now)
    };
    let mut written = 0;
    for p in pending {
        match write_reject(pool, &p.key, p.calling_station.as_deref(), Some(p.repeated)).await {
            Ok(()) => written += 1,
            Err(e) => tracing::error!(
                error = %e,
                login = p.key.login.as_deref().unwrap_or(""),
                repeated = p.repeated.count,
                "writing merged RADIUS rejects failed"
            ),
        }
    }
    written
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcctStatus {
    Start,
    Stop,
    Interim,
    On,
    Off,
}

impl AcctStatus {
    /// Names (`rlm_rest` default) or numbers (`raw_value = yes`), RFC 2866 §5.1.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "Start" | "1" => AcctStatus::Start,
            "Stop" | "2" => AcctStatus::Stop,
            "Interim-Update" | "Alive" | "3" => AcctStatus::Interim,
            "Accounting-On" | "7" => AcctStatus::On,
            "Accounting-Off" | "8" => AcctStatus::Off,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            AcctStatus::Start => "start",
            AcctStatus::Stop => "stop",
            AcctStatus::Interim => "interim",
            AcctStatus::On => "accounting_on",
            AcctStatus::Off => "accounting_off",
        }
    }
}

/// What an accounting request did (metric label `result`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accounted {
    Recorded,
    Duplicate,
    Ignored(&'static str),
}

impl Accounted {
    fn label(self) -> &'static str {
        match self {
            Accounted::Recorded => "recorded",
            Accounted::Duplicate => "duplicate",
            Accounted::Ignored(why) => why,
        }
    }
}

/// accounting: idempotent per (NAS, Acct-Session-Id) and status. Unknown users and NAS are
/// ignored (answered 204) so the NAS does not retry forever.
pub async fn accounting(
    pool: &SqlitePool,
    cfg: &Config,
    state: &RadiusState,
    req: &Request,
    a: &Attrs,
) -> Result<Accounted, RadiusError> {
    let status = a.str("Acct-Status-Type").as_deref().and_then(AcctStatus::parse);
    let outcome = match status {
        None => Ok(Accounted::Ignored("unsupported_status")),
        Some(s) => accounting_inner(pool, cfg, state, req, a, s).await,
    };
    let status_label = status.map_or("other", AcctStatus::as_str);
    let label = match &outcome {
        Ok(o) => o.label(),
        Err(_) => "error",
    };
    metrics::counter!(names::RADIUS_ACCOUNTING_TOTAL, "status" => status_label, "result" => label)
        .increment(1);
    if matches!(outcome, Ok(Accounted::Recorded)) {
        refresh_session_gauge(pool, cfg).await;
    }
    outcome
}

async fn accounting_inner(
    pool: &SqlitePool,
    cfg: &Config,
    state: &RadiusState,
    req: &Request,
    a: &Attrs,
    status: AcctStatus,
) -> Result<Accounted, RadiusError> {
    let Some(nas) = req.nas_name() else {
        tracing::warn!("accounting from a NAS that is not configured; ignored");
        return Ok(Accounted::Ignored("nas_denied"));
    };
    let now = now_ms();
    let at = now - a.int("Acct-Delay-Time").unwrap_or(0).clamp(0, 86_400) * 1000;

    if matches!(status, AcctStatus::On | AcctStatus::Off) {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let closed = sqlx::query(
            "UPDATE sessions SET stopped_at = ?2, terminate_cause = ?3 WHERE nas_id = ?1 AND stopped_at IS NULL",
        )
        .bind(nas)
        .bind(at)
        .bind(if status == AcctStatus::On { "NAS-Reboot" } else { "NAS-Request" })
        .execute(&mut *tx)
        .await?
        .rows_affected();
        if closed > 0 {
            audit::append(
                &mut tx,
                &Entry::new(Actor::Radius, "session.stop", AuditResult::Ok)
                    .actor(nas)
                    .details(json!({ "nas": nas, "reason": status.as_str(), "closed": closed })),
            )
            .await?;
        }
        tx.commit().await?;
        return Ok(if closed > 0 {
            Accounted::Recorded
        } else {
            Accounted::Duplicate
        });
    }

    let (Some(login), Some(acct_id)) = (req.login.as_deref(), a.str("Acct-Session-Id")) else {
        return Ok(Accounted::Ignored("missing_attributes"));
    };
    let framed_ip = a.str("Framed-IP-Address");
    let session_secs = a
        .int("Acct-Session-Time")
        .unwrap_or(0)
        .clamp(0, 10 * 365 * 86_400);

    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let device: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT id, user_id FROM devices WHERE login_name = ?1")
            .bind(login)
            .fetch_optional(&mut *tx)
            .await?;
    let Some((device_id, user_id)) = device else {
        return Ok(Accounted::Ignored("unknown_user"));
    };
    let existing: Option<(Uuid, Option<i64>)> = sqlx::query_as(
        "SELECT device_id, stopped_at FROM sessions WHERE nas_id = ?1 AND acct_session_id = ?2",
    )
    .bind(nas)
    .bind(&acct_id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((owner, _)) = &existing
        && *owner != device_id
    {
        tracing::warn!(nas, "Acct-Session-Id reused by another device; ignored");
        return Ok(Accounted::Ignored("session_conflict"));
    }

    let outcome = match (status, existing) {
        (AcctStatus::Start, Some(_)) | (AcctStatus::Interim | AcctStatus::Stop, Some((_, Some(_)))) => {
            Accounted::Duplicate
        }
        (AcctStatus::Start, None) => {
            let flags =
                mismatch_flags(&mut tx, cfg, state, device_id, req.calling_station.as_deref()).await?;
            insert_session(
                &mut tx,
                device_id,
                nas,
                &acct_id,
                framed_ip.as_deref(),
                req,
                at,
                None,
                None,
                &flags,
            )
            .await?;
            audit::append(
                &mut tx,
                &Entry::new(Actor::Radius, "session.start", AuditResult::Ok)
                    .actor(nas)
                    .target(device_id.to_string())
                    .details(json!({
                        "acct_session_id": acct_id,
                        "framed_ip": framed_ip,
                        "calling_station": req.calling_station,
                    })),
            )
            .await?;
            if !flags.is_empty() {
                raise_flags(&mut tx, cfg, device_id, user_id, nas, &acct_id, req, &flags).await?;
            }
            Accounted::Recorded
        }
        (AcctStatus::Interim, Some((_, None))) => {
            sqlx::query(
                "UPDATE sessions SET last_interim_at = MAX(COALESCE(last_interim_at, 0), ?3), \
                 framed_ip = COALESCE(?4, framed_ip) WHERE nas_id = ?1 AND acct_session_id = ?2",
            )
            .bind(nas)
            .bind(&acct_id)
            .bind(at)
            .bind(&framed_ip)
            .execute(&mut *tx)
            .await?;
            Accounted::Recorded
        }
        (AcctStatus::Stop, Some((_, None))) => {
            sqlx::query(
                "UPDATE sessions SET stopped_at = ?3, terminate_cause = ?4, framed_ip = COALESCE(?5, framed_ip) \
                 WHERE nas_id = ?1 AND acct_session_id = ?2 AND stopped_at IS NULL",
            )
            .bind(nas)
            .bind(&acct_id)
            .bind(at)
            .bind(a.str("Acct-Terminate-Cause"))
            .bind(&framed_ip)
            .execute(&mut *tx)
            .await?;
            audit_stop(&mut tx, nas, device_id, &acct_id, framed_ip.as_deref(), a, false).await?;
            Accounted::Recorded
        }
        (AcctStatus::Interim | AcctStatus::Stop, None) => {
            // The Start was lost: create the row from what this record tells us.
            let started = at - session_secs * 1000;
            let stopped = (status == AcctStatus::Stop).then_some(at);
            let interim = (status == AcctStatus::Interim).then_some(at);
            insert_session(
                &mut tx,
                device_id,
                nas,
                &acct_id,
                framed_ip.as_deref(),
                req,
                started,
                interim,
                stopped,
                &[],
            )
            .await?;
            if status == AcctStatus::Stop {
                sqlx::query(
                    "UPDATE sessions SET terminate_cause = ?3 WHERE nas_id = ?1 AND acct_session_id = ?2",
                )
                .bind(nas)
                .bind(&acct_id)
                .bind(a.str("Acct-Terminate-Cause"))
                .execute(&mut *tx)
                .await?;
                audit_stop(&mut tx, nas, device_id, &acct_id, framed_ip.as_deref(), a, true).await?;
            } else {
                audit::append(
                    &mut tx,
                    &Entry::new(Actor::Radius, "session.start", AuditResult::Ok)
                        .actor(nas)
                        .target(device_id.to_string())
                        .details(json!({
                            "acct_session_id": acct_id,
                            "framed_ip": framed_ip,
                            "calling_station": req.calling_station,
                            "missed_start": true,
                        })),
                )
                .await?;
            }
            Accounted::Recorded
        }
        (AcctStatus::On | AcctStatus::Off, _) => Accounted::Ignored("unsupported_status"),
    };
    if outcome == Accounted::Recorded {
        sqlx::query(
            "UPDATE devices SET last_connect_at = MAX(COALESCE(last_connect_at, 0), ?2) WHERE id = ?1",
        )
        .bind(device_id)
        .bind(at)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await?;
    Ok(outcome)
}

#[allow(clippy::too_many_arguments, reason = "one value per sessions column")]
async fn insert_session(
    conn: &mut SqliteConnection,
    device_id: Uuid,
    nas: &str,
    acct_id: &str,
    framed_ip: Option<&str>,
    req: &Request,
    started: i64,
    interim: Option<i64>,
    stopped: Option<i64>,
    flags: &[&str],
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO sessions (id, device_id, nas_id, acct_session_id, framed_ip, calling_station, started_at, \
         last_interim_at, stopped_at, flags) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(Uuid::now_v7())
    .bind(device_id)
    .bind(nas)
    .bind(acct_id)
    .bind(framed_ip)
    .bind(&req.calling_station)
    .bind(started)
    .bind(interim)
    .bind(stopped)
    .bind(serde_json::to_string(flags).unwrap_or_else(|_| "[]".into()))
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn audit_stop(
    conn: &mut SqliteConnection,
    nas: &str,
    device_id: Uuid,
    acct_id: &str,
    framed_ip: Option<&str>,
    a: &Attrs,
    missed_start: bool,
) -> Result<(), sqlx::Error> {
    audit::append(
        conn,
        &Entry::new(Actor::Radius, "session.stop", AuditResult::Ok)
            .actor(nas)
            .target(device_id.to_string())
            .details(json!({
                "acct_session_id": acct_id,
                "framed_ip": framed_ip,
                "terminate_cause": a.str("Acct-Terminate-Cause"),
                "session_time": a.int("Acct-Session-Time"),
                "missed_start": missed_start,
            })),
    )
    .await
}

/// Design §8.4: compares the approval's country / ASN with the connecting address.
async fn mismatch_flags(
    conn: &mut SqliteConnection,
    cfg: &Config,
    state: &RadiusState,
    device_id: Uuid,
    calling_station: Option<&str>,
) -> Result<Vec<&'static str>, sqlx::Error> {
    let Some(geo) = state.geo().filter(|_| cfg.geo.enabled) else {
        return Ok(Vec::new());
    };
    let Some(ip) = calling_station.and_then(attrs::station_ip) else {
        return Ok(Vec::new());
    };
    let approval: Option<(Option<String>, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT ip, country, asn FROM approvals WHERE device_id = ?1 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(device_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some((approved_ip, country, asn)) = approval else {
        return Ok(Vec::new());
    };
    let approved = if country.is_some() || asn.is_some() {
        GeoInfo { country, asn }
    } else {
        match approved_ip.and_then(|s| s.parse().ok()) {
            Some(ip) => geo.lookup(ip),
            None => return Ok(Vec::new()),
        }
    };
    Ok(geo::mismatches(&approved, &geo.lookup(ip)))
}

#[allow(clippy::too_many_arguments, reason = "plain values for the flag audit row")]
async fn raise_flags(
    conn: &mut SqliteConnection,
    cfg: &Config,
    device_id: Uuid,
    user_id: Uuid,
    nas: &str,
    acct_id: &str,
    req: &Request,
    flags: &[&'static str],
) -> Result<(), sqlx::Error> {
    for kind in flags {
        metrics::counter!(names::FLAGS_TOTAL, "kind" => *kind).increment(1);
    }
    let details = json!({
        "device_id": device_id.to_string(),
        "login_name": req.login,
        "at": now_ms(),
        "kinds": flags,
        "nas": nas,
        "acct_session_id": acct_id,
        "calling_station": req.calling_station,
    });
    audit::append(
        conn,
        &Entry::new(Actor::Radius, "flag.raise", AuditResult::Ok)
            .actor(nas)
            .target(device_id.to_string())
            .details(details.clone()),
    )
    .await?;
    let user = crate::users::get(&mut *conn, user_id).await?;
    let mut note = details;
    note["event"] = json!("flag_raised");
    outbox::enqueue(
        conn,
        cfg,
        NotifyEvent::FlagRaised,
        user.as_ref().map_or_default(outbox::UserTo::from),
        &note,
    )
    .await?;
    Ok(())
}

/// `ikepass_sessions_active{nas}`; configured NAS without sessions report 0.
pub async fn refresh_session_gauge(pool: &SqlitePool, cfg: &Config) {
    let rows: Result<Vec<(String, i64)>, _> =
        sqlx::query_as("SELECT nas_id, COUNT(*) FROM sessions WHERE stopped_at IS NULL GROUP BY nas_id")
            .fetch_all(pool)
            .await;
    let Ok(rows) = rows else {
        return;
    };
    for n in &cfg.nas {
        if !rows.iter().any(|(id, _)| id == &n.name) {
            metrics::gauge!(names::SESSIONS_ACTIVE, "nas" => n.name.clone()).set(0.0);
        }
    }
    for (nas, count) in rows {
        metrics::gauge!(names::SESSIONS_ACTIVE, "nas" => nas).set(count as f64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(status: DeviceStatus, expires_in: i64, approval: bool) -> DeviceRow {
        DeviceRow {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            login_name: "a+abcd@vpn.example.com".into(),
            status,
            expires_at: 1_000 + expires_in,
            nt_hash_ct: None,
            nt_hash_nonce: None,
            key_id: None,
            replaces_device_id: None,
            first_connect_at: None,
            approval_id: None,
            approval_until: approval.then_some(5_000),
            approval_class: None,
        }
    }

    #[test]
    fn device_checks() {
        assert_eq!(check(&row(DeviceStatus::Active, 10, true), 1_000), Ok(()));
        assert_eq!(
            check(&row(DeviceStatus::Active, 0, true), 1_000),
            Err(Reason::Expired)
        );
        assert_eq!(
            check(&row(DeviceStatus::Expired, 10, true), 1_000),
            Err(Reason::Expired)
        );
        assert_eq!(
            check(&row(DeviceStatus::Revoked, 10, true), 1_000),
            Err(Reason::Revoked)
        );
        assert_eq!(
            check(&row(DeviceStatus::PendingAdmin, 10, true), 1_000),
            Err(Reason::PendingAdmin)
        );
        assert_eq!(
            check(&row(DeviceStatus::Active, 10, false), 1_000),
            Err(Reason::NoApproval)
        );
        assert_eq!(Reason::NoApproval.as_str(), "no_approval");
    }

    #[test]
    fn acct_status_names_and_numbers() {
        assert_eq!(AcctStatus::parse("Start"), Some(AcctStatus::Start));
        assert_eq!(AcctStatus::parse("2"), Some(AcctStatus::Stop));
        assert_eq!(AcctStatus::parse("Interim-Update"), Some(AcctStatus::Interim));
        assert_eq!(AcctStatus::parse("Accounting-On"), Some(AcctStatus::On));
        assert_eq!(AcctStatus::parse("Failed"), None);
    }

    #[test]
    fn authorized_debug_redacts() {
        let a = Authorized::Accept(Zeroizing::new("0x00112233445566778899aabbccddeeff".into()));
        assert_eq!(format!("{a:?}"), "Accept([REDACTED])");
    }
}
