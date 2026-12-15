/*
 * chrono-ikepass
 * scheduler.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Periodic jobs (design §2.2, §2.7, §2.9, §5.5).
//!
//! One pass every `scheduler.interval_secs`, each step idempotent:
//! 1. devices past their credential lifetime become `expired` (NT hash destroyed)
//! 2. a device replaced by rotation is revoked once `rotation_grace_days` have passed
//! 3. open sessions of devices that may no longer connect get a Disconnect-Request
//!    `expiry_grace_secs` after the approval or credential ended (defence in depth next
//!    to Session-Timeout; also catches an Accounting-Start that arrived after a revoke)
//! 4. sessions whose Interim-Updates stopped for 3 intervals are closed
//! 5. retention deletes and short-lived rows (pickup payloads, logins, browser sessions,
//!    delivered or given-up notifications after 30 days)
//! 6. credential expiry reminders 14 and 3 days before (design §2.9, §8.6), once each
//!
//! Safe with one ikepass instance. Several instances against one database would
//! each queue the same disconnects (harmless but noisy); leader election is later work.

use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::Config;
use crate::dae::{self, Cause, Dae};
use crate::devices::{self, DeviceError, Revoker};
use crate::domain::device::{DeviceStatus, RevokeReason};
use crate::radius::RadiusState;
use crate::storage::{self, now_ms};
use crate::telemetry::names;
use crate::users;

/// Interim-Updates missed before a session is considered gone (design §2.7).
pub const INTERIM_MISSES: i64 = 3;
/// A failed Disconnect-Request for a session that is still open is tried again after this.
pub const DAE_RETRY_AFTER_MS: i64 = 10 * 60 * 1000;
const DAY_MS: i64 = 86_400_000;
/// Delivered and given-up notifications are kept this long (for the admin's inspection).
pub const OUTBOX_KEEP_MS: i64 = 30 * DAY_MS;
/// Reminders before the credential expires (design §2.9): days, column.
const REMINDERS: [(i64, &str); 2] = [(3, "remind3_at"), (14, "remind14_at")];
const BATCH: i64 = 500;

/// What one pass did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub devices_expired: u64,
    pub rotations_revoked: u64,
    pub dae_queued: u64,
    pub sessions_closed: u64,
    pub purged_sessions: u64,
    pub purged_approvals: u64,
    pub purged_devices: u64,
    pub purged_audit: u64,
    pub purged_dae: u64,
    pub purged_outbox: u64,
    pub reminders_queued: u64,
}

fn count(action: &'static str, n: u64) {
    if n > 0 {
        metrics::counter!(names::SCHEDULER_ACTIONS_TOTAL, "action" => action).increment(n);
    }
}

/// One pass at time `now` (ms). Tests pass a time in the future instead of waiting.
pub async fn run_once(pool: &SqlitePool, cfg: &Config, now: i64) -> Result<Report, sqlx::Error> {
    let mut r = Report {
        devices_expired: expire_devices(pool, now).await?,
        rotations_revoked: retire_rotations(pool, cfg, now).await?,
        dae_queued: disconnect_overdue(pool, cfg, now).await?,
        sessions_closed: close_stale_sessions(pool, cfg, now).await?,
        reminders_queued: remind_expiring(pool, cfg, now).await?,
        ..Report::default()
    };
    retention(pool, cfg, now, &mut r).await?;
    if let Err(e) = storage::purge_expired(pool, cfg.session.idle_secs).await {
        tracing::warn!(error = %e, "purging short-lived rows failed");
    }
    gauges(pool, now).await?;
    crate::radius::refresh_session_gauge(pool, cfg).await;
    count("device_expired", r.devices_expired);
    count("rotation_revoked", r.rotations_revoked);
    count("dae_queued", r.dae_queued);
    count("session_closed", r.sessions_closed);
    count("reminder_queued", r.reminders_queued);
    count(
        "purged",
        r.purged_sessions
            + r.purged_approvals
            + r.purged_devices
            + r.purged_audit
            + r.purged_dae
            + r.purged_outbox,
    );
    if r != Report::default() {
        tracing::info!(?r, "scheduler pass");
    }
    Ok(r)
}

/// Background task. Also writes the merged `radius.reject` rows whose window ended.
pub async fn run(pool: SqlitePool, cfg: Arc<Config>, dae: Arc<Dae>, radius: Arc<RadiusState>) {
    let mut tick = tokio::time::interval(Duration::from_secs(u64::from(cfg.scheduler.interval_secs)));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        crate::radius::flush_rejects(&pool, &radius, now_ms(), false).await;
        match run_once(&pool, &cfg, now_ms()).await {
            Ok(r) => {
                metrics::counter!(names::SCHEDULER_RUNS_TOTAL, "result" => "ok").increment(1);
                if r.dae_queued > 0 || r.rotations_revoked > 0 {
                    dae.wake();
                }
            }
            Err(e) => {
                metrics::counter!(names::SCHEDULER_RUNS_TOTAL, "result" => "error").increment(1);
                tracing::warn!(error = %e, "scheduler pass failed");
            }
        }
    }
}

/// Design §2.3 / §5.3: past the credential lifetime the device is `expired` and its NT hash
/// is destroyed. Open sessions are handled by [`disconnect_overdue`].
async fn expire_devices(pool: &SqlitePool, now: i64) -> Result<u64, sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id, login_name FROM devices WHERE status IN (?3, ?4) AND expires_at <= ?1 \
         ORDER BY expires_at LIMIT ?2",
    )
    .bind(now)
    .bind(BATCH)
    .bind(DeviceStatus::Active)
    .bind(DeviceStatus::PendingAdmin)
    .fetch_all(&mut *tx)
    .await?;
    for (id, login_name) in &rows {
        sqlx::query(
            "UPDATE devices SET status = ?2, nt_hash_ct = NULL, nt_hash_nonce = NULL, key_id = NULL \
             WHERE id = ?1",
        )
        .bind(id)
        .bind(DeviceStatus::Expired)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE download_tokens SET payload_ct = NULL, payload_nonce = NULL, key_id = NULL WHERE device_id = ?1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        audit::append(
            &mut tx,
            &Entry::new(Actor::System, "device.expire", AuditResult::Ok)
                .target(id.to_string())
                .details(json!({ "device_id": id.to_string(), "login_name": login_name })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(rows.len() as u64)
}

/// Design §2.9: the replaced device is revoked `rotation_grace_days` after the new one was
/// issued, unless the new device's first login already did it. A rotation whose new device
/// was revoked again is abandoned and keeps the old device.
async fn retire_rotations(pool: &SqlitePool, cfg: &Config, now: i64) -> Result<u64, sqlx::Error> {
    let grace = i64::from(cfg.policy.rotation_grace_days) * DAY_MS;
    let pairs: Vec<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT o.id, o.user_id FROM devices n JOIN devices o ON o.id = n.replaces_device_id \
         WHERE n.status IN (?4, ?5) AND o.status IN (?4, ?5) \
         AND n.created_at + ?1 <= ?2 LIMIT ?3",
    )
    .bind(grace)
    .bind(now)
    .bind(BATCH)
    .bind(DeviceStatus::Active)
    .bind(DeviceStatus::PendingAdmin)
    .fetch_all(pool)
    .await?;
    let mut n = 0;
    for (old, owner) in pairs {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let Some(user) = users::get(&mut tx, owner).await? else {
            continue;
        };
        match devices::revoke_as(
            &mut tx,
            cfg,
            &user,
            old,
            RevokeReason::RotationGrace,
            Revoker::System,
            None,
        )
        .await
        {
            Ok(true) => n += 1,
            Ok(false) | Err(DeviceError::NotFound) => {}
            Err(DeviceError::Db(e)) => return Err(e),
            Err(e) => {
                tracing::warn!(error = %e, device = %old, "rotation grace: revoke failed");
                continue;
            }
        }
        tx.commit().await?;
    }
    Ok(n)
}

#[derive(Debug, sqlx::FromRow)]
struct OpenSession {
    id: Uuid,
    started_at: i64,
    status: DeviceStatus,
    credential_until: i64,
    revoked_at: Option<i64>,
    approval_until: Option<i64>,
    approval_revoked_at: Option<i64>,
}

/// When and why `s` lost the right to stay connected, or `None` if it still has it.
fn ended(s: &OpenSession, now: i64) -> Option<(i64, Cause)> {
    match s.status {
        DeviceStatus::Revoked => return Some((s.revoked_at.unwrap_or(s.started_at), Cause::DeviceRevoked)),
        DeviceStatus::Active => {}
        DeviceStatus::PendingAdmin | DeviceStatus::Expired => {
            return Some((s.credential_until.min(now), Cause::CredentialExpired));
        }
    }
    if s.credential_until <= now {
        return Some((s.credential_until, Cause::CredentialExpired));
    }
    match (s.approval_until, s.approval_revoked_at) {
        (Some(until), _) if until > now => None,
        (Some(until), Some(rev)) if rev > until => Some((rev, Cause::ApprovalRevoked)),
        (Some(until), _) => Some((until, Cause::ApprovalExpired)),
        (None, Some(rev)) => Some((rev, Cause::ApprovalRevoked)),
        (None, None) => Some((s.started_at, Cause::ApprovalExpired)),
    }
}

/// Design §2.7: Disconnect-Request for sessions whose device may no longer connect,
/// `expiry_grace_secs` after that happened. Skips sessions with a pending request, an
/// acknowledged one, or a failed one younger than [`DAE_RETRY_AFTER_MS`].
async fn disconnect_overdue(pool: &SqlitePool, cfg: &Config, now: i64) -> Result<u64, sqlx::Error> {
    let grace = i64::from(cfg.scheduler.expiry_grace_secs) * 1000;
    let rows: Vec<OpenSession> = sqlx::query_as(
        "SELECT s.id, s.started_at, d.status, d.expires_at AS credential_until, d.revoked_at, \
         (SELECT MAX(a.expires_at) FROM approvals a WHERE a.device_id = d.id AND a.revoked_at IS NULL) \
           AS approval_until, \
         (SELECT MAX(a.revoked_at) FROM approvals a WHERE a.device_id = d.id) AS approval_revoked_at \
         FROM sessions s JOIN devices d ON d.id = s.device_id \
         WHERE s.stopped_at IS NULL AND NOT EXISTS (SELECT 1 FROM dae_requests q WHERE q.session_id = s.id \
           AND (q.done_at IS NULL OR q.result = 'ack' OR q.done_at > ?1)) \
         LIMIT ?2",
    )
    .bind(now - DAE_RETRY_AFTER_MS)
    .bind(BATCH)
    .fetch_all(pool)
    .await?;
    let due: Vec<(Uuid, Cause)> = rows
        .iter()
        .filter_map(|s| {
            ended(s, now)
                .filter(|(at, _)| now - at >= grace)
                .map(|(_, c)| (s.id, c))
        })
        .collect();
    if due.is_empty() {
        return Ok(0);
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let mut n = 0;
    for (id, cause) in due {
        n += dae::enqueue_session(&mut tx, id, cause).await?;
    }
    tx.commit().await?;
    Ok(n)
}

/// Design §2.7: no Accounting-Stop and no Interim-Update for 3 intervals = gone.
async fn close_stale_sessions(pool: &SqlitePool, cfg: &Config, now: i64) -> Result<u64, sqlx::Error> {
    let limit = i64::from(cfg.radius.acct_interim_secs) * 1000 * INTERIM_MISSES;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<(Uuid, Uuid, String, String)> = sqlx::query_as(
        "SELECT id, device_id, nas_id, acct_session_id FROM sessions \
         WHERE stopped_at IS NULL AND COALESCE(last_interim_at, started_at) + ?1 <= ?2 LIMIT ?3",
    )
    .bind(limit)
    .bind(now)
    .bind(BATCH)
    .fetch_all(&mut *tx)
    .await?;
    for (id, device, nas, acct) in &rows {
        sqlx::query(
            "UPDATE sessions SET stopped_at = ?2, terminate_cause = 'Interim-Timeout' WHERE id = ?1 AND stopped_at IS NULL",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        audit::append(
            &mut tx,
            &Entry::new(Actor::System, "session.stop", AuditResult::Ok)
                .actor(nas.clone())
                .target(device.to_string())
                .details(json!({
                    "nas": nas,
                    "acct_session_id": acct,
                    "terminate_cause": "Interim-Timeout",
                    "reason": "interim_timeout",
                })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(rows.len() as u64)
}

/// Design §5.5 retention. Children go before the rows they reference.
async fn retention(pool: &SqlitePool, cfg: &Config, now: i64, r: &mut Report) -> Result<(), sqlx::Error> {
    let t = &cfg.retention;
    let sessions_cut = now - i64::from(t.sessions_days) * DAY_MS;
    let approvals_cut = now - i64::from(t.approvals_days) * DAY_MS;
    let devices_cut = now - i64::from(t.devices_days) * DAY_MS;
    let audit_cut = now - i64::from(t.audit_days) * DAY_MS;
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;

    r.purged_dae = sqlx::query(
        "DELETE FROM dae_requests WHERE (done_at IS NOT NULL AND done_at <= ?1) \
         OR session_id IN (SELECT id FROM sessions WHERE stopped_at <= ?1)",
    )
    .bind(sessions_cut)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    r.purged_sessions = sqlx::query("DELETE FROM sessions WHERE stopped_at <= ?1")
        .bind(sessions_cut)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    r.purged_approvals = sqlx::query("DELETE FROM approvals WHERE expires_at <= ?1")
        .bind(approvals_cut)
        .execute(&mut *tx)
        .await?
        .rows_affected();

    let old: Vec<Uuid> = sqlx::query_scalar(
        "SELECT id FROM devices WHERE status IN (?3, ?4) AND COALESCE(revoked_at, expires_at) <= ?1 \
         LIMIT ?2",
    )
    .bind(devices_cut)
    .bind(BATCH)
    .bind(DeviceStatus::Revoked)
    .bind(DeviceStatus::Expired)
    .fetch_all(&mut *tx)
    .await?;
    for id in &old {
        for sql in [
            "DELETE FROM dae_requests WHERE device_id = ?1",
            "DELETE FROM sessions WHERE device_id = ?1",
            "DELETE FROM approvals WHERE device_id = ?1",
            "DELETE FROM download_tokens WHERE device_id = ?1",
            "UPDATE devices SET replaces_device_id = NULL WHERE replaces_device_id = ?1",
        ] {
            sqlx::query(sql).bind(id).execute(&mut *tx).await?;
        }
        r.purged_devices += sqlx::query("DELETE FROM devices WHERE id = ?1")
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    }
    r.purged_outbox = sqlx::query("DELETE FROM outbox WHERE COALESCE(sent_at, dead_at) <= ?1")
        .bind(now - OUTBOX_KEEP_MS)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    r.purged_audit = sqlx::query("DELETE FROM audit_log WHERE ts <= ?1")
        .bind(audit_cut)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    tx.commit().await
}

/// Design §2.9 / §8.6: "your credentials expire in 14 (3) days", once each. A reminder
/// whose moment had already passed when the device was issued (a credential shorter than
/// the threshold) is skipped, as is a device that a rotation already replaces. When both
/// are due (a missed 14-day window), only the 3-day one is sent.
async fn remind_expiring(pool: &SqlitePool, cfg: &Config, now: i64) -> Result<u64, sqlx::Error> {
    let mut n = 0;
    for (days, column) in REMINDERS {
        let window = days * DAY_MS;
        // `column` is one of two constants.
        let select = match column {
            "remind3_at" => {
                "SELECT d.id, d.user_id, d.login_name, d.label, d.expires_at FROM devices d \
                 WHERE d.status = ?4 AND d.remind3_at IS NULL AND d.expires_at > ?1 \
                 AND d.expires_at - ?2 <= ?1 AND d.expires_at - d.created_at > ?2 \
                 AND NOT EXISTS (SELECT 1 FROM devices n WHERE n.replaces_device_id = d.id \
                   AND n.status IN (?4, ?5)) LIMIT ?3"
            }
            _ => {
                "SELECT d.id, d.user_id, d.login_name, d.label, d.expires_at FROM devices d \
                 WHERE d.status = ?4 AND d.remind14_at IS NULL AND d.remind3_at IS NULL \
                 AND d.expires_at > ?1 AND d.expires_at - ?2 <= ?1 AND d.expires_at - d.created_at > ?2 \
                 AND NOT EXISTS (SELECT 1 FROM devices n WHERE n.replaces_device_id = d.id \
                   AND n.status IN (?4, ?5)) LIMIT ?3"
            }
        };
        let rows: Vec<(Uuid, Uuid, String, String, i64)> = sqlx::query_as(select)
            .bind(now)
            .bind(window)
            .bind(BATCH)
            .bind(DeviceStatus::Active)
            .bind(DeviceStatus::PendingAdmin)
            .fetch_all(pool)
            .await?;
        if rows.is_empty() {
            continue;
        }
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        for (id, owner, login_name, label, expires_at) in rows {
            let update = if column == "remind3_at" {
                "UPDATE devices SET remind3_at = ?2, remind14_at = COALESCE(remind14_at, ?2) WHERE id = ?1"
            } else {
                "UPDATE devices SET remind14_at = ?2 WHERE id = ?1"
            };
            sqlx::query(update).bind(id).bind(now).execute(&mut *tx).await?;
            let Some(user) = users::get(&mut tx, owner).await? else {
                continue;
            };
            crate::outbox::enqueue(
                &mut tx,
                cfg,
                crate::config::NotifyEvent::CredentialExpiring,
                (&user).into(),
                &json!({
                    "event": "credential_expiring",
                    "device_id": id.to_string(),
                    "login_name": login_name,
                    "label": label,
                    "user": user.login_base,
                    "expires_at": expires_at,
                    "days": days,
                    "at": now,
                }),
            )
            .await?;
            n += 1;
        }
        tx.commit().await?;
    }
    Ok(n)
}

async fn gauges(pool: &SqlitePool, now: i64) -> Result<(), sqlx::Error> {
    let by_status: Vec<(DeviceStatus, i64)> =
        sqlx::query_as("SELECT status, COUNT(*) FROM devices GROUP BY status")
            .fetch_all(pool)
            .await?;
    for status in DeviceStatus::ALL {
        let n = by_status.iter().find(|(s, _)| s == status).map_or(0, |(_, n)| *n);
        metrics::gauge!(names::DEVICES, "status" => status.as_str()).set(n as f64);
    }
    let approvals: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT a.device_id) FROM approvals a JOIN devices d ON d.id = a.device_id \
         WHERE a.revoked_at IS NULL AND a.expires_at > ?1 AND d.status = ?2",
    )
    .bind(now)
    .bind(DeviceStatus::Active)
    .fetch_one(pool)
    .await?;
    metrics::gauge!(names::APPROVALS_ACTIVE).set(approvals as f64);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(status: DeviceStatus, cred: i64, approval: Option<i64>, revoked: Option<i64>) -> OpenSession {
        OpenSession {
            id: Uuid::nil(),
            started_at: 100,
            status,
            credential_until: cred,
            revoked_at: (status == DeviceStatus::Revoked).then_some(500),
            approval_until: approval,
            approval_revoked_at: revoked,
        }
    }

    #[test]
    fn when_a_session_lost_its_right() {
        let now = 1_000;
        assert_eq!(
            ended(&s(DeviceStatus::Active, 5_000, Some(2_000), None), now),
            None
        );
        assert_eq!(
            ended(&s(DeviceStatus::Active, 5_000, Some(900), None), now),
            Some((900, Cause::ApprovalExpired))
        );
        assert_eq!(
            ended(&s(DeviceStatus::Active, 5_000, None, Some(800)), now),
            Some((800, Cause::ApprovalRevoked))
        );
        // A revoked approval after an older one that expired.
        assert_eq!(
            ended(&s(DeviceStatus::Active, 5_000, Some(700), Some(800)), now),
            Some((800, Cause::ApprovalRevoked))
        );
        assert_eq!(
            ended(&s(DeviceStatus::Active, 950, Some(2_000), None), now),
            Some((950, Cause::CredentialExpired))
        );
        assert_eq!(
            ended(&s(DeviceStatus::Revoked, 5_000, Some(2_000), None), now),
            Some((500, Cause::DeviceRevoked))
        );
        assert_eq!(
            ended(&s(DeviceStatus::Expired, 900, None, None), now),
            Some((900, Cause::CredentialExpired))
        );
        assert_eq!(
            ended(&s(DeviceStatus::Active, 5_000, None, None), now),
            Some((100, Cause::ApprovalExpired))
        );
    }
}
