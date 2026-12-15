/*
 * chrono-ikepass
 * approvals.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Per-device approvals (design §2.3, §2.5).
//!
//! An approval is a row with an end time. A device can connect while it is active, its
//! credential is valid and at least one unrevoked approval has not ended. Approving
//! again adds a row; revoking ends every live row and disconnects the device's sessions.

use serde_json::json;
use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::audit::{self, AuditResult, Entry};
use crate::config::{Config, NotifyEvent, PolicyConfig};
use crate::dae::{self, Cause};
use crate::devices::Context;
use crate::domain::device::DeviceStatus;
use crate::domain::purpose::Purpose;
use crate::http::session::Session;
use crate::outbox;
use crate::storage::now_ms;

#[derive(Debug, thiserror::Error)]
pub enum ApprovalError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("device not found")]
    NotFound,
    #[error("device is not active")]
    NotActive,
    #[error("no VPN class for this user")]
    NoVpnClass,
}

/// How strict a re-authentication policy is: `None` = `prompt=login`, `Some(n)` = `max_age=n`.
fn strictness(max_age_secs: u32) -> Option<u32> {
    (max_age_secs > 0).then_some(max_age_secs)
}

/// True when a step-up done for issuance also meets the approval policy: issuance asks
/// for `prompt=login`, or for a `max_age` no longer than the approval's. `acr_values` is
/// shared by both.
pub fn issuance_covers_approval(p: &PolicyConfig) -> bool {
    match (
        strictness(p.issuance_max_age_secs),
        strictness(p.approval_max_age_secs),
    ) {
        (None, _) => true,
        (Some(_), None) => false,
        (Some(issue), Some(approve)) => issue <= approve,
    }
}

/// The session's recent step-up allows approving: one done for approval, or one done for
/// issuance under a policy at least as strict.
pub fn session_may_approve(s: &Session, p: &PolicyConfig, now: i64) -> bool {
    s.is_fresh_for(Purpose::Approve, now)
        || (s.is_fresh_for(Purpose::Issue, now) && issuance_covers_approval(p))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Created {
    pub id: Uuid,
    pub expires_at: i64,
}

/// Inserts an approval ending at `min(now + hours, credential_expires_at)` and audits
/// `approval.create`. The caller checked the device and the step-up.
pub async fn grant(
    conn: &mut SqliteConnection,
    ctx: &Context<'_>,
    device_id: Uuid,
    credential_expires_at: i64,
    vpn_class: &str,
    hours: u32,
    now: i64,
) -> Result<Created, sqlx::Error> {
    let expires_at = (now + i64::from(hours) * 3_600_000).min(credential_expires_at);
    let id = Uuid::now_v7();
    let amr = serde_json::to_string(&ctx.amr).unwrap_or_else(|_| "[]".into());
    sqlx::query(
        "INSERT INTO approvals (id, device_id, created_at, expires_at, auth_time, acr, amr, vpn_class, ip, \
         country, asn) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )
    .bind(id)
    .bind(device_id)
    .bind(now)
    .bind(expires_at)
    .bind(ctx.auth_time.map(|t| t * 1000))
    .bind(&ctx.acr)
    .bind(&amr)
    .bind(vpn_class)
    .bind(&ctx.ip)
    .bind(&ctx.geo.country)
    .bind(&ctx.geo.asn)
    .execute(&mut *conn)
    .await?;
    let (actor, actor_id) = ctx.audit_actor();
    audit::append(
        conn,
        &Entry::new(actor, "approval.create", AuditResult::Ok)
            .actor(actor_id)
            .target(device_id.to_string())
            .ip(ctx.ip.clone())
            .details(json!({
                "device_id": device_id.to_string(),
                "approval_id": id.to_string(),
                "expires_at": expires_at,
                "auth_time": ctx.auth_time,
                "acr": ctx.acr,
                "amr": ctx.amr,
                "vpn_class": vpn_class,
                "country": ctx.geo.country,
                "asn": ctx.geo.asn,
            })),
    )
    .await?;
    Ok(Created { id, expires_at })
}

/// `POST /devices/{id}/approve`: a new approval for an active device of `ctx.user`.
/// Run inside `BEGIN IMMEDIATE`. Existing approvals are left to end on their own; the
/// newest end wins (design §2.5).
pub async fn approve(
    conn: &mut SqliteConnection,
    cfg: &Config,
    ctx: &Context<'_>,
    device_id: Uuid,
) -> Result<Created, ApprovalError> {
    approve_for(conn, cfg, ctx, device_id, cfg.policy.approval_hours).await
}

/// [`approve`] for `hours` (at most the credential's end). `ikepass admin device issue
/// --approve-hours` uses it with an hours value checked against the policy.
pub async fn approve_for(
    conn: &mut SqliteConnection,
    cfg: &Config,
    ctx: &Context<'_>,
    device_id: Uuid,
    hours: u32,
) -> Result<Created, ApprovalError> {
    let now = now_ms();
    let row: Option<(DeviceStatus, i64, String)> =
        sqlx::query_as("SELECT status, expires_at, login_name FROM devices WHERE id = ?1 AND user_id = ?2")
            .bind(device_id)
            .bind(ctx.user.id)
            .fetch_optional(&mut *conn)
            .await?;
    let (status, credential_expires_at, login_name) = row.ok_or(ApprovalError::NotFound)?;
    if status != DeviceStatus::Active || credential_expires_at <= now {
        return Err(ApprovalError::NotActive);
    }
    let class = ctx.user.vpn_class.clone().ok_or(ApprovalError::NoVpnClass)?;
    let created = grant(conn, ctx, device_id, credential_expires_at, &class, hours, now).await?;
    outbox::enqueue(
        conn,
        cfg,
        NotifyEvent::ApprovalCreated,
        ctx.user.into(),
        &json!({
            "event": "approval_created",
            "device_id": device_id.to_string(),
            "login_name": login_name,
            "user": ctx.user.login_base,
            "expires_at": created.expires_at,
            "at": now,
        }),
    )
    .await?;
    Ok(created)
}

/// `POST /devices/{id}/approval/revoke`: ends every live approval of the device and
/// queues a Disconnect-Request for its open sessions. The device stays active.
/// Idempotent: returns how many approvals were ended (0 = nothing to do).
pub async fn revoke(
    conn: &mut SqliteConnection,
    ctx: &Context<'_>,
    device_id: Uuid,
) -> Result<u64, ApprovalError> {
    let now = now_ms();
    let exists: Option<i64> = sqlx::query_scalar("SELECT 1 FROM devices WHERE id = ?1 AND user_id = ?2")
        .bind(device_id)
        .bind(ctx.user.id)
        .fetch_optional(&mut *conn)
        .await?;
    exists.ok_or(ApprovalError::NotFound)?;
    let ended = sqlx::query(
        "UPDATE approvals SET revoked_at = ?2 WHERE device_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
    )
    .bind(device_id)
    .bind(now)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    if ended == 0 {
        return Ok(0);
    }
    let queued = dae::enqueue_device(conn, device_id, Cause::ApprovalRevoked).await?;
    let (actor, actor_id) = ctx.audit_actor();
    audit::append(
        conn,
        &Entry::new(actor, "approval.revoke", AuditResult::Ok)
            .actor(actor_id)
            .target(device_id.to_string())
            .ip(ctx.ip.clone())
            .details(json!({
                "device_id": device_id.to_string(),
                "approvals": ended,
                "dae_queued": queued,
            })),
    )
    .await?;
    Ok(ended)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(issue: u32, approve: u32) -> PolicyConfig {
        PolicyConfig {
            issuance_max_age_secs: issue,
            approval_max_age_secs: approve,
            ..PolicyConfig::default()
        }
    }

    #[test]
    fn issuance_step_up_covers_approval_only_when_as_strict() {
        assert!(issuance_covers_approval(&policy(0, 0)));
        assert!(issuance_covers_approval(&policy(0, 600)));
        assert!(issuance_covers_approval(&policy(300, 600)));
        assert!(issuance_covers_approval(&policy(600, 600)));
        assert!(!issuance_covers_approval(&policy(900, 600)));
        assert!(!issuance_covers_approval(&policy(600, 0)));
    }

    fn session(purpose: Option<Purpose>, fresh_until: Option<i64>) -> Session {
        Session {
            id: Uuid::nil(),
            user_id: Uuid::nil(),
            csrf_token: String::new(),
            is_admin: false,
            auth_time: Some(1),
            acr: None,
            amr: "[]".into(),
            fresh_purpose: purpose,
            fresh_until,
            last_seen_at: 0,
            expires_at: 0,
        }
    }

    #[test]
    fn which_sessions_may_approve() {
        let p = policy(0, 0);
        let now = 1_000;
        assert!(session_may_approve(
            &session(Some(Purpose::Approve), Some(2_000)),
            &p,
            now
        ));
        assert!(session_may_approve(
            &session(Some(Purpose::Issue), Some(2_000)),
            &p,
            now
        ));
        assert!(!session_may_approve(
            &session(Some(Purpose::Approve), Some(1_000)),
            &p,
            now
        ));
        assert!(!session_may_approve(&session(None, None), &p, now));
        let loose_issue = policy(900, 0);
        assert!(!session_may_approve(
            &session(Some(Purpose::Issue), Some(2_000)),
            &loose_issue,
            now
        ));
        assert!(session_may_approve(
            &session(Some(Purpose::Approve), Some(2_000)),
            &loose_issue,
            now
        ));
    }
}
