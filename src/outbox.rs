//! Notification queue (design §8.6). M1 only enqueues; delivery and retries arrive in M5.

use serde_json::Value;
use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::config::{NotifyConfig, NotifyEvent};
use crate::storage::now_ms;

pub fn event_name(e: NotifyEvent) -> &'static str {
    match e {
        NotifyEvent::DeviceIssued => "device_issued",
        NotifyEvent::DeviceRevoked => "device_revoked",
        NotifyEvent::CredentialExpiring => "credential_expiring",
        NotifyEvent::PendingAdmin => "pending_admin",
        NotifyEvent::ApprovalCreated => "approval_created",
        NotifyEvent::FlagRaised => "flag_raised",
        NotifyEvent::DaeFailed => "dae_failed",
    }
}

async fn insert(
    conn: &mut SqliteConnection,
    channel: &str,
    event: NotifyEvent,
    recipient: &str,
    payload: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO outbox (id, channel, event, recipient, payload, created_at, next_attempt_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
    )
    .bind(Uuid::now_v7())
    .bind(channel)
    .bind(event_name(event))
    .bind(recipient)
    .bind(payload)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Queues `event` for the user (when they have an email and the event is enabled for users),
/// the admin addresses and every webhook (when enabled for admins). The payload must not
/// contain secrets. Returns the number of rows queued.
pub async fn enqueue(
    conn: &mut SqliteConnection,
    cfg: &NotifyConfig,
    event: NotifyEvent,
    user_email: Option<&str>,
    payload: &Value,
) -> Result<usize, sqlx::Error> {
    let now = now_ms();
    let body = payload.to_string();
    let mut n = 0;
    if cfg.notify_user_on.contains(&event)
        && let Some(email) = user_email
    {
        insert(conn, "email", event, email, &body, now).await?;
        n += 1;
    }
    if cfg.notify_admin_on.contains(&event) {
        for email in &cfg.admin_emails {
            insert(conn, "email", event, email, &body, now).await?;
            n += 1;
        }
        for w in &cfg.webhook {
            insert(conn, "webhook", event, w.url.as_str(), &body, now).await?;
            n += 1;
        }
    }
    Ok(n)
}
