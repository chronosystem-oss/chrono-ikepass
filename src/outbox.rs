/*
 * chrono-ikepass
 * outbox.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Notification queue (design §8.6). Rows are written in the transaction of the change they
//! report and delivered by [`crate::notify`] after commit, with retries.

use serde_json::Value;
use sqlx::SqliteConnection;
use uuid::Uuid;

use crate::config::{Config, Locale, NotifyEvent};
use crate::domain::channel::Channel;
use crate::storage::now_ms;

pub const ALL_EVENTS: [NotifyEvent; 8] = [
    NotifyEvent::DeviceIssued,
    NotifyEvent::DeviceRevoked,
    NotifyEvent::CredentialExpiring,
    NotifyEvent::PendingAdmin,
    NotifyEvent::DeviceAllowed,
    NotifyEvent::ApprovalCreated,
    NotifyEvent::FlagRaised,
    NotifyEvent::DaeFailed,
];

pub fn event_name(e: NotifyEvent) -> &'static str {
    match e {
        NotifyEvent::DeviceIssued => "device_issued",
        NotifyEvent::DeviceRevoked => "device_revoked",
        NotifyEvent::CredentialExpiring => "credential_expiring",
        NotifyEvent::PendingAdmin => "pending_admin",
        NotifyEvent::DeviceAllowed => "device_allowed",
        NotifyEvent::ApprovalCreated => "approval_created",
        NotifyEvent::FlagRaised => "flag_raised",
        NotifyEvent::DaeFailed => "dae_failed",
    }
}

pub fn parse_event(s: &str) -> Option<NotifyEvent> {
    ALL_EVENTS.into_iter().find(|e| event_name(*e) == s)
}

/// The device owner as a recipient: the address from the `IdP` (verified only) and the
/// language of their last sign-in.
#[derive(Debug, Clone, Copy, Default)]
pub struct UserTo<'a> {
    pub email: Option<&'a str>,
    pub locale: Option<Locale>,
}

impl<'a> From<&'a crate::users::User> for UserTo<'a> {
    fn from(u: &'a crate::users::User) -> Self {
        Self {
            email: u.email.as_deref(),
            locale: u.locale,
        }
    }
}

async fn insert(
    conn: &mut SqliteConnection,
    channel: Channel,
    event: NotifyEvent,
    recipient: &str,
    locale: Option<Locale>,
    payload: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO outbox (id, channel, event, recipient, locale, payload, created_at, next_attempt_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
    )
    .bind(Uuid::now_v7())
    .bind(channel)
    .bind(event_name(event))
    .bind(recipient)
    .bind(locale.map(Locale::as_str))
    .bind(payload)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Queues `event` for the user (when they have an email and the event is enabled for users),
/// the admin addresses (when enabled for admins) and every webhook subscribed to it. Email
/// rows are queued only when SMTP is configured. The payload must not contain secrets.
/// Returns the number of rows queued.
pub async fn enqueue(
    conn: &mut SqliteConnection,
    cfg: &Config,
    event: NotifyEvent,
    user: UserTo<'_>,
    payload: &Value,
) -> Result<usize, sqlx::Error> {
    let n_cfg = &cfg.notify;
    let now = now_ms();
    let body = payload.to_string();
    let default = cfg.server.default_locale;
    let mut n = 0;
    let mail = n_cfg.smtp.is_some();
    if mail
        && n_cfg.notify_user_on.contains(&event)
        && let Some(email) = user.email
    {
        let locale = user.locale.unwrap_or(default);
        insert(conn, Channel::Email, event, email, Some(locale), &body, now).await?;
        n += 1;
    }
    if mail && n_cfg.notify_admin_on.contains(&event) {
        for email in &n_cfg.admin_emails {
            insert(conn, Channel::Email, event, email, Some(default), &body, now).await?;
            n += 1;
        }
    }
    for w in &n_cfg.webhook {
        let subscribed = match &w.events {
            Some(list) => list.contains(&event),
            None => n_cfg.notify_admin_on.contains(&event),
        };
        if subscribed {
            insert(conn, Channel::Webhook, event, w.url.as_str(), None, &body, now).await?;
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_names_round_trip() {
        for e in ALL_EVENTS {
            assert_eq!(parse_event(event_name(e)), Some(e));
            // Same spelling as the configuration.
            let v = serde_json::to_value(e).unwrap();
            assert_eq!(v, event_name(e));
        }
        assert_eq!(parse_event("nope"), None);
    }
}
