/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Delivery of the outbox (design §8.6): email over SMTP and signed webhooks.
//!
//! A worker reads due rows every few seconds. A failed row is retried with exponential
//! backoff ([`backoff_ms`]: 30 s doubling up to 1 h) until `notify.retry_hours` (24 h) after
//! it was queued; then it is given up: `dead_at`, `ikepass_notify_dropped_total` and an
//! audit row `notify.give_up`. Permanent failures (bad address, 5xx to the message, an
//! endpoint no longer configured) are given up at once.

pub mod mail;
pub mod render;
pub mod webhook;

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::sync::Notify;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::config::{Config, Secrets};
use crate::domain::channel::Channel;
use crate::storage::now_ms;
use crate::telemetry::names;
use mail::{Failure, Mailer, Outgoing};

pub const FIRST_RETRY_MS: i64 = 30_000;
pub const MAX_RETRY_MS: i64 = 3_600_000;
const POLL: Duration = Duration::from_secs(5);
const BATCH: i64 = 32;
const WEBHOOK_TIMEOUT: Duration = Duration::from_secs(10);

/// Wait after the `attempts`-th failure (1-based): 30 s, 1 min, 2 min, ... capped at 1 h.
pub fn backoff_ms(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(20);
    (FIRST_RETRY_MS << shift).min(MAX_RETRY_MS)
}

/// The attempt times (ms after queueing) of a row that never succeeds, the last one included.
pub fn schedule(retry_window_ms: i64) -> Vec<i64> {
    let mut at = 0;
    let mut out = vec![0];
    for n in 1.. {
        at += backoff_ms(n);
        if at > retry_window_ms {
            break;
        }
        out.push(at);
    }
    out
}

pub struct Notifier {
    cfg: Arc<Config>,
    mailer: Option<Arc<dyn Mailer>>,
    webhooks: Vec<webhook::Target>,
    http: reqwest::Client,
    wake: Notify,
}

impl std::fmt::Debug for Notifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifier")
            .field("mail", &self.mailer.is_some())
            .field("webhooks", &self.webhooks)
            .finish_non_exhaustive()
    }
}

impl Notifier {
    pub fn new(cfg: Arc<Config>, secrets: &Secrets) -> Result<Self, String> {
        let ca = match &cfg.notify.ca_file {
            Some(p) => Some(std::fs::read(p).map_err(|e| format!("notify.ca_file {}: {e}", p.display()))?),
            None => None,
        };
        let hello = cfg.server.public_url.host_str().unwrap_or("localhost").to_owned();
        let mailer: Option<Arc<dyn Mailer>> = match &cfg.notify.smtp {
            Some(s) => Some(Arc::new(mail::Smtp::new(
                s,
                secrets.smtp_password.as_ref(),
                &cfg.vpn.display_name,
                &hello,
                ca.as_deref(),
            )?)),
            None => None,
        };
        let mut webhooks = Vec::new();
        for (w, secret) in cfg.notify.webhook.iter().zip(&secrets.webhook) {
            use secrecy::ExposeSecret as _;
            let key = webhook::key_from_secret(secret.expose_secret())
                .map_err(|e| format!("notify.webhook {}: {e}", webhook::host_of(w.url.as_str())))?;
            webhooks.push(webhook::Target::new(w.url.clone(), key));
        }
        crate::tls::install_default_provider();
        let mut builder = reqwest::Client::builder()
            .timeout(WEBHOOK_TIMEOUT)
            .connect_timeout(WEBHOOK_TIMEOUT)
            .user_agent(concat!("ikepass/", env!("CARGO_PKG_VERSION")))
            // A redirect would resend the signed body somewhere else.
            .redirect(reqwest::redirect::Policy::none())
            .https_only(true);
        if let Some(pem) = &ca {
            let certs =
                reqwest::Certificate::from_pem_bundle(pem).map_err(|e| format!("notify.ca_file: {e}"))?;
            builder = builder.tls_certs_only(certs);
        }
        let http = builder.build().map_err(|e| e.to_string())?;
        Ok(Self {
            cfg,
            mailer,
            webhooks,
            http,
            wake: Notify::new(),
        })
    }

    /// Replaces the mail transport (tests).
    pub fn with_mailer(mut self, m: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(m);
        self
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    async fn deliver(&self, row: &Row, now: i64) -> Result<(), Failure> {
        let payload: Value = serde_json::from_str(&row.payload)
            .map_err(|_| Failure::Permanent("unreadable payload".into()))?;
        match row.channel {
            Channel::Email => {
                let mailer = self
                    .mailer
                    .as_ref()
                    .ok_or_else(|| Failure::Permanent("smtp_not_configured".into()))?;
                let locale = row
                    .locale
                    .as_deref()
                    .and_then(crate::i18n::parse_tag)
                    .unwrap_or(self.cfg.server.default_locale);
                let (subject, body) = render::email(&self.cfg, locale, &row.event, &payload);
                let host = self.cfg.server.public_url.host_str().unwrap_or("localhost");
                let out = Outgoing {
                    message_id: format!("<{}@{host}>", row.id.simple()),
                    to: row.recipient.clone(),
                    subject,
                    body,
                };
                mailer.send(&out).await
            }
            Channel::Webhook => {
                let target = self
                    .webhooks
                    .iter()
                    .find(|w| w.url.as_str() == row.recipient)
                    .ok_or_else(|| Failure::Permanent("webhook_not_configured".into()))?;
                let body = render::webhook_body(&row.event, row.created_at, &payload);
                let msg_id = format!("msg_{}", row.id.simple());
                let ts = now / 1000;
                let sig = target.sign(&msg_id, ts, &body);
                let resp = self
                    .http
                    .post(target.url.clone())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .header("webhook-id", &msg_id)
                    .header("webhook-timestamp", ts.to_string())
                    .header("webhook-signature", sig)
                    .body(body)
                    .send()
                    .await
                    .map_err(|e| {
                        let kind = if e.is_timeout() {
                            "timeout"
                        } else if e.is_connect() {
                            "connect"
                        } else {
                            "request"
                        };
                        Failure::Retry(kind.into())
                    })?;
                let status = resp.status();
                if status.is_success() {
                    Ok(())
                } else {
                    // 4xx other than 408/429 still retries: the receiver may be misconfigured
                    // for a while (Standard Webhooks retries every non-2xx).
                    Err(Failure::Retry(format!("http_{}", status.as_u16())))
                }
            }
        }
    }

    /// Delivers every row due at `now` and records the results. Returns what happened.
    pub async fn process_due(self: &Arc<Self>, pool: &SqlitePool, now: i64) -> Result<Pass, sqlx::Error> {
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT id, channel, event, recipient, locale, payload, created_at, attempts FROM outbox \
             WHERE sent_at IS NULL AND dead_at IS NULL AND next_attempt_at <= ?1 \
             ORDER BY next_attempt_at LIMIT ?2",
        )
        .bind(now)
        .bind(BATCH)
        .fetch_all(pool)
        .await?;
        let mut pass = Pass::default();
        let mut tasks = JoinSet::new();
        for row in rows {
            let me = self.clone();
            tasks.spawn(async move {
                let r = me.deliver(&row, now).await;
                (row, r)
            });
        }
        while let Some(joined) = tasks.join_next().await {
            let Ok((row, result)) = joined else {
                continue;
            };
            self.record(pool, &row, result, now, &mut pass).await?;
        }
        Ok(pass)
    }

    async fn record(
        &self,
        pool: &SqlitePool,
        row: &Row,
        result: Result<(), Failure>,
        now: i64,
        pass: &mut Pass,
    ) -> Result<(), sqlx::Error> {
        let channel = row.channel.as_str();
        let attempts = row.attempts + 1;
        let error = match result {
            Ok(()) => {
                metrics::counter!(names::NOTIFY_SENT_TOTAL, "channel" => channel).increment(1);
                sqlx::query("UPDATE outbox SET sent_at = ?2, attempts = ?3, last_error = NULL WHERE id = ?1")
                    .bind(row.id)
                    .bind(now)
                    .bind(attempts)
                    .execute(pool)
                    .await?;
                pass.sent += 1;
                return Ok(());
            }
            Err(e) => e,
        };
        metrics::counter!(names::NOTIFY_FAILURES_TOTAL, "channel" => channel).increment(1);
        let (permanent, msg) = match error {
            Failure::Permanent(m) => (true, m),
            Failure::Retry(m) => (false, m),
        };
        let window = i64::from(self.cfg.notify.retry_hours) * 3_600_000;
        let next = now + backoff_ms(u32::try_from(attempts).unwrap_or(u32::MAX));
        if !permanent && next <= row.created_at + window {
            tracing::warn!(id = %row.id, channel, event = %row.event, error = %msg, attempts, "notification failed; will retry");
            sqlx::query(
                "UPDATE outbox SET attempts = ?2, last_error = ?3, next_attempt_at = ?4 WHERE id = ?1",
            )
            .bind(row.id)
            .bind(attempts)
            .bind(&msg)
            .bind(next)
            .execute(pool)
            .await?;
            pass.retried += 1;
            return Ok(());
        }
        tracing::error!(id = %row.id, channel, event = %row.event, error = %msg, attempts, "notification given up");
        metrics::counter!(names::NOTIFY_DROPPED_TOTAL, "channel" => channel).increment(1);
        let recipient = if row.channel == Channel::Webhook {
            webhook::host_of(&row.recipient)
        } else {
            row.recipient.clone()
        };
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("UPDATE outbox SET attempts = ?2, last_error = ?3, dead_at = ?4 WHERE id = ?1")
            .bind(row.id)
            .bind(attempts)
            .bind(&msg)
            .bind(now)
            .execute(&mut *tx)
            .await?;
        audit::append(
            &mut tx,
            &Entry::new(Actor::System, "notify.give_up", AuditResult::Fail)
                .target(row.id.to_string())
                .details(json!({
                    "outbox_id": row.id.to_string(),
                    "event": row.event,
                    "channel": channel,
                    "recipient": recipient,
                    "attempts": attempts,
                    "error": msg,
                    "permanent": permanent,
                })),
        )
        .await?;
        tx.commit().await?;
        pass.dropped += 1;
        Ok(())
    }
}

#[derive(Debug, sqlx::FromRow)]
struct Row {
    id: Uuid,
    channel: Channel,
    event: String,
    recipient: String,
    locale: Option<String>,
    payload: String,
    created_at: i64,
    attempts: i64,
}

/// What one [`Notifier::process_due`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Pass {
    pub sent: u32,
    pub retried: u32,
    pub dropped: u32,
}

/// Background task.
pub async fn run(notifier: Arc<Notifier>, pool: SqlitePool) {
    loop {
        if let Err(e) = notifier.process_due(&pool, now_ms()).await {
            tracing::warn!(error = %e, "notification pass failed");
        }
        tokio::select! {
            () = notifier.wake.notified() => {}
            () = tokio::time::sleep(POLL) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_and_caps() {
        let first: Vec<i64> = (1..=9).map(backoff_ms).collect();
        assert_eq!(
            first,
            [
                30_000, 60_000, 120_000, 240_000, 480_000, 960_000, 1_920_000, 3_600_000, 3_600_000
            ]
        );
        assert_eq!(backoff_ms(u32::MAX), MAX_RETRY_MS);
    }

    #[test]
    fn twenty_four_hours_of_retries() {
        let day = 24 * 3_600_000;
        let s = schedule(day);
        // 0, 30 s, 1.5 min, ... 63.5 min, then hourly.
        assert_eq!(s[..4], [0, 30_000, 90_000, 210_000]);
        assert!(*s.last().unwrap() <= day);
        assert!(s.last().unwrap() + MAX_RETRY_MS > day);
        assert_eq!(s.len(), 30, "{s:?}");
    }
}
