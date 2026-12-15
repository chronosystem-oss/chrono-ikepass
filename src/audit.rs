/*
 * chrono-ikepass
 * audit.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Append-only, hash-chained audit log (design §8.3).
//!
//! `hash = SHA-256(prev_hash || canonical(row))`. The canonical form length-prefixes
//! every field so that no two different rows encode to the same bytes.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};

use crate::domain::text_enum::text_enum;
use crate::storage::now_ms;

pub const GENESIS: [u8; 32] = [0u8; 32];

text_enum! {
    /// Who did it. The spellings are the `audit_log.actor_type` CHECK values.
    pub enum Actor {
        User = "user",
        Admin = "admin",
        System = "system",
        Radius = "radius",
        Api = "api",
        /// `ikepass admin device ...` on the host; `actor_id` is the operator's login name.
        Cli = "cli",
    }
}

text_enum! {
    /// How the action ended.
    pub enum AuditResult {
        Ok = "ok",
        Fail = "fail",
        /// A RADIUS Access-Reject.
        Reject = "reject",
    }
}

impl AuditResult {
    /// `Ok` or `Fail`.
    #[must_use]
    pub const fn from_success(ok: bool) -> Self {
        if ok { Self::Ok } else { Self::Fail }
    }
}

/// One audit row before it is chained. Never put secrets, tokens or codes in `details`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub actor_type: Actor,
    pub actor_id: Option<String>,
    pub action: &'static str,
    pub target: Option<String>,
    pub result: AuditResult,
    pub ip: Option<String>,
    pub details: Value,
}

impl Entry {
    pub fn new(actor_type: Actor, action: &'static str, result: AuditResult) -> Self {
        Self {
            actor_type,
            actor_id: None,
            action,
            target: None,
            result,
            ip: None,
            details: Value::Object(serde_json::Map::new()),
        }
    }
    pub fn actor(mut self, id: impl Into<String>) -> Self {
        self.actor_id = Some(id.into());
        self
    }
    pub fn target(mut self, t: impl Into<String>) -> Self {
        self.target = Some(t.into());
        self
    }
    pub fn ip(mut self, ip: Option<String>) -> Self {
        self.ip = ip;
        self
    }
    pub fn details(mut self, d: Value) -> Self {
        self.details = d;
        self
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "one plain value per hashed column; a struct would only rename them"
)]
fn canonical(
    ts: i64,
    actor_type: &str,
    actor_id: Option<&str>,
    action: &str,
    target: Option<&str>,
    result: &str,
    ip: Option<&str>,
    details: &str,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(128 + details.len());
    out.extend_from_slice(&ts.to_be_bytes());
    let mut field = |v: Option<&str>| match v {
        None => out.push(0),
        Some(s) => {
            out.push(1);
            out.extend_from_slice(&u32::try_from(s.len()).unwrap_or(u32::MAX).to_be_bytes());
            out.extend_from_slice(s.as_bytes());
        }
    };
    field(Some(actor_type));
    field(actor_id);
    field(Some(action));
    field(target);
    field(Some(result));
    field(ip);
    field(Some(details));
    out
}

fn chain(prev: &[u8], row: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prev);
    h.update(row);
    h.finalize().into()
}

/// Appends inside the caller's write transaction (`BEGIN IMMEDIATE`), so the
/// previous hash cannot change between the read and the insert.
pub async fn append(conn: &mut SqliteConnection, e: &Entry) -> Result<(), sqlx::Error> {
    let prev: Option<Vec<u8>> = sqlx::query_scalar("SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1")
        .fetch_optional(&mut *conn)
        .await?;
    let prev = prev.unwrap_or_else(|| GENESIS.to_vec());
    let ts = now_ms();
    let details = e.details.to_string();
    let row = canonical(
        ts,
        e.actor_type.as_str(),
        e.actor_id.as_deref(),
        e.action,
        e.target.as_deref(),
        e.result.as_str(),
        e.ip.as_deref(),
        &details,
    );
    let hash = chain(&prev, &row);
    sqlx::query(
        "INSERT INTO audit_log (ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
    )
    .bind(ts)
    .bind(e.actor_type.as_str())
    .bind(e.actor_id.as_deref())
    .bind(e.action)
    .bind(e.target.as_deref())
    .bind(e.result.as_str())
    .bind(e.ip.as_deref())
    .bind(&details)
    .bind(prev)
    .bind(hash.as_slice())
    .execute(&mut *conn)
    .await?;
    Ok(())
}

/// Appends in its own transaction.
pub async fn record(pool: &SqlitePool, e: &Entry) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    append(&mut tx, e).await?;
    tx.commit().await
}

/// A stored row as shown by the admin UI, the CSV export, the API and the JSON Lines export.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct Row {
    pub seq: i64,
    pub ts: i64,
    pub actor_type: String,
    pub actor_id: Option<String>,
    pub action: String,
    pub target: Option<String>,
    pub result: String,
    pub ip: Option<String>,
    pub details: String,
    pub hash: Vec<u8>,
}

impl Row {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "seq": self.seq,
            "ts": crate::notify::render::rfc3339_ms(self.ts),
            "actor_type": self.actor_type,
            "actor_id": self.actor_id,
            "action": self.action,
            "target": self.target,
            "result": self.result,
            "ip": self.ip,
            "details": serde_json::from_str::<Value>(&self.details).unwrap_or(Value::Null),
            "hash": hex::encode(&self.hash),
        })
    }
}

/// Filters of the admin audit view and API. Empty strings mean "any".
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// Rows with `seq` greater than this (API paging).
    pub after_seq: Option<i64>,
    /// Rows with `seq` less than this (UI paging, newest first).
    pub before_seq: Option<i64>,
    /// Exact action, or a prefix ending in `.` (`device.`).
    pub action: String,
    pub actor: String,
    pub target: String,
    pub result: String,
    pub from_ms: Option<i64>,
    pub to_ms: Option<i64>,
    pub limit: i64,
    /// Oldest first (API, export) instead of newest first (UI).
    pub ascending: bool,
}

pub async fn list(pool: &SqlitePool, f: &Filter) -> Result<Vec<Row>, sqlx::Error> {
    let (action_exact, action_prefix) = match f.action.strip_suffix('.') {
        Some(p) if !p.is_empty() => (String::new(), format!("{p}.")),
        _ => (f.action.clone(), String::new()),
    };
    macro_rules! select {
        ($order:literal) => {
            concat!(
                "SELECT seq, ts, actor_type, actor_id, action, target, result, ip, details, hash FROM audit_log ",
                "WHERE (?1 IS NULL OR seq > ?1) AND (?2 IS NULL OR seq < ?2) ",
                "AND (?3 = '' OR action = ?3) AND (?4 = '' OR substr(action, 1, length(?4)) = ?4) ",
                "AND (?5 = '' OR actor_id = ?5) AND (?6 = '' OR target = ?6) AND (?7 = '' OR result = ?7) ",
                "AND (?8 IS NULL OR ts >= ?8) AND (?9 IS NULL OR ts < ?9) ORDER BY seq ",
                $order,
                " LIMIT ?10"
            )
        };
    }
    let sql = if f.ascending {
        select!("ASC")
    } else {
        select!("DESC")
    };
    sqlx::query_as(sql)
        .bind(f.after_seq)
        .bind(f.before_seq)
        .bind(action_exact)
        .bind(action_prefix)
        .bind(&f.actor)
        .bind(&f.target)
        .bind(&f.result)
        .bind(f.from_ms)
        .bind(f.to_ms)
        .bind(f.limit.clamp(1, 10_000))
        .fetch_all(pool)
        .await
}

/// Rows of `devices` and `approvals` that have no audit row creating them (threat-model:
/// an approval written straight into the database). Only rows newer than the oldest audit
/// row still kept are checked, since retention may have removed the older audit rows.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Orphans {
    pub devices: Vec<String>,
    pub approvals: Vec<String>,
}

impl Orphans {
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty() && self.approvals.is_empty()
    }
}

pub async fn cross_check(pool: &SqlitePool) -> Result<Orphans, sqlx::Error> {
    let oldest: Option<i64> = sqlx::query_scalar("SELECT MIN(ts) FROM audit_log")
        .fetch_one(pool)
        .await?;
    let Some(oldest) = oldest else {
        // No audit rows at all: every remaining row is unexplained.
        return cross_check_since(pool, i64::MIN).await;
    };
    cross_check_since(pool, oldest).await
}

async fn cross_check_since(pool: &SqlitePool, since: i64) -> Result<Orphans, sqlx::Error> {
    let devices: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT d.id FROM devices d WHERE d.created_at >= ?1 AND NOT EXISTS (SELECT 1 FROM audit_log a \
         WHERE a.action = 'device.issue' AND a.target = lower(\
           substr(hex(d.id), 1, 8) || '-' || substr(hex(d.id), 9, 4) || '-' || substr(hex(d.id), 13, 4) || '-' || \
           substr(hex(d.id), 17, 4) || '-' || substr(hex(d.id), 21, 12))) ORDER BY d.created_at",
    )
    .bind(since)
    .fetch_all(pool)
    .await?;
    let approvals: Vec<uuid::Uuid> = sqlx::query_scalar(
        "SELECT p.id FROM approvals p WHERE p.created_at >= ?1 AND NOT EXISTS (SELECT 1 FROM audit_log a \
         WHERE a.action = 'approval.create' AND json_extract(a.details, '$.approval_id') = lower(\
           substr(hex(p.id), 1, 8) || '-' || substr(hex(p.id), 9, 4) || '-' || substr(hex(p.id), 13, 4) || '-' || \
           substr(hex(p.id), 17, 4) || '-' || substr(hex(p.id), 21, 12))) ORDER BY p.created_at",
    )
    .bind(since)
    .fetch_all(pool)
    .await?;
    Ok(Orphans {
        devices: devices.iter().map(ToString::to_string).collect(),
        approvals: approvals.iter().map(ToString::to_string).collect(),
    })
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("audit_log seq {0}: prev_hash does not match the previous row")]
    BrokenLink(i64),
    #[error("audit_log seq {0}: hash does not match the row contents")]
    BadHash(i64),
}

/// Walks the chain from the oldest remaining row (retention may have removed older ones).
/// Returns the number of rows checked. Used by `ikepass audit verify`.
pub async fn verify(pool: &SqlitePool) -> Result<u64, VerifyError> {
    type Row = (
        i64,
        i64,
        String,
        Option<String>,
        String,
        Option<String>,
        String,
        Option<String>,
        String,
        Vec<u8>,
        Vec<u8>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT seq, ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash \
         FROM audit_log ORDER BY seq",
    )
    .fetch_all(pool)
    .await?;
    let mut prev: Option<Vec<u8>> = None;
    let mut n = 0;
    for (seq, ts, actor_type, actor_id, action, target, result, ip, details, prev_hash, hash) in rows {
        if let Some(p) = &prev
            && *p != prev_hash
        {
            return Err(VerifyError::BrokenLink(seq));
        }
        let row = canonical(
            ts,
            &actor_type,
            actor_id.as_deref(),
            &action,
            target.as_deref(),
            &result,
            ip.as_deref(),
            &details,
        );
        if chain(&prev_hash, &row).as_slice() != hash.as_slice() {
            return Err(VerifyError::BadHash(seq));
        }
        prev = Some(hash);
        n += 1;
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    #[test]
    fn actor_spellings_match_the_database_check() {
        use crate::domain::text_enum::{check_values, spellings};
        let sql = include_str!("../migrations/sqlite/0007_audit_actor_cli.sql");
        assert_eq!(check_values(sql, "actor_type"), spellings(super::Actor::ALL));
    }

    use super::*;

    #[test]
    fn canonical_is_unambiguous() {
        let a = canonical(1, "user", Some("ab"), "x", None, "ok", None, "{}");
        let b = canonical(1, "user", Some("a"), "bx", None, "ok", None, "{}");
        let c = canonical(1, "user", None, "x", Some(""), "ok", None, "{}");
        let d = canonical(1, "user", Some(""), "x", None, "ok", None, "{}");
        assert_ne!(a, b);
        assert_ne!(c, d);
    }

    #[tokio::test]
    async fn chain_verifies_and_detects_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = crate::config::StorageConfig {
            url: format!("sqlite://{}", dir.path().join("a.db").display()),
            auto_migrate: true,
            busy_timeout_ms: 1000,
            max_connections: 2,
        };
        let pool = crate::storage::connect(&cfg).await.unwrap();
        crate::storage::migrate(&pool).await.unwrap();
        assert_eq!(verify(&pool).await.unwrap(), 0);
        for i in 0..3 {
            record(
                &pool,
                &Entry::new(Actor::User, "test", AuditResult::Ok)
                    .actor(format!("u{i}"))
                    .details(serde_json::json!({ "i": i })),
            )
            .await
            .unwrap();
        }
        assert_eq!(verify(&pool).await.unwrap(), 3);
        let first: Vec<u8> = sqlx::query_scalar("SELECT prev_hash FROM audit_log ORDER BY seq LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(first, GENESIS.to_vec());

        // Retention removes the oldest row: the rest still verifies.
        sqlx::query("DELETE FROM audit_log WHERE seq = 1")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(verify(&pool).await.unwrap(), 2);

        // Rewriting a row (bypassing the trigger) breaks the chain.
        sqlx::query("DROP TRIGGER audit_log_no_update")
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE audit_log SET actor_id = 'mallory' WHERE seq = 2")
            .execute(&pool)
            .await
            .unwrap();
        assert!(matches!(verify(&pool).await, Err(VerifyError::BadHash(2))));
    }
}
