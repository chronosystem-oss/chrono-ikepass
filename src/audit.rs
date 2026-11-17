//! Append-only, hash-chained audit log (design §8.3).
//!
//! `hash = SHA-256(prev_hash || canonical(row))`. The canonical form length-prefixes
//! every field so that no two different rows encode to the same bytes.

use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{SqliteConnection, SqlitePool};

use crate::storage::now_ms;

pub const GENESIS: [u8; 32] = [0u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Actor {
    User,
    Admin,
    System,
    Radius,
    Api,
}

impl Actor {
    pub fn as_str(self) -> &'static str {
        match self {
            Actor::User => "user",
            Actor::Admin => "admin",
            Actor::System => "system",
            Actor::Radius => "radius",
            Actor::Api => "api",
        }
    }
}

/// One audit row before it is chained. Never put secrets, tokens or codes in `details`.
#[derive(Debug, Clone)]
pub struct Entry {
    pub actor_type: Actor,
    pub actor_id: Option<String>,
    pub action: &'static str,
    pub target: Option<String>,
    pub result: &'static str,
    pub ip: Option<String>,
    pub details: Value,
}

impl Entry {
    pub fn new(actor_type: Actor, action: &'static str, result: &'static str) -> Self {
        Self {
            actor_type,
            actor_id: None,
            action,
            target: None,
            result,
            ip: None,
            details: Value::Object(Default::default()),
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

#[allow(clippy::too_many_arguments)]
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
        e.result,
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
    .bind(e.result)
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
/// Returns the number of rows checked. `ikepass audit verify` (M5) builds on this.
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
                &Entry::new(Actor::User, "test", "ok")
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
