/*
 * chrono-ikepass
 * storage.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! SQLite storage (design §5). PostgreSQL is deferred; SQL is kept portable where practical.
//!
//! Conventions (see docs/dev-notes.md):
//! - ids are `UUIDv7` stored as 16-byte BLOBs
//! - timestamps are INTEGER Unix milliseconds, UTC

use std::path::PathBuf;

use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::config::StorageConfig;

mod text_enum;

pub static MIGRATOR: Migrator = sqlx::migrate!("./migrations/sqlite");

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("unsupported storage.url")]
    UnsupportedUrl,
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    #[error(
        "database schema is behind (applied {applied:?}, latest {latest}); run `ikepass migrate` or set storage.auto_migrate = true"
    )]
    Pending { applied: Option<i64>, latest: i64 },
}

/// Extracts the file path from `sqlite:///abs/path` or `sqlite:rel/path`.
pub fn sqlite_path(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("sqlite:")?;
    let rest = rest.strip_prefix("//").unwrap_or(rest);
    let path = rest.split('?').next().unwrap_or_default();
    if path.is_empty() || path.contains(":memory:") {
        return None;
    }
    Some(PathBuf::from(path))
}

pub async fn connect(cfg: &StorageConfig) -> Result<SqlitePool, StorageError> {
    let path = sqlite_path(&cfg.url).ok_or(StorageError::UnsupportedUrl)?;
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_millis(cfg.busy_timeout_ms));
    let pool = SqlitePoolOptions::new()
        .max_connections(cfg.max_connections)
        .connect_with(opts)
        .await?;
    Ok(pool)
}

pub async fn migrate(pool: &SqlitePool) -> Result<(), StorageError> {
    MIGRATOR.run(pool).await?;
    Ok(())
}

/// Fails when embedded migrations have not all been applied.
pub async fn ensure_migrated(pool: &SqlitePool) -> Result<(), StorageError> {
    let latest = MIGRATOR.iter().map(|m| m.version).max().unwrap_or(0);
    let applied: Option<i64> =
        sqlx::query_scalar("SELECT MAX(version) FROM _sqlx_migrations WHERE success = TRUE")
            .fetch_one(pool)
            .await
            .unwrap_or(None);
    if applied.unwrap_or(0) < latest {
        return Err(StorageError::Pending { applied, latest });
    }
    Ok(())
}

/// Proves the database accepts writes (used by `/readyz`).
pub async fn probe_write(pool: &SqlitePool) -> Result<(), StorageError> {
    let now = now_ms();
    sqlx::query(
        "INSERT INTO health_probe (id, checked_at) VALUES (1, ?1) \
         ON CONFLICT (id) DO UPDATE SET checked_at = excluded.checked_at",
    )
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

/// Removes expired short-lived rows and destroys unclaimed pickup payloads (design §5.5).
/// `session_idle_secs` is `[session] idle_secs`.
pub async fn purge_expired(pool: &SqlitePool, session_idle_secs: u32) -> Result<(), StorageError> {
    let now = now_ms();
    let day = 86_400_000;
    let idle = i64::from(session_idle_secs) * 1000;
    sqlx::query("DELETE FROM oidc_flows WHERE expires_at <= ?1")
        .bind(now)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM web_sessions WHERE expires_at <= ?1 OR last_seen_at <= ?2")
        .bind(now)
        .bind(now - idle)
        .execute(pool)
        .await?;
    sqlx::query(
        "UPDATE download_tokens SET payload_ct = NULL, payload_nonce = NULL, key_id = NULL          WHERE expires_at <= ?1 AND payload_ct IS NOT NULL",
    )
    .bind(now)
    .execute(pool)
    .await?;
    sqlx::query("DELETE FROM download_tokens WHERE expires_at <= ?1")
        .bind(now - day)
        .execute(pool)
        .await?;
    sqlx::query("DELETE FROM idempotency_keys WHERE expires_at <= ?1")
        .bind(now)
        .execute(pool)
        .await?;
    Ok(())
}

pub fn now_ms() -> i64 {
    let now = time::OffsetDateTime::now_utc();
    i64::try_from(now.unix_timestamp_nanos() / 1_000_000).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::device::{DeviceStatus, Os};

    #[test]
    fn sqlite_url_forms() {
        assert_eq!(
            sqlite_path("sqlite:///var/lib/ikepass/ikepass.db"),
            Some(PathBuf::from("/var/lib/ikepass/ikepass.db"))
        );
        assert_eq!(sqlite_path("sqlite:data/x.db"), Some(PathBuf::from("data/x.db")));
        assert_eq!(sqlite_path("sqlite://x.db?mode=rwc"), Some(PathBuf::from("x.db")));
        assert_eq!(sqlite_path("sqlite::memory:"), None);
        assert_eq!(sqlite_path("postgres://h/db"), None);
        assert_eq!(sqlite_path("sqlite://"), None);
    }

    async fn pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let cfg = StorageConfig {
            url: format!("sqlite://{}", dir.path().join("t.db").display()),
            auto_migrate: true,
            busy_timeout_ms: 1000,
            max_connections: 2,
        };
        let pool = connect(&cfg).await.unwrap();
        (dir, pool)
    }

    /// 0007 rebuilds `audit_log` to allow actor `cli`: rows, seq, hashes and the counter survive.
    #[tokio::test]
    async fn audit_log_rebuild_keeps_the_chain() {
        use crate::audit::{self, Actor, AuditResult, Entry};
        let (_d, pool) = pool().await;
        MIGRATOR.run_to(6, &pool).await.unwrap();
        for action in ["a.one", "a.two", "a.three"] {
            audit::record(&pool, &Entry::new(Actor::System, action, AuditResult::Ok))
                .await
                .unwrap();
        }
        // Retention removed the newest row too: the next seq must still be 4.
        sqlx::query("DELETE FROM audit_log WHERE seq = 3")
            .execute(&pool)
            .await
            .unwrap();
        let before: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert!(
            audit::record(&pool, &Entry::new(Actor::Cli, "x", AuditResult::Ok))
                .await
                .is_err(),
            "0006 refuses cli"
        );
        migrate(&pool).await.unwrap();
        let after: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT seq, hash FROM audit_log ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(before, after);
        audit::record(
            &pool,
            &Entry::new(Actor::Cli, "a.four", AuditResult::Ok).actor("op"),
        )
        .await
        .unwrap();
        let seq: i64 = sqlx::query_scalar("SELECT seq FROM audit_log WHERE action = 'a.four'")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(seq, 4);
        assert!(
            sqlx::query("UPDATE audit_log SET result = 'x'")
                .execute(&pool)
                .await
                .is_err(),
            "still append-only"
        );
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE tbl_name = 'audit_log' AND type IN ('index', 'trigger') \
             AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 3);
    }

    #[tokio::test]
    async fn migrate_is_idempotent_and_pragmas_apply() {
        let (_d, pool) = pool().await;
        assert!(matches!(
            ensure_migrated(&pool).await,
            Err(StorageError::Pending { .. })
        ));
        migrate(&pool).await.unwrap();
        migrate(&pool).await.unwrap();
        ensure_migrated(&pool).await.unwrap();
        probe_write(&pool).await.unwrap();

        let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(mode, "wal");
        let fk: i64 = sqlx::query_scalar("PRAGMA foreign_keys")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(fk, 1);
        let tables: Vec<String> =
            sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
                .fetch_all(&pool)
                .await
                .unwrap();
        for t in [
            "admin_tokens",
            "approvals",
            "audit_log",
            "devices",
            "download_tokens",
            "idempotency_keys",
            "outbox",
            "sessions",
            "users",
        ] {
            assert!(tables.iter().any(|x| x == t), "missing table {t}: {tables:?}");
        }
    }

    #[tokio::test]
    async fn constraints_hold() {
        let (_d, pool) = pool().await;
        migrate(&pool).await.unwrap();
        let now = now_ms();
        let user = uuid::Uuid::now_v7();
        let insert_user = |id: uuid::Uuid, base: &'static str| {
            sqlx::query(
                "INSERT INTO users (id, iss, sub, login_base, groups, created_at, updated_at) \
                 VALUES (?1, 'https://idp.example.com', 'sub-1', ?2, '[]', ?3, ?3)",
            )
            .bind(id)
            .bind(base)
            .bind(now)
        };
        insert_user(user, "alice").execute(&pool).await.unwrap();
        // (iss, sub) is unique.
        assert!(
            insert_user(uuid::Uuid::now_v7(), "alice2")
                .execute(&pool)
                .await
                .is_err()
        );

        let insert_device = |id: uuid::Uuid, owner: uuid::Uuid, suffix: &'static str, login: &'static str| {
            sqlx::query(
                "INSERT INTO devices (id, user_id, login_name, suffix, label, os, status, created_at, expires_at) \
                 VALUES (?1, ?2, ?3, ?4, 'phone', ?6, ?7, ?5, ?5)",
            )
            .bind(id)
            .bind(owner)
            .bind(login)
            .bind(suffix)
            .bind(now)
            .bind(Os::Ios)
            .bind(DeviceStatus::Active)
        };
        insert_device(uuid::Uuid::now_v7(), user, "k7mq", "alice+k7mq@vpn.example.com")
            .execute(&pool)
            .await
            .unwrap();
        // login_name is unique.
        assert!(
            insert_device(uuid::Uuid::now_v7(), user, "k7mr", "alice+k7mq@vpn.example.com")
                .execute(&pool)
                .await
                .is_err()
        );
        // Foreign keys are enforced.
        assert!(
            insert_device(
                uuid::Uuid::now_v7(),
                uuid::Uuid::now_v7(),
                "zzzz",
                "bob+zzzz@vpn.example.com"
            )
            .execute(&pool)
            .await
            .is_err()
        );
        // Status is constrained.
        let bad_status = sqlx::query(
            "INSERT INTO devices (id, user_id, login_name, suffix, label, os, status, created_at, expires_at) \
             VALUES (?1, ?2, 'alice+abcd@vpn.example.com', 'abcd', 'pc', 'windows', 'bogus', ?3, ?3)",
        )
        .bind(uuid::Uuid::now_v7())
        .bind(user)
        .bind(now)
        .execute(&pool)
        .await;
        assert!(bad_status.is_err());
    }

    #[tokio::test]
    async fn audit_log_rows_are_immutable() {
        let (_d, pool) = pool().await;
        migrate(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO audit_log (ts, actor_type, action, result, details, prev_hash, hash) \
             VALUES (?1, 'system', 'test', 'ok', '{}', ?2, ?3)",
        )
        .bind(now_ms())
        .bind(vec![0u8; 32])
        .bind(vec![1u8; 32])
        .execute(&pool)
        .await
        .unwrap();
        let upd = sqlx::query("UPDATE audit_log SET action = 'x'")
            .execute(&pool)
            .await;
        assert!(upd.is_err());
    }
}
