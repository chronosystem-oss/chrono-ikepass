/*
 * chrono-ikepass
 * keys.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Data key rotation (design §5.3): which key ids still seal stored values, and re-sealing
//! the device NT hashes under the primary key so that an old key can be retired.
//!
//! Pickup payloads (10 minutes) and idempotency responses (24 hours) are not re-sealed:
//! they expire on their own. `status` shows when nothing uses an old key any more.

use serde_json::json;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::audit::{self, Actor, AuditResult, Entry};
use crate::crypto::{CryptoError, Keyring, Sealed, nonce_from_slice};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage {
    pub table: &'static str,
    pub key_id: String,
    pub rows: i64,
}

/// Rows per table and key id. Values sealed under a key not in the keyring cannot be opened.
pub async fn status(pool: &SqlitePool) -> Result<Vec<Usage>, sqlx::Error> {
    let mut out = Vec::new();
    for (table, sql) in [
        (
            "devices",
            "SELECT key_id, COUNT(*) FROM devices WHERE nt_hash_ct IS NOT NULL GROUP BY key_id ORDER BY key_id",
        ),
        (
            "download_tokens",
            "SELECT key_id, COUNT(*) FROM download_tokens WHERE payload_ct IS NOT NULL GROUP BY key_id ORDER BY key_id",
        ),
        (
            "idempotency_keys",
            "SELECT json_extract(response, '$.key_id') AS k, COUNT(*) FROM idempotency_keys \
             WHERE response IS NOT NULL GROUP BY k ORDER BY k",
        ),
    ] {
        let rows: Vec<(Option<String>, i64)> = sqlx::query_as(sql).fetch_all(pool).await?;
        out.extend(rows.into_iter().map(|(k, n)| Usage {
            table,
            key_id: k.unwrap_or_default(),
            rows: n,
        }));
    }
    Ok(out)
}

/// id, `login_name`, `nt_hash_ct`, `nt_hash_nonce`, `key_id`
type SealedRow = (Uuid, String, Vec<u8>, Vec<u8>, String);

#[derive(Debug, thiserror::Error)]
pub enum RotateError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error("device {0}: {1}")]
    Crypto(Uuid, CryptoError),
}

/// Re-seals every stored NT hash that is not under the primary key, in one transaction.
/// Returns the number of devices re-sealed. Fails (and changes nothing) if any value cannot
/// be opened, e.g. its key was already removed from the keyring.
pub async fn reseal_devices(pool: &SqlitePool, keyring: &Keyring) -> Result<u64, RotateError> {
    let primary = keyring.primary_id().to_owned();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let rows: Vec<SealedRow> = sqlx::query_as(
        "SELECT id, login_name, nt_hash_ct, nt_hash_nonce, key_id FROM devices \
         WHERE nt_hash_ct IS NOT NULL AND key_id IS NOT NULL AND key_id <> ?1",
    )
    .bind(&primary)
    .fetch_all(&mut *tx)
    .await?;
    let mut from = std::collections::BTreeMap::<String, u64>::new();
    for (id, login, ct, nonce, key_id) in &rows {
        let sealed = Sealed {
            ciphertext: ct.clone(),
            nonce: nonce_from_slice(nonce).map_err(|e| RotateError::Crypto(*id, e))?,
            key_id: key_id.clone(),
        };
        let nt = keyring
            .open(*id, login, &sealed)
            .map_err(|e| RotateError::Crypto(*id, e))?;
        let new = keyring
            .seal(*id, login, &nt)
            .map_err(|e| RotateError::Crypto(*id, e))?;
        sqlx::query("UPDATE devices SET nt_hash_ct = ?2, nt_hash_nonce = ?3, key_id = ?4 WHERE id = ?1")
            .bind(id)
            .bind(&new.ciphertext)
            .bind(new.nonce.as_slice())
            .bind(&new.key_id)
            .execute(&mut *tx)
            .await?;
        *from.entry(key_id.clone()).or_default() += 1;
    }
    let n = rows.len() as u64;
    if n > 0 {
        audit::append(
            &mut tx,
            &Entry::new(Actor::System, "keys.reseal", AuditResult::Ok).details(json!({
                "primary": primary,
                "devices": n,
                "from": from,
            })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(n)
}
