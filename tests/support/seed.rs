/*
 * chrono-ikepass
 * seed.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Writes users, devices and approvals straight into the database for the RADIUS tests,
//! with an NT hash sealed exactly as issuance does.

#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::sync::Arc;

use ikepass::crypto::Keyring;
use ikepass::domain::nthash::NtHash;
use sqlx::SqlitePool;
use uuid::Uuid;

pub const DOMAIN: &str = "vpn.example.com";
pub const HOUR_MS: i64 = 3_600_000;
pub const DAY_MS: i64 = 86_400_000;

pub fn now_ms() -> i64 {
    ikepass::storage::now_ms()
}

#[derive(Debug, Clone)]
pub struct Seeded {
    pub user_id: Uuid,
    pub device_id: Uuid,
    pub login: String,
    pub secret: String,
}

#[derive(Debug, Clone)]
pub struct DeviceSpec<'a> {
    pub base: &'a str,
    pub suffix: &'a str,
    pub secret: &'a str,
    pub status: &'a str,
    /// Credential lifetime from now; negative = already expired.
    pub expires_in_ms: i64,
    pub replaces: Option<Uuid>,
}

impl<'a> DeviceSpec<'a> {
    pub fn active(base: &'a str, suffix: &'a str, secret: &'a str) -> Self {
        Self {
            base,
            suffix,
            secret,
            status: "active",
            expires_in_ms: 180 * DAY_MS,
            replaces: None,
        }
    }
}

pub struct Seeder {
    pub pool: SqlitePool,
    pub keyring: Arc<Keyring>,
}

impl Seeder {
    pub async fn user(&self, base: &str) -> Uuid {
        if let Some(id) = sqlx::query_scalar::<_, Uuid>("SELECT id FROM users WHERE login_base = ?1")
            .bind(base)
            .fetch_optional(&self.pool)
            .await
            .unwrap()
        {
            return id;
        }
        let id = Uuid::now_v7();
        let now = now_ms();
        sqlx::query(
            "INSERT INTO users (id, iss, sub, login_base, email, groups, vpn_class, created_at, updated_at) \
             VALUES (?1, 'https://idp.example.com', ?2, ?3, ?4, '[\"staff\"]', 'vg:staff', ?5, ?5)",
        )
        .bind(id)
        .bind(format!("sub-{base}"))
        .bind(base)
        .bind(format!("{base}@example.com"))
        .bind(now)
        .execute(&self.pool)
        .await
        .unwrap();
        id
    }

    pub async fn device(&self, spec: DeviceSpec<'_>) -> Seeded {
        let user_id = self.user(spec.base).await;
        let id = Uuid::now_v7();
        let login = format!("{}+{}@{DOMAIN}", spec.base, spec.suffix);
        let now = now_ms();
        let has_hash = matches!(spec.status, "active" | "pending_admin");
        let sealed = has_hash.then(|| {
            self.keyring
                .seal(id, &login, NtHash::from_password(spec.secret).as_bytes())
                .unwrap()
        });
        sqlx::query(
            "INSERT INTO devices (id, user_id, login_name, suffix, label, os, status, nt_hash_ct, nt_hash_nonce, \
             key_id, created_at, expires_at, replaces_device_id, revoked_at) \
             VALUES (?1, ?2, ?3, ?4, 'test device', 'macos', ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        )
        .bind(id)
        .bind(user_id)
        .bind(&login)
        .bind(spec.suffix)
        .bind(spec.status)
        .bind(sealed.as_ref().map(|s| s.ciphertext.clone()))
        .bind(sealed.as_ref().map(|s| s.nonce.to_vec()))
        .bind(sealed.as_ref().map(|s| s.key_id.clone()))
        .bind(now - HOUR_MS)
        .bind(now + spec.expires_in_ms)
        .bind(spec.replaces)
        .bind((spec.status == "revoked").then_some(now))
        .execute(&self.pool)
        .await
        .unwrap();
        Seeded {
            user_id,
            device_id: id,
            login,
            secret: spec.secret.to_owned(),
        }
    }

    /// An approval ending `expires_in_ms` from now (negative = already over).
    pub async fn approval(&self, device: Uuid, expires_in_ms: i64, class: Option<&str>) -> Uuid {
        let id = Uuid::now_v7();
        let now = now_ms();
        let created = now.min(now + expires_in_ms) - HOUR_MS;
        sqlx::query(
            "INSERT INTO approvals (id, device_id, created_at, expires_at, vpn_class, ip) \
             VALUES (?1, ?2, ?3, ?4, ?5, '203.0.113.5')",
        )
        .bind(id)
        .bind(device)
        .bind(created)
        .bind(now + expires_in_ms)
        .bind(class)
        .execute(&self.pool)
        .await
        .unwrap();
        id
    }

    pub async fn revoke_approval(&self, approval: Uuid) {
        sqlx::query("UPDATE approvals SET revoked_at = ?2 WHERE id = ?1")
            .bind(approval)
            .bind(now_ms())
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Active device with a 9-hour approval for `vg:staff`.
    pub async fn ready(&self, base: &str, suffix: &str, secret: &str) -> Seeded {
        let d = self.device(DeviceSpec::active(base, suffix, secret)).await;
        self.approval(d.device_id, 9 * HOUR_MS, Some("vg:staff")).await;
        d
    }
}
