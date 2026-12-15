/*
 * chrono-ikepass
 * operator.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Operator actions on the host: `ikepass admin device ...` and `ikepass admin approval ...`
//! (design §4.4).
//!
//! They do what the web flow and the admin UI do (same checks, audit rows, notifications and
//! DAE queue), with the operator's login name as the `cli` actor. They are meant for test
//! devices and for break-glass work; users still get their own devices through the `IdP`.

use std::fmt;

use secrecy::{ExposeSecret as _, SecretString};
use sqlx::{SqliteConnection, SqlitePool};
use uuid::Uuid;

use crate::approvals::{self, ApprovalError};
use crate::config::{Config, EnvMap};
use crate::crypto::Keyring;
use crate::devices::{self, Context, Device, DeviceError, IssueRequest, Revoker};
use crate::domain::device::{DeviceStatus, Os, RevokeReason};
use crate::domain::login::LoginBase;
use crate::storage::now_ms;
use crate::users::{self, User};

/// `users.iss` of a user created on the command line. No `IdP` issues it, so such a user can
/// never sign in to the web pages; an `IdP` user with the same login name is reused instead.
pub const CLI_ISSUER: &str = "urn:ikepass:cli";

#[derive(Debug, thiserror::Error)]
pub enum OpError {
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    #[error(transparent)]
    Device(#[from] DeviceError),
    #[error(transparent)]
    Approval(#[from] ApprovalError),
    #[error("{0:?} is not a usable login name")]
    BadUsername(String),
    #[error("no class_map rule matches the groups and policy.default_class is empty")]
    NoVpnClass,
    #[error("--approve-hours must be 1..={max} (policy.approval_hours)")]
    ApproveHours { max: u32 },
    #[error(
        "policy.require_admin_approval is on: the device starts pending_admin and cannot be approved yet"
    )]
    PendingAdmin,
    #[error("no user {0:?}")]
    NoUser(String),
    #[error("device not found")]
    NotFound,
}

/// Who runs the command: `SUDO_USER` (the administrator behind `sudo -u ikepass`), else
/// `USER` / `LOGNAME`.
pub fn operator_name(env: &EnvMap) -> String {
    ["SUDO_USER", "USER", "LOGNAME"]
        .iter()
        .find_map(|k| env.get(k).filter(|v| !v.is_empty()))
        .unwrap_or("unknown")
        .to_owned()
}

#[derive(Debug, Clone)]
pub struct IssueArgs {
    pub username: String,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub os: String,
    pub label: Option<String>,
    pub approve_hours: Option<u32>,
}

/// A device issued on the command line. `Debug` is redacted.
pub struct Issued {
    pub user: User,
    pub device_id: Uuid,
    pub login_name: String,
    pub secret: SecretString,
    pub label: String,
    pub os: Os,
    pub status: DeviceStatus,
    pub vpn_class: String,
    pub credential_expires_at: i64,
    pub approval_until: Option<i64>,
}

impl fmt::Debug for Issued {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("device_id", &self.device_id)
            .field("login_name", &self.login_name)
            .field("secret", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl Issued {
    /// What `ikepass admin device issue` prints: everything a device needs to connect.
    pub fn to_json(&self, cfg: &Config) -> serde_json::Value {
        use crate::notify::render::rfc3339_ms;
        serde_json::json!({
            "user": self.user.login_base,
            "user_id": self.user.id.to_string(),
            "device_id": self.device_id.to_string(),
            "label": self.label,
            "os": self.os,
            "status": self.status,
            "vpn_class": self.vpn_class,
            "server_address": cfg.vpn.server_address,
            "remote_identifier": cfg.vpn.remote_identifier,
            "login_name": self.login_name,
            "secret": self.secret.expose_secret(),
            "credential_expires_at": rfc3339_ms(self.credential_expires_at),
            "approval_until": self.approval_until.map(rfc3339_ms),
        })
    }
}

fn context<'a>(user: &'a User, operator: &str) -> Context<'a> {
    Context {
        user,
        session_id: Uuid::nil(),
        ip: None,
        auth_time: None,
        acr: None,
        amr: Vec::new(),
        geo: crate::radius::geo::GeoInfo::default(),
        operator: Some(operator.to_owned()),
    }
}

/// The user with this login name, created (or refreshed) with `groups` and the class they map to.
async fn provision(conn: &mut SqliteConnection, cfg: &Config, args: &IssueArgs) -> Result<User, OpError> {
    let base =
        LoginBase::normalize(&args.username).map_err(|_| OpError::BadUsername(args.username.clone()))?;
    let class = users::map_class(&args.groups, &cfg.class_map, &cfg.policy.default_class)
        .ok_or(OpError::NoVpnClass)?;
    let groups = serde_json::to_string(&args.groups).unwrap_or_else(|_| "[]".into());
    let now = now_ms();
    let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE login_base = ?1")
        .bind(base.as_str())
        .fetch_optional(&mut *conn)
        .await?;
    let id = if let Some(id) = existing {
        // An IdP user's groups and class are replaced again at their next sign-in.
        sqlx::query(
            "UPDATE users SET groups = ?2, vpn_class = ?3, email = COALESCE(?4, email), updated_at = ?5 \
             WHERE id = ?1",
        )
        .bind(id)
        .bind(&groups)
        .bind(&class)
        .bind(args.email.as_deref())
        .bind(now)
        .execute(&mut *conn)
        .await?;
        id
    } else {
        // No sign-in yet: last_login_at stays NULL.
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, iss, sub, login_base, email, groups, vpn_class, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?3, ?4, ?5, ?6, ?7, ?7)",
        )
        .bind(id)
        .bind(CLI_ISSUER)
        .bind(base.as_str())
        .bind(args.email.as_deref())
        .bind(&groups)
        .bind(&class)
        .bind(now)
        .execute(&mut *conn)
        .await?;
        id
    };
    users::get(conn, id).await?.ok_or(OpError::NotFound)
}

/// `ikepass admin device issue`: one transaction for the user, the device and the approval.
pub async fn issue(
    pool: &SqlitePool,
    cfg: &Config,
    keyring: &Keyring,
    operator: &str,
    args: &IssueArgs,
) -> Result<Issued, OpError> {
    if let Some(h) = args.approve_hours {
        if h == 0 || h > cfg.policy.approval_hours {
            return Err(OpError::ApproveHours {
                max: cfg.policy.approval_hours,
            });
        }
        if cfg.policy.require_admin_approval {
            return Err(OpError::PendingAdmin);
        }
    }
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let user = provision(&mut tx, cfg, args).await?;
    let ctx = context(&user, operator);
    let req = IssueRequest {
        label: args.label.clone().unwrap_or_else(|| format!("{} (cli)", args.os)),
        os: devices::check_os(&args.os)?,
        replaces: None,
    };
    let now = now_ms();
    let new = devices::insert(&mut tx, cfg, keyring, &ctx, &req, now).await?;
    devices::notify_issued(
        &mut tx,
        cfg,
        &user,
        new.device_id,
        &new.login,
        &new.label,
        new.os,
        new.status,
        now,
    )
    .await?;
    let approval_until = match args.approve_hours {
        Some(h) => Some(
            approvals::approve_for(&mut tx, cfg, &ctx, new.device_id, h)
                .await?
                .expires_at,
        ),
        None => None,
    };
    tx.commit().await?;
    Ok(Issued {
        device_id: new.device_id,
        login_name: new.login.as_str().to_owned(),
        secret: SecretString::from(new.secret.expose().to_owned()),
        label: new.label,
        os: new.os,
        status: new.status,
        vpn_class: new.vpn_class,
        credential_expires_at: new.expires_at,
        approval_until,
        user,
    })
}

async fn owner(conn: &mut SqliteConnection, device_id: Uuid) -> Result<User, OpError> {
    let user_id: Option<Uuid> = sqlx::query_scalar("SELECT user_id FROM devices WHERE id = ?1")
        .bind(device_id)
        .fetch_optional(&mut *conn)
        .await?;
    let user_id = user_id.ok_or(OpError::NotFound)?;
    users::get(conn, user_id).await?.ok_or(OpError::NotFound)
}

/// `ikepass admin device revoke`: as the admin UI's revoke (reason `cli`). The server's DAE
/// worker sends the queued Disconnect-Requests on its next pass (within 30 s).
/// `false` when the device was already inactive.
pub async fn revoke_device(
    pool: &SqlitePool,
    cfg: &Config,
    operator: &str,
    id: Uuid,
) -> Result<bool, OpError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let user = owner(&mut tx, id).await?;
    let changed = devices::revoke_as(
        &mut tx,
        cfg,
        &user,
        id,
        RevokeReason::Cli,
        Revoker::Cli(operator.to_owned()),
        None,
    )
    .await?;
    tx.commit().await?;
    Ok(changed)
}

/// `ikepass admin approval revoke`: ends the device's approvals as the owner's button does.
/// Returns how many approvals ended (0 = none was live).
pub async fn revoke_approval(pool: &SqlitePool, operator: &str, device_id: Uuid) -> Result<u64, OpError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let user = owner(&mut tx, device_id).await?;
    let ended = approvals::revoke(&mut tx, &context(&user, operator), device_id).await?;
    tx.commit().await?;
    Ok(ended)
}

/// `ikepass admin device list --user`: the user's devices, newest first.
pub async fn list(pool: &SqlitePool, username: &str) -> Result<(User, Vec<Device>), OpError> {
    let base = LoginBase::normalize(username).map_err(|_| OpError::BadUsername(username.to_owned()))?;
    let mut conn = pool.acquire().await?;
    let id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM users WHERE login_base = ?1")
        .bind(base.as_str())
        .fetch_optional(&mut *conn)
        .await?;
    let id = id.ok_or_else(|| OpError::NoUser(base.as_str().to_owned()))?;
    let user = users::get(&mut conn, id)
        .await?
        .ok_or_else(|| OpError::NoUser(base.as_str().to_owned()))?;
    let list = devices::list(&mut conn, id).await?;
    Ok((user, list))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_prefers_sudo_user() {
        let env = EnvMap::from_pairs([("USER", "ikepass"), ("SUDO_USER", "alice")]);
        assert_eq!(operator_name(&env), "alice");
        let env = EnvMap::from_pairs([("USER", "root"), ("SUDO_USER", "")]);
        assert_eq!(operator_name(&env), "root");
        assert_eq!(
            operator_name(&EnvMap::from_pairs::<[(&str, &str); 0], _, _>([])),
            "unknown"
        );
    }
}
