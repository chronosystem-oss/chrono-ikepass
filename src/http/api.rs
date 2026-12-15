/*
 * chrono-ikepass
 * api.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Admin API (design §4.4): JSON with `Authorization: Bearer <token>` from
//! `ikepass admin token create`. No cookies, so no CSRF; errors are problem+json.
//!
//! - `GET /api/v1/devices?status=&q=&limit=&offset=` (scope `devices:read`)
//! - `POST /api/v1/devices/{id}/revoke` (scope `devices:revoke`): idempotent by state
//!   (design §4.7); `changed` tells whether this call revoked it
//! - `GET /api/v1/audit?since=<seq>&limit=` (scope `audit:read`): rows after `since`,
//!   oldest first; `next` is the cursor for the next call

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use super::AppState;
use super::client_ip::ClientIp;
use super::error::{AppError, Code};
use crate::admin::{self, AdminError, ApiToken, By, DeviceFilter, Scope};
use crate::audit::{self, Filter};
use crate::domain::device::DeviceStatus;
use crate::telemetry::names;

fn count(result: &'static str) {
    metrics::counter!(names::API_REQUESTS_TOTAL, "result" => result).increment(1);
}

/// A request with a valid admin API token.
pub struct ApiAuth {
    pub token: ApiToken,
    pub ip: Option<String>,
}

impl ApiAuth {
    fn by(&self) -> By {
        By::Api {
            token_id: self.token.id,
            name: self.token.name.clone(),
            ip: self.ip.clone(),
        }
    }

    fn require(&self, scope: Scope) -> Result<(), AppError> {
        if self.token.scopes.contains(&scope) {
            Ok(())
        } else {
            count("forbidden");
            Err(AppError::new(Code::Forbidden).with_detail(format!("missing_scope scope={scope}")))
        }
    }
}

fn unauthorized() -> Response {
    count("unauthorized");
    let mut r = AppError::new(Code::AuthRequired).into_response();
    r.headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    r
}

impl FromRequestParts<AppState> for ApiAuth {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Response> {
        let ip = parts.extensions.get::<ClientIp>().map(|c| c.0.to_string());
        let presented = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim);
        let Some(presented) = presented else {
            return Err(unauthorized());
        };
        let token = admin::authenticate(&state.pool, presented)
            .await
            .map_err(|e| AppError::internal(e).into_response())?;
        let Some(token) = token else {
            // Unknown tokens count against the client address.
            let key = format!("ip:{}", ip.as_deref().unwrap_or("unknown"));
            if let Err(retry) = state.limits.api.check(&key) {
                count("rate_limited");
                return Err(AppError::rate_limited(retry).into_response());
            }
            return Err(unauthorized());
        };
        if let Err(retry) = state.limits.api.check(&format!("token:{}", token.id)) {
            count("rate_limited");
            return Err(AppError::rate_limited(retry).into_response());
        }
        Ok(Self { token, ip })
    }
}

#[derive(Deserialize, Default)]
pub(super) struct DevicesQuery {
    #[serde(default)]
    status: String,
    #[serde(default)]
    q: String,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    offset: Option<i64>,
}

pub(super) async fn devices(
    State(state): State<AppState>,
    auth: ApiAuth,
    Query(q): Query<DevicesQuery>,
) -> Result<Response, AppError> {
    auth.require(Scope::DevicesRead)?;
    // No filter for an empty status; a name that is not a status matches no device.
    let status = if q.status.is_empty() {
        None
    } else if let Ok(s) = q.status.parse() {
        Some(s)
    } else {
        count("ok");
        return Ok(Json(json!({ "devices": Vec::<()>::new() })).into_response());
    };
    let rows = admin::list_devices(
        &state.pool,
        &DeviceFilter {
            q: q.q.chars().take(100).collect(),
            status,
            limit: q.limit.unwrap_or(100).clamp(1, 1000),
            offset: q.offset.unwrap_or(0).max(0),
        },
    )
    .await?;
    count("ok");
    Ok(Json(json!({ "devices": rows })).into_response())
}

#[derive(Deserialize, Default)]
pub(super) struct RevokeBody {
    #[serde(default)]
    reason: Option<String>,
}

pub(super) async fn revoke(
    State(state): State<AppState>,
    auth: ApiAuth,
    Path(id): Path<Uuid>,
    body: Option<Json<RevokeBody>>,
) -> Result<Response, AppError> {
    auth.require(Scope::DevicesRevoke)?;
    let by = auth.by();
    let mut tx = state.pool.begin_with("BEGIN IMMEDIATE").await?;
    let since = crate::storage::now_ms();
    let changed = admin::revoke(&mut tx, &state.config, &by, id)
        .await
        .map_err(|e| match e {
            AdminError::NotFound => AppError::new(Code::DeviceNotFound),
            other => AppError::internal(other),
        })?;
    if changed {
        super::hold_own_tunnel(&state, &mut tx, auth.ip.as_deref(), since).await?;
    }
    tx.commit().await?;
    if changed {
        admin::count("device_revoke", &by);
        state.dae.wake();
        state.notifier.wake();
        let reason: Option<String> = body
            .and_then(|b| b.0.reason)
            .map(|r| r.chars().filter(|c| !c.is_control()).take(200).collect());
        tracing::info!(device = %id, token = %auth.token.name, ?reason, "device revoked through the API");
    }
    let status: DeviceStatus = sqlx::query_scalar("SELECT status FROM devices WHERE id = ?1")
        .bind(id)
        .fetch_one(&state.pool)
        .await?;
    count("ok");
    Ok(Json(json!({ "device_id": id, "status": status, "changed": changed })).into_response())
}

#[derive(Deserialize, Default)]
pub(super) struct AuditQuery {
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    limit: Option<i64>,
}

pub(super) async fn audit(
    State(state): State<AppState>,
    auth: ApiAuth,
    Query(q): Query<AuditQuery>,
) -> Result<Response, AppError> {
    auth.require(Scope::AuditRead)?;
    let since = q.since.unwrap_or(0).max(0);
    let rows = audit::list(
        &state.pool,
        &Filter {
            after_seq: Some(since),
            limit: q.limit.unwrap_or(500).clamp(1, 5000),
            ascending: true,
            ..Filter::default()
        },
    )
    .await?;
    let next = rows.last().map_or(since, |r| r.seq);
    count("ok");
    Ok(Json(json!({
        "entries": rows.iter().map(audit::Row::to_json).collect::<Vec<_>>(),
        "next": next,
    }))
    .into_response())
}
