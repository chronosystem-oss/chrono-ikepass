/*
 * chrono-ikepass
 * internal.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Internal listener for `FreeRADIUS` `rlm_rest` (design §4.2).
//!
//! Every request needs HTTP Basic with the shared token; while not ready the
//! listener answers 503 so `FreeRADIUS` fails closed. Any database or crypto error is a
//! 500 (`rlm_rest` `fail`, so Access-Reject). Refusal reasons stay in the audit log.
//!
//! | endpoint | accept | refuse | `rlm_rest` |
//! |---|---|---|---|
//! | authorize | 200 `control:NT-Password` | 404 unknown user, 401 otherwise | notfound / reject |
//! | post-auth | 200 Session-Timeout, Class, Acct-Interim-Interval | 401 | invalid (Reject) |
//! | post-auth-reject | 204 | - | ok |
//! | accounting | 204 | - | ok |
//!
//! A body that is not a JSON object is 400 (`rlm_rest` `invalid`).

use std::time::Instant;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use base64::Engine as _;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::AppState;
use crate::radius::attrs::Attrs;
use crate::radius::{self, Accounted, Authorized, PostAuth, RadiusError, Reason};
use crate::telemetry::names;

/// `rlm_rest` bodies are a few hundred bytes; EAP-Message adds at most a few KiB.
const BODY_LIMIT: usize = 64 * 1024;

pub(super) fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(super::public::healthz))
        .route("/internal/v1/radius/authorize", post(authorize))
        .route("/internal/v1/radius/post-auth", post(post_auth))
        .route("/internal/v1/radius/post-auth-reject", post(post_auth_reject))
        .route("/internal/v1/radius/accounting", post(accounting))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .layer(axum::middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state)
}

fn timed(endpoint: &'static str, started: Instant) {
    metrics::histogram!(names::RADIUS_REQUEST_SECONDS, "endpoint" => endpoint)
        .record(started.elapsed().as_secs_f64());
}

fn parse(endpoint: &'static str, body: &[u8]) -> Result<Attrs, StatusCode> {
    Attrs::parse(body).map_err(|e| {
        tracing::warn!(endpoint, error = %e, "internal API: malformed rlm_rest body");
        StatusCode::BAD_REQUEST
    })
}

fn server_error(endpoint: &'static str, e: &RadiusError) -> Response {
    tracing::error!(endpoint, error = %e, "internal API failed; answering 500 (FreeRADIUS rejects)");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

fn json(body: serde_json::Value) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], axum::Json(body)).into_response()
}

async fn authorize(State(state): State<AppState>, body: Bytes) -> Response {
    const EP: &str = "authorize";
    let started = Instant::now();
    let resp = match parse(EP, &body) {
        Err(code) => code.into_response(),
        Ok(a) => {
            let req = radius::Request::from_attrs(&state.config, &a);
            match radius::authorize(&state.pool, &state.keyring, &state.radius, &req).await {
                Ok(Authorized::Accept(nt)) => json(serde_json::json!({ "control:NT-Password": nt.as_str() })),
                Ok(Authorized::Reject(Reason::Unknown)) => StatusCode::NOT_FOUND.into_response(),
                Ok(Authorized::Reject(_)) => StatusCode::UNAUTHORIZED.into_response(),
                Err(e) => server_error(EP, &e),
            }
        }
    };
    timed(EP, started);
    resp
}

async fn post_auth(State(state): State<AppState>, body: Bytes) -> Response {
    const EP: &str = "post-auth";
    let started = Instant::now();
    let resp = match parse(EP, &body) {
        Err(code) => code.into_response(),
        Ok(a) => {
            let req = radius::Request::from_attrs(&state.config, &a);
            match radius::post_auth(&state.pool, &state.config, &state.radius, &req).await {
                Ok(PostAuth::Accept {
                    session_timeout,
                    class,
                    interim,
                }) => {
                    // A rotation may have queued a disconnect for the replaced device.
                    state.dae.wake();
                    json(serde_json::json!({
                    "reply:Session-Timeout": session_timeout,
                    "reply:Class": class,
                    "reply:Acct-Interim-Interval": interim,
                    }))
                }
                Ok(PostAuth::Reject(_)) => StatusCode::UNAUTHORIZED.into_response(),
                Err(e) => server_error(EP, &e),
            }
        }
    };
    timed(EP, started);
    resp
}

async fn post_auth_reject(State(state): State<AppState>, body: Bytes) -> Response {
    const EP: &str = "post-auth-reject";
    let started = Instant::now();
    let resp = match parse(EP, &body) {
        Err(code) => code.into_response(),
        Ok(a) => {
            let req = radius::Request::from_attrs(&state.config, &a);
            match radius::post_auth_reject(&state.pool, &state.radius, &req).await {
                Ok(_) => StatusCode::NO_CONTENT.into_response(),
                Err(e) => server_error(EP, &e),
            }
        }
    };
    timed(EP, started);
    resp
}

async fn accounting(State(state): State<AppState>, body: Bytes) -> Response {
    const EP: &str = "accounting";
    let started = Instant::now();
    let resp = match parse(EP, &body) {
        Err(code) => code.into_response(),
        Ok(a) => {
            let req = radius::Request::from_attrs(&state.config, &a);
            match radius::accounting(&state.pool, &state.config, &state.radius, &req, &a).await {
                Ok(Accounted::Recorded | Accounted::Duplicate | Accounted::Ignored(_)) => {
                    StatusCode::NO_CONTENT.into_response()
                }
                Err(e) => server_error(EP, &e),
            }
        }
    };
    timed(EP, started);
    resp
}

async fn gate(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_basic);
    let authorized = presented.is_some_and(|(user, pass)| {
        credentials_match(
            &user,
            &pass,
            &state.config.radius.username,
            state.radius_token.expose_secret(),
        )
    });
    if !authorized {
        tracing::warn!("internal API: rejected request without valid credentials");
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"ikepass-internal\""),
        );
        return resp;
    }
    if !state.readiness.is_ready() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(req).await
}

fn parse_basic(value: &str) -> Option<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>)> {
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?,
    );
    let text = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned().into(), pass.to_owned().into()))
}

/// Compares fixed-length digests in constant time so neither content nor length leaks.
fn credentials_match(user: &str, pass: &str, want_user: &str, want_pass: &str) -> bool {
    let u = Sha256::digest(user.as_bytes()).ct_eq(&Sha256::digest(want_user.as_bytes()));
    let p = Sha256::digest(pass.as_bytes()).ct_eq(&Sha256::digest(want_pass.as_bytes()));
    bool::from(u & p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_forms() {
        let enc = base64::engine::general_purpose::STANDARD.encode("freeradius:tok:en");
        let (u, p) = parse_basic(&format!("Basic {enc}")).unwrap();
        assert_eq!(u.as_str(), "freeradius");
        assert_eq!(p.as_str(), "tok:en");
        assert!(parse_basic(&format!("basic {enc}")).is_some());
        assert!(parse_basic(&format!("Bearer {enc}")).is_none());
        assert!(parse_basic("Basic !!!").is_none());
        let no_colon = base64::engine::general_purpose::STANDARD.encode("nocolon");
        assert!(parse_basic(&format!("Basic {no_colon}")).is_none());
    }

    #[test]
    fn credential_comparison() {
        assert!(credentials_match("freeradius", "secret", "freeradius", "secret"));
        assert!(!credentials_match("freeradius", "secreT", "freeradius", "secret"));
        assert!(!credentials_match("other", "secret", "freeradius", "secret"));
        assert!(!credentials_match("freeradius", "", "freeradius", "secret"));
    }
}
