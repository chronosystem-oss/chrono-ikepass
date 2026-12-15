/*
 * chrono-ikepass
 * public.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Public listener: user UI (design §4.3), `/healthz`, `/readyz`.

use std::net::SocketAddr;
use std::time::Duration;

use askama::Template;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use super::client_ip::{self, ClientIp};
use super::i18n::Lang;
use super::session::Authed;
use super::{AppState, admin, api, auth, error, i18n, ui};
use crate::config::TlsMode;

pub(super) fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/login", get(auth::login))
        .route("/oidc/callback", get(auth::callback))
        .route("/logout", post(auth::logout))
        .route("/devices", get(ui::list).post(ui::issue))
        .route("/devices/new", get(ui::new_form))
        .route("/devices/revoke-all", post(ui::revoke_all))
        .route("/devices/{id}", get(ui::detail))
        .route("/devices/{id}/rename", post(ui::rename))
        .route("/devices/{id}/revoke", post(ui::revoke))
        .route("/devices/{id}/approve", post(ui::approve))
        .route("/devices/{id}/approval/revoke", post(ui::revoke_approval))
        .route("/devices/{id}/rotate", post(ui::rotate))
        .route("/p/{token}", get(ui::pickup_page))
        .route("/p/{token}/profile.mobileconfig", get(ui::pickup_mobileconfig))
        .route("/p/{token}/install.ps1", get(ui::pickup_ps1))
        .route("/devices/{id}/review", get(ui::review))
        .route("/admin", get(admin::index))
        .route("/admin/devices", get(admin::devices))
        .route("/admin/devices/{id}/allow", post(admin::allow))
        .route("/admin/devices/{id}/reject", post(admin::reject))
        .route("/admin/devices/{id}/revoke", post(admin::revoke))
        .route("/admin/sessions", get(admin::sessions))
        .route("/admin/sessions/{id}/disconnect", post(admin::disconnect))
        .route("/admin/audit", get(admin::audit_page))
        .route("/admin/audit.csv", get(admin::audit_csv_download))
        .route("/admin/policy", get(admin::policy))
        .route("/api/v1/devices", get(api::devices))
        .route("/api/v1/devices/{id}/revoke", post(api::revoke))
        .route("/api/v1/audit", get(api::audit))
        .route("/lang", post(i18n::switch))
        .route("/static/app.css", get(ui::static_css))
        .route("/static/app.js", get(ui::static_js))
        .route("/theme/{name}", get(ui::theme_file))
        .fallback(not_found)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            error::negotiate,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            client_ip_layer,
        ))
        .with_state(state)
}

/// Resolves the client address once per request (trusting `X-Forwarded-For` only from configured proxies).
async fn client_ip_layer(State(state): State<AppState>, mut req: Request, next: Next) -> Response {
    if let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>().copied() {
        let ip = match state.config.tls.mode {
            TlsMode::Proxy => client_ip::resolve(peer.ip(), req.headers(), &state.config.tls.trusted_proxies),
            TlsMode::Rustls => peer.ip(),
        };
        req.extensions_mut().insert(ClientIp(ip));
    }
    next.run(req).await
}

#[derive(Template)]
#[template(path = "index.html")]
struct IndexPage<'a> {
    t: &'a i18n::Ui,
    brand: &'a crate::theme::Brand,
    sign_in_available: bool,
    lang_next: Option<String>,
    signed_in: bool,
    csrf: &'a str,
}

async fn index(State(state): State<AppState>, auth: Option<Authed>, Lang(locale): Lang) -> Response {
    if auth.is_some() {
        return axum::response::Redirect::to("/devices").into_response();
    }
    let page = IndexPage {
        t: i18n::ui(locale),
        brand: &state.theme.brand,
        sign_in_available: state.oidc.is_some(),
        lang_next: Some("/".into()),
        signed_in: false,
        csrf: "",
    };
    match page.render() {
        Ok(body) => {
            let mut resp = Html(body).into_response();
            i18n::mark(&mut resp, locale);
            resp
        }
        Err(e) => {
            tracing::error!(error = %e, "template render failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

pub(super) async fn healthz() -> &'static str {
    "ok"
}

async fn readyz(State(state): State<AppState>) -> Response {
    let report = state
        .readiness
        .current(
            &state.pool,
            &state.keyring,
            state.oidc.as_deref(),
            Duration::from_secs(1),
        )
        .await;
    let status = if report.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let body = serde_json::json!({
        "status": if report.is_ready() { "ready" } else { "not_ready" },
        "checks": report,
    });
    (status, [(header::CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

async fn not_found() -> error::AppError {
    error::Code::NotFound.into()
}
