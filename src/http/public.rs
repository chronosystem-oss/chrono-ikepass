//! Public listener: user UI (design §4.3), `/healthz`, `/readyz`.

use std::net::SocketAddr;
use std::time::Duration;

use askama::Template;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use super::client_ip::{self, ClientIp};
use super::session::Authed;
use super::{AppState, auth, error, i18n, ui};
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
        .route("/static/app.css", get(ui::static_css))
        .route("/static/app.js", get(ui::static_js))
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
    lang: &'a str,
    title: &'a str,
    message: &'a str,
    sign_in: &'a str,
    sign_in_available: bool,
}

async fn index(State(state): State<AppState>, auth: Option<Authed>, headers: HeaderMap) -> Response {
    if auth.is_some() {
        return axum::response::Redirect::to("/devices").into_response();
    }
    let accept = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    let locale = i18n::negotiate(accept, state.config.server.default_locale);
    let text = i18n::index_text(locale);
    let page = IndexPage {
        lang: locale.as_str(),
        title: text.title,
        message: text.message,
        sign_in: text.sign_in,
        sign_in_available: state.oidc.is_some(),
    };
    match page.render() {
        Ok(body) => (
            [
                (header::CONTENT_LANGUAGE, locale.as_str()),
                (header::VARY, "Accept-Language"),
            ],
            Html(body),
        )
            .into_response(),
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

async fn not_found() -> StatusCode {
    StatusCode::NOT_FOUND
}
