//! Public listener: UI placeholder, `/healthz`, `/readyz`.

use std::net::SocketAddr;
use std::time::Duration;

use askama::Template;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};

use super::AppState;
use super::client_ip::{self, ClientIp};
use super::i18n;
use crate::config::TlsMode;

pub(super) fn router(state: AppState) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .fallback(not_found)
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
}

async fn index(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let accept = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    let locale = i18n::negotiate(accept, state.config.server.default_locale);
    let text = i18n::index_text(locale);
    let page = IndexPage {
        lang: locale.as_str(),
        title: text.title,
        message: text.message,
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
        .current(&state.pool, &state.keyring, Duration::from_secs(1))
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
