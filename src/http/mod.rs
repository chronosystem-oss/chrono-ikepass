//! HTTP listeners (design §4.1): public, internal and metrics.

mod admin;
mod api;
mod auth;
pub mod client_ip;
pub mod error;
pub mod i18n;
mod internal;
mod public;
pub mod ratelimit;
pub mod readiness;
pub mod session;
mod ui;

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderValue, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use metrics_exporter_prometheus::PrometheusHandle;
use secrecy::SecretString;
use sqlx::SqlitePool;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::config::Config;
use crate::crypto::Keyring;
use crate::dae::Dae;
use crate::oidc::OidcClient;
use crate::radius::RadiusState;
use crate::telemetry::names;
pub use ratelimit::RateLimits;
pub use readiness::Readiness;

/// `?notice=` value after an action whose Disconnect-Request was delayed because the
/// browser is inside the tunnel being cut (design §2.8).
pub(crate) const NOTICE_DISCONNECT_SOON: &str = "disconnect-soon";

/// Delays the Disconnect-Request of the tunnel `ip` (the resolved [`client_ip::ClientIp`])
/// came through by `[radius] dae_in_tunnel_delay_secs`. Call in the transaction that
/// queued it, with `since` taken before queueing. True when one was delayed.
pub(crate) async fn hold_own_tunnel(
    state: &AppState,
    conn: &mut sqlx::SqliteConnection,
    ip: Option<&str>,
    since: i64,
) -> Result<bool, sqlx::Error> {
    let delay = std::time::Duration::from_secs(u64::from(state.config.radius.dae_in_tunnel_delay_secs));
    Ok(crate::dae::hold_in_tunnel(conn, ip, since, delay).await? > 0)
}

/// `path` with the disconnect-soon notice when `held`.
pub(crate) fn with_notice(path: &str, held: bool) -> String {
    if !held {
        return path.to_owned();
    }
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}notice={NOTICE_DISCONNECT_SOON}")
}

/// Shared state for all listeners.
#[derive(Clone)]
pub struct AppState(Arc<Inner>);

pub struct Inner {
    pub config: Arc<Config>,
    pub pool: SqlitePool,
    pub keyring: Arc<Keyring>,
    pub radius_token: SecretString,
    pub readiness: Readiness,
    pub metrics: PrometheusHandle,
    /// `None` when `[oidc]` is not configured (sign-in disabled).
    pub oidc: Option<Arc<OidcClient>>,
    pub limits: RateLimits,
    pub radius: Arc<RadiusState>,
    pub dae: Arc<Dae>,
    pub notifier: Arc<crate::notify::Notifier>,
    /// `[ui]`: the theme files and the page branding.
    pub theme: Arc<crate::theme::Theme>,
}

impl AppState {
    pub fn new(inner: Inner) -> Self {
        Self(Arc::new(inner))
    }
}

impl std::ops::Deref for AppState {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Listener {
    Public,
    Internal,
    Metrics,
}

impl Listener {
    fn as_str(self) -> &'static str {
        match self {
            Listener::Public => "public",
            Listener::Internal => "internal",
            Listener::Metrics => "metrics",
        }
    }
}

pub fn public_router(state: AppState) -> Router {
    with_common_layers(public::router(state), Listener::Public)
        .layer(SetResponseHeaderLayer::if_not_present(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::if_not_present(
            header::X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
}

pub fn internal_router(state: AppState) -> Router {
    with_common_layers(internal::router(state), Listener::Internal)
}

pub fn metrics_router(state: AppState) -> Router {
    let r = Router::new()
        .route("/metrics", get(metrics))
        .route("/healthz", get(public::healthz))
        .with_state(state);
    with_common_layers(r, Listener::Metrics)
}

async fn metrics(State(state): State<AppState>) -> Response {
    (
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")],
        state.metrics.render(),
    )
        .into_response()
}

fn with_common_layers(router: Router, listener: Listener) -> Router {
    router.layer(axum::middleware::from_fn(move |req: Request, next: Next| {
        observe(listener, req, next)
    }))
}

/// Records request metrics and a debug log line keyed by the route template, never the raw URI.
async fn observe(listener: Listener, req: Request, next: Next) -> Response {
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_owned())
        .unwrap_or_else(|| "unmatched".to_owned());
    let method = req.method().clone();
    let started = Instant::now();
    let resp = next.run(req).await;
    let elapsed = started.elapsed();
    let status = resp.status().as_u16().to_string();
    metrics::counter!(names::HTTP_REQUESTS_TOTAL,
        "listener" => listener.as_str(), "route" => route.clone(), "status" => status.clone())
    .increment(1);
    metrics::histogram!(names::HTTP_REQUEST_SECONDS, "listener" => listener.as_str(), "route" => route.clone())
        .record(elapsed.as_secs_f64());
    tracing::debug!(listener = listener.as_str(), %method, route, status, elapsed_ms = elapsed.as_millis() as u64, "request");
    resp
}
