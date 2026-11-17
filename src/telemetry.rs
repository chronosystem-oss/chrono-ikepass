//! Logging and metrics setup.
//!
//! Logs never include secrets, tokens, raw URIs or request bodies; HTTP logs use
//! the matched route template instead of the request path.

use std::sync::OnceLock;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::FmtSpan;

use crate::config::{LogConfig, LogFormat};

/// Installs the global subscriber. Later calls are ignored (tests, CLI re-entry).
pub fn init_logging(cfg: &LogConfig) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&cfg.level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_span_events(FmtSpan::NONE)
        .with_target(true);
    let _ = match cfg.format {
        LogFormat::Json => builder
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .try_init(),
        LogFormat::Text => builder.try_init(),
    };
}

/// Process-wide Prometheus recorder. Shared by every server started in this process.
pub fn metrics_handle() -> PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE
        .get_or_init(|| {
            let recorder = PrometheusBuilder::new()
                .set_buckets_for_metric(
                    Matcher::Suffix("_seconds".into()),
                    &[0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0],
                )
                .expect("bucket list is not empty")
                .build_recorder();
            let handle = recorder.handle();
            // Fails only if another recorder was installed first; metrics then go there.
            let _ = metrics::set_global_recorder(recorder);
            describe_metrics();
            handle
        })
        .clone()
}

pub mod names {
    pub const BUILD_INFO: &str = "ikepass_build_info";
    pub const READY: &str = "ikepass_ready";
    pub const HTTP_REQUESTS_TOTAL: &str = "ikepass_http_requests_total";
    pub const HTTP_REQUEST_SECONDS: &str = "ikepass_http_request_seconds";
    // Design §8.1.
    pub const RADIUS_AUTHORIZE_TOTAL: &str = "ikepass_radius_authorize_total";
    pub const RADIUS_POSTAUTH_TOTAL: &str = "ikepass_radius_postauth_total";
    pub const RADIUS_REQUEST_SECONDS: &str = "ikepass_radius_request_seconds";
    // Added in M2 (see docs/dev-notes.md).
    pub const RADIUS_REJECTS_TOTAL: &str = "ikepass_radius_rejects_total";
    pub const RADIUS_ACCOUNTING_TOTAL: &str = "ikepass_radius_accounting_total";
    pub const DAE_TOTAL: &str = "ikepass_dae_total";
    pub const DEVICES: &str = "ikepass_devices";
    pub const APPROVALS_ACTIVE: &str = "ikepass_approvals_active";
    pub const SESSIONS_ACTIVE: &str = "ikepass_sessions_active";
    pub const FLAGS_TOTAL: &str = "ikepass_flags_total";
    pub const NOTIFY_FAILURES_TOTAL: &str = "ikepass_notify_failures_total";
    // Added in M3.
    pub const SCHEDULER_RUNS_TOTAL: &str = "ikepass_scheduler_runs_total";
    pub const SCHEDULER_ACTIONS_TOTAL: &str = "ikepass_scheduler_actions_total";
}

fn describe_metrics() {
    use metrics::{Unit, describe_counter, describe_gauge, describe_histogram};
    use names::*;
    describe_gauge!(BUILD_INFO, "Build information (always 1)");
    describe_gauge!(READY, "1 when all readiness checks pass");
    describe_counter!(HTTP_REQUESTS_TOTAL, "HTTP requests by listener, route and status");
    describe_histogram!(HTTP_REQUEST_SECONDS, Unit::Seconds, "HTTP request latency");
    describe_counter!(RADIUS_AUTHORIZE_TOTAL, "rlm_rest authorize results");
    describe_counter!(RADIUS_POSTAUTH_TOTAL, "rlm_rest post-auth results");
    describe_histogram!(
        RADIUS_REQUEST_SECONDS,
        Unit::Seconds,
        "Internal RADIUS API latency"
    );
    describe_counter!(
        RADIUS_REJECTS_TOTAL,
        "Access-Rejects recorded by post-auth-reject, by reason"
    );
    describe_counter!(
        RADIUS_ACCOUNTING_TOTAL,
        "rlm_rest accounting requests by status and result"
    );
    describe_counter!(DAE_TOTAL, "Disconnect-Request results (ack, nak, timeout, error)");
    describe_gauge!(DEVICES, "Devices by status");
    describe_gauge!(APPROVALS_ACTIVE, "Approvals currently valid");
    describe_gauge!(SESSIONS_ACTIVE, "Open RADIUS sessions by NAS");
    describe_counter!(FLAGS_TOTAL, "Mismatch flags raised");
    describe_counter!(NOTIFY_FAILURES_TOTAL, "Notification delivery failures");
    describe_counter!(SCHEDULER_RUNS_TOTAL, "Scheduler passes by result");
    describe_counter!(
        SCHEDULER_ACTIONS_TOTAL,
        "Scheduler work done (device_expired, rotation_revoked, dae_queued, session_closed, purged)"
    );
    metrics::gauge!(BUILD_INFO, "version" => env!("CARGO_PKG_VERSION")).set(1.0);
}
