/*
 * chrono-ikepass
 * telemetry.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Logging and metrics setup.
//!
//! Logs never include secrets, tokens, raw URIs or request bodies; HTTP logs use
//! the matched route template instead of the request path.

use std::sync::OnceLock;

use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::format::FmtSpan;

use crate::config::{LogConfig, LogFormat};
use crate::domain::channel::Channel;
use crate::domain::device::DeviceStatus;

/// Installs the global subscriber. Later calls are ignored (tests, CLI re-entry).
pub fn init_logging(cfg: &LogConfig) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(&cfg.level))
        .unwrap_or_else(|_| EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        // No colour escapes in journald and container logs.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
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
#[expect(clippy::expect_used, reason = "the bucket list is a non-empty constant")]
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
    // Added in M5.
    pub const NOTIFY_SENT_TOTAL: &str = "ikepass_notify_sent_total";
    pub const NOTIFY_DROPPED_TOTAL: &str = "ikepass_notify_dropped_total";
    pub const ADMIN_ACTIONS_TOTAL: &str = "ikepass_admin_actions_total";
    pub const API_REQUESTS_TOTAL: &str = "ikepass_api_requests_total";
    pub const AUDIT_EXPORT_TOTAL: &str = "ikepass_audit_export_total";
    // Added in S-7.
    pub const LOGIN_DENIED_TOTAL: &str = "ikepass_login_denied_total";

    /// Every metric this process exposes (a test scrapes /metrics for each).
    pub const ALL: [&str; 24] = [
        BUILD_INFO,
        READY,
        HTTP_REQUESTS_TOTAL,
        HTTP_REQUEST_SECONDS,
        RADIUS_AUTHORIZE_TOTAL,
        RADIUS_POSTAUTH_TOTAL,
        RADIUS_REQUEST_SECONDS,
        RADIUS_REJECTS_TOTAL,
        RADIUS_ACCOUNTING_TOTAL,
        DAE_TOTAL,
        DEVICES,
        APPROVALS_ACTIVE,
        SESSIONS_ACTIVE,
        FLAGS_TOTAL,
        NOTIFY_FAILURES_TOTAL,
        SCHEDULER_RUNS_TOTAL,
        SCHEDULER_ACTIONS_TOTAL,
        NOTIFY_SENT_TOTAL,
        NOTIFY_DROPPED_TOTAL,
        ADMIN_ACTIONS_TOTAL,
        API_REQUESTS_TOTAL,
        AUDIT_EXPORT_TOTAL,
        GEO_LOADED,
        LOGIN_DENIED_TOTAL,
    ];
    pub const GEO_LOADED: &str = "ikepass_geo_loaded";
}

fn describe_metrics() {
    use metrics::{Unit, describe_counter, describe_gauge, describe_histogram};
    use names::{
        ADMIN_ACTIONS_TOTAL, API_REQUESTS_TOTAL, APPROVALS_ACTIVE, AUDIT_EXPORT_TOTAL, BUILD_INFO, DAE_TOTAL,
        DEVICES, FLAGS_TOTAL, GEO_LOADED, HTTP_REQUEST_SECONDS, HTTP_REQUESTS_TOTAL, LOGIN_DENIED_TOTAL,
        NOTIFY_DROPPED_TOTAL, NOTIFY_FAILURES_TOTAL, NOTIFY_SENT_TOTAL, RADIUS_ACCOUNTING_TOTAL,
        RADIUS_AUTHORIZE_TOTAL, RADIUS_POSTAUTH_TOTAL, RADIUS_REJECTS_TOTAL, RADIUS_REQUEST_SECONDS, READY,
        SCHEDULER_ACTIONS_TOTAL, SCHEDULER_RUNS_TOTAL, SESSIONS_ACTIVE,
    };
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
    describe_counter!(
        NOTIFY_FAILURES_TOTAL,
        "Failed notification delivery attempts by channel"
    );
    describe_counter!(NOTIFY_SENT_TOTAL, "Notifications delivered by channel");
    describe_counter!(
        NOTIFY_DROPPED_TOTAL,
        "Notifications given up (after the retry window or a permanent failure) by channel"
    );
    describe_counter!(
        ADMIN_ACTIONS_TOTAL,
        "Administrator actions by action and via (ui / api)"
    );
    describe_counter!(API_REQUESTS_TOTAL, "Admin API requests by result");
    describe_counter!(
        AUDIT_EXPORT_TOTAL,
        "Audit rows copied to the JSON Lines export by result"
    );
    describe_gauge!(
        GEO_LOADED,
        "1 when the GeoIP databases are loaded (mismatch flags on)"
    );
    describe_counter!(
        LOGIN_DENIED_TOTAL,
        "Sign-ins refused by oidc.allowed_email_domains / required_claims, by reason"
    );
    describe_counter!(SCHEDULER_RUNS_TOTAL, "Scheduler passes by result");
    describe_counter!(
        SCHEDULER_ACTIONS_TOTAL,
        "Scheduler work done (device_expired, rotation_revoked, dae_queued, session_closed, purged)"
    );
    metrics::gauge!(BUILD_INFO, "version" => env!("CARGO_PKG_VERSION")).set(1.0);
    init_series();
}

/// Registers the known label values at zero so every metric of design §8.1 is scraped
/// from the start (a counter that never fired would otherwise be missing).
fn init_series() {
    use names::{
        ADMIN_ACTIONS_TOTAL, API_REQUESTS_TOTAL, APPROVALS_ACTIVE, AUDIT_EXPORT_TOTAL, DAE_TOTAL, DEVICES,
        FLAGS_TOTAL, GEO_LOADED, LOGIN_DENIED_TOTAL, NOTIFY_DROPPED_TOTAL, NOTIFY_FAILURES_TOTAL,
        NOTIFY_SENT_TOTAL, RADIUS_ACCOUNTING_TOTAL, RADIUS_AUTHORIZE_TOTAL, RADIUS_POSTAUTH_TOTAL,
        RADIUS_REJECTS_TOTAL, SCHEDULER_ACTIONS_TOTAL, SCHEDULER_RUNS_TOTAL,
    };
    for result in ["ok", "no_approval", "revoked", "expired", "unknown"] {
        metrics::counter!(RADIUS_AUTHORIZE_TOTAL, "result" => result).absolute(0);
        metrics::counter!(RADIUS_POSTAUTH_TOTAL, "result" => result).absolute(0);
    }
    for result in ["ack", "nak", "timeout", "error"] {
        metrics::counter!(DAE_TOTAL, "result" => result).absolute(0);
    }
    for kind in ["country_change", "asn_change"] {
        metrics::counter!(FLAGS_TOTAL, "kind" => kind).absolute(0);
    }
    for channel in Channel::ALL {
        metrics::counter!(NOTIFY_FAILURES_TOTAL, "channel" => channel.as_str()).absolute(0);
        metrics::counter!(NOTIFY_SENT_TOTAL, "channel" => channel.as_str()).absolute(0);
        metrics::counter!(NOTIFY_DROPPED_TOTAL, "channel" => channel.as_str()).absolute(0);
    }
    for result in ["ok", "error"] {
        metrics::counter!(SCHEDULER_RUNS_TOTAL, "result" => result).absolute(0);
        metrics::counter!(AUDIT_EXPORT_TOTAL, "result" => result).absolute(0);
    }
    for action in [
        "device_expired",
        "rotation_revoked",
        "dae_queued",
        "session_closed",
        "purged",
        "reminder_queued",
    ] {
        metrics::counter!(SCHEDULER_ACTIONS_TOTAL, "action" => action).absolute(0);
    }
    for status in DeviceStatus::ALL {
        metrics::gauge!(DEVICES, "status" => status.as_str()).set(0.0);
    }
    metrics::gauge!(APPROVALS_ACTIVE).set(0.0);
    metrics::gauge!(GEO_LOADED).set(0.0);
    for result in ["ok", "unauthorized", "forbidden", "rate_limited", "error"] {
        metrics::counter!(API_REQUESTS_TOTAL, "result" => result).absolute(0);
    }
    for action in [
        "device_allow",
        "device_reject",
        "device_revoke",
        "session_disconnect",
        "audit_export",
    ] {
        for via in ["ui", "api"] {
            metrics::counter!(ADMIN_ACTIONS_TOTAL, "action" => action, "via" => via).absolute(0);
        }
    }
    for reason in ["email_domain", "required_claim"] {
        metrics::counter!(LOGIN_DENIED_TOTAL, "reason" => reason).absolute(0);
    }
    metrics::counter!(RADIUS_REJECTS_TOTAL, "reason" => "authentication_failed").absolute(0);
    metrics::counter!(RADIUS_ACCOUNTING_TOTAL, "status" => "start", "result" => "recorded").absolute(0);
}
