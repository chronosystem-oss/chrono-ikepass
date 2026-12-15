/*
 * chrono-ikepass
 * server.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Process wiring for `ikepass serve`: storage, state, three listeners, graceful shutdown.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use tokio::task::JoinSet;

use crate::config::{Settings, TlsMode};
use crate::dae::{self, Dae};
use crate::http::{self, AppState, Inner, RateLimits, Readiness};
use crate::notify::{self, Notifier};
use crate::oidc::OidcClient;
use crate::radius::RadiusState;
use crate::radius::geo::Mmdb;
use crate::{scheduler, storage, telemetry, tls};

const READINESS_INTERVAL: Duration = Duration::from_secs(5);
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);

struct Bound {
    name: &'static str,
    listener: std::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
}

/// One TLS listener whose certificate can be re-read from disk.
#[derive(Clone)]
struct Reloadable {
    name: &'static str,
    config: RustlsConfig,
    cert: PathBuf,
    key: PathBuf,
    client_ca: Option<PathBuf>,
}

/// Re-reads the TLS certificates and keys of every TLS listener (design §6.4, on SIGHUP).
/// A listener whose files fail to load keeps serving its previous certificate.
#[derive(Clone, Default)]
pub struct TlsReloader {
    targets: Vec<Reloadable>,
}

impl TlsReloader {
    /// Returns the names of the listeners that were reloaded, or the errors.
    pub fn reload(&self) -> Result<Vec<&'static str>, Vec<String>> {
        let mut done = Vec::new();
        let mut errors = Vec::new();
        for t in &self.targets {
            match tls::server_config(&t.cert, &t.key, t.client_ca.as_deref()) {
                Ok(cfg) => {
                    t.config.reload_from_config(cfg);
                    done.push(t.name);
                }
                Err(e) => errors.push(format!("{}: {e}", t.name)),
            }
        }
        if errors.is_empty() { Ok(done) } else { Err(errors) }
    }
}

/// A server whose sockets are bound but not yet serving.
pub struct Server {
    state: AppState,
    listeners: Vec<Bound>,
    grace: Duration,
    reloader: TlsReloader,
}

impl Server {
    pub async fn prepare(settings: Settings) -> anyhow::Result<Self> {
        let Settings {
            config,
            secrets,
            keyring,
            warnings,
        } = settings;
        for w in &warnings {
            tracing::warn!("config: {w}");
        }
        let config = Arc::new(config);

        let pool = storage::connect(&config.storage)
            .await
            .context("opening database")?;
        if config.storage.auto_migrate {
            storage::migrate(&pool).await.context("applying migrations")?;
        } else {
            storage::ensure_migrated(&pool).await?;
        }

        let mut reloader = TlsReloader::default();
        let public_tls = match config.tls.mode {
            TlsMode::Rustls => {
                let (cert, key) = config
                    .tls
                    .cert_file
                    .as_deref()
                    .zip(config.tls.key_file.as_deref())
                    .context("tls.cert_file / tls.key_file")?;
                let cfg = RustlsConfig::from_config(tls::server_config(cert, key, None)?);
                reloader.targets.push(Reloadable {
                    name: "public",
                    config: cfg.clone(),
                    cert: cert.to_owned(),
                    key: key.to_owned(),
                    client_ca: None,
                });
                Some(cfg)
            }
            TlsMode::Proxy => None,
        };
        let internal_tls = match &config.internal_tls {
            Some(t) => {
                let cfg = RustlsConfig::from_config(tls::server_config(
                    &t.cert_file,
                    &t.key_file,
                    t.client_ca_file.as_deref(),
                )?);
                reloader.targets.push(Reloadable {
                    name: "internal",
                    config: cfg.clone(),
                    cert: t.cert_file.clone(),
                    key: t.key_file.clone(),
                    client_ca: t.client_ca_file.clone(),
                });
                Some(cfg)
            }
            None => None,
        };

        tls::install_default_provider();
        let oidc = match &config.oidc {
            Some(o) => Some(Arc::new(
                OidcClient::new(o, secrets.oidc_client_secret.clone(), &config.server.public_url)
                    .context("building the OIDC client")?,
            )),
            None => None,
        };

        let radius = Arc::new(
            RadiusState::new(&keyring, config.radius.reject_audit_window_secs)
                .context("preparing the internal API")?,
        );
        let dae = Arc::new(Dae::new(&config.nas, &secrets.dae));
        if config.geo.enabled {
            let geo = Mmdb::load(&config.geo).map_err(|e| anyhow::anyhow!(e))?;
            tracing::info!(?geo, "GeoIP databases loaded; mismatch flags on");
            radius.set_geo(Some(Arc::new(geo)));
            metrics::gauge!(crate::telemetry::names::GEO_LOADED).set(1.0);
        }
        let notifier = Arc::new(
            Notifier::new(config.clone(), &secrets).map_err(|e| anyhow::anyhow!("notifications: {e}"))?,
        );
        let theme =
            crate::theme::Theme::load(&config.ui).map_err(|e| anyhow::anyhow!("[ui]: {}", e.join("; ")))?;
        let state = AppState::new(Inner {
            config: config.clone(),
            pool,
            keyring,
            radius_token: secrets.radius_token,
            readiness: Readiness::default(),
            metrics: telemetry::metrics_handle(),
            oidc,
            limits: RateLimits::default(),
            radius,
            dae,
            notifier,
            theme: Arc::new(theme),
        });
        crate::radius::refresh_session_gauge(&state.pool, &state.config).await;
        state
            .readiness
            .refresh(&state.pool, &state.keyring, state.oidc.as_deref())
            .await;

        let bind = |name: &'static str, addr: SocketAddr| {
            std::net::TcpListener::bind(addr).with_context(|| format!("binding {name} listener on {addr}"))
        };
        let listeners = vec![
            Bound {
                name: "public",
                listener: bind("public", config.server.public_listen)?,
                tls: public_tls,
                router: http::public_router(state.clone()),
            },
            Bound {
                name: "internal",
                listener: bind("internal", config.server.internal_listen)?,
                tls: internal_tls,
                router: http::internal_router(state.clone()),
            },
            Bound {
                name: "metrics",
                listener: bind("metrics", config.server.metrics_listen)?,
                tls: None,
                router: http::metrics_router(state.clone()),
            },
        ];
        Ok(Self {
            state,
            listeners,
            grace: Duration::from_secs(config.server.shutdown_grace_secs),
            reloader,
        })
    }

    pub fn state(&self) -> &AppState {
        &self.state
    }

    pub fn tls_reloader(&self) -> TlsReloader {
        self.reloader.clone()
    }

    #[expect(
        clippy::expect_used,
        reason = "every listener is bound before `Server` exists"
    )]
    fn addr(&self, name: &str) -> SocketAddr {
        self.listeners
            .iter()
            .find(|b| b.name == name)
            .and_then(|b| b.listener.local_addr().ok())
            .expect("listener is bound")
    }

    pub fn public_addr(&self) -> SocketAddr {
        self.addr("public")
    }
    pub fn internal_addr(&self) -> SocketAddr {
        self.addr("internal")
    }
    pub fn metrics_addr(&self) -> SocketAddr {
        self.addr("metrics")
    }

    /// Serves until `shutdown` resolves, then drains connections for up to the grace period.
    pub async fn run(self, shutdown: impl Future<Output = ()> + Send) -> anyhow::Result<()> {
        let Self {
            state,
            listeners,
            grace,
            reloader,
        } = self;
        let mut servers: JoinSet<(&'static str, io::Result<()>)> = JoinSet::new();
        let mut handles = Vec::new();
        for b in listeners {
            let handle: Handle<SocketAddr> = Handle::new();
            handles.push(handle.clone());
            let addr = b.listener.local_addr()?;
            let svc = b.router.into_make_service_with_connect_info::<SocketAddr>();
            let name = b.name;
            tracing::info!(listener = name, %addr, tls = b.tls.is_some(), "listening");
            match b.tls {
                None => {
                    let srv = axum_server::from_tcp(b.listener)?.handle(handle);
                    servers.spawn(async move { (name, srv.serve(svc).await) });
                }
                Some(cfg) => {
                    let srv = axum_server::tls_rustls::from_tcp_rustls(b.listener, cfg)?.handle(handle);
                    servers.spawn(async move { (name, srv.serve(svc).await) });
                }
            }
        }

        let mut background = JoinSet::new();
        {
            let state = state.clone();
            background.spawn(async move {
                let mut tick = tokio::time::interval(READINESS_INTERVAL);
                loop {
                    tick.tick().await;
                    state
                        .readiness
                        .refresh(&state.pool, &state.keyring, state.oidc.as_deref())
                        .await;
                }
            });
        }
        #[cfg(unix)]
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(mut hup) => {
                let state = state.clone();
                background.spawn(async move {
                    while hup.recv().await.is_some() {
                        reload(&state, &reloader).await;
                    }
                });
            }
            Err(e) => tracing::warn!(error = %e, "cannot listen for SIGHUP; reload disabled"),
        }
        #[cfg(not(unix))]
        let _ = reloader;
        // DAE sending and the periodic jobs (which also purge short-lived rows).
        background.spawn(dae::run_worker(
            state.dae.clone(),
            state.pool.clone(),
            state.config.clone(),
        ));
        background.spawn(scheduler::run(
            state.pool.clone(),
            state.config.clone(),
            state.dae.clone(),
            state.radius.clone(),
        ));
        background.spawn(notify::run(state.notifier.clone(), state.pool.clone()));
        if state.config.audit.export != crate::config::AuditExport::None {
            background.spawn(crate::audit_export::run(state.pool.clone(), state.config.clone()));
        }
        {
            let metrics = state.metrics.clone();
            background.spawn(async move {
                let mut tick = tokio::time::interval(METRICS_UPKEEP_INTERVAL);
                loop {
                    tick.tick().await;
                    metrics.run_upkeep();
                }
            });
        }

        notify_systemd(&[sd_notify::NotifyState::Ready]);
        tracing::info!(version = env!("CARGO_PKG_VERSION"), "ikepass started");

        let mut failure = None;
        tokio::select! {
            () = shutdown => tracing::info!("shutdown requested"),
            Some(res) = servers.join_next() => {
                failure = Some(match res {
                    Ok((name, Ok(()))) => anyhow::anyhow!("{name} listener stopped unexpectedly"),
                    Ok((name, Err(e))) => anyhow::anyhow!("{name} listener failed: {e}"),
                    Err(e) => anyhow::anyhow!("listener task failed: {e}"),
                });
            }
        }

        notify_systemd(&[sd_notify::NotifyState::Stopping]);
        // Fail closed for the internal API while draining.
        state.readiness.force(false);
        for h in &handles {
            h.graceful_shutdown(Some(grace));
        }
        while let Some(res) = servers.join_next().await {
            if let Ok((name, Err(e))) = res {
                tracing::warn!(listener = name, error = %e, "listener error during shutdown");
            }
        }
        background.shutdown().await;
        let n = crate::radius::flush_rejects(&state.pool, &state.radius, storage::now_ms(), true).await;
        if n > 0 {
            tracing::info!(rows = n, "merged RADIUS rejects written");
        }
        state.pool.close().await;
        tracing::info!("ikepass stopped");
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// SIGHUP: TLS certificates and the `GeoIP` databases are read again (design §6.4). The
/// configuration file itself is not; a change needs a restart. Audited as `system.reload`.
pub async fn reload(state: &AppState, tls: &TlsReloader) {
    let mut done: Vec<&'static str> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    match tls.reload() {
        Ok(names) => done.extend(names),
        Err(e) => errors.extend(e),
    }
    if state.config.geo.enabled {
        match Mmdb::load(&state.config.geo) {
            Ok(geo) => {
                state.radius.set_geo(Some(Arc::new(geo)));
                done.push("geo");
            }
            // The previous databases stay in use.
            Err(e) => errors.push(e),
        }
    }
    if errors.is_empty() {
        tracing::info!(reloaded = ?done, "reloaded on SIGHUP");
    } else {
        tracing::error!(reloaded = ?done, ?errors, "reload on SIGHUP failed in part; previous files stay in use");
    }
    let entry = crate::audit::Entry::new(
        crate::audit::Actor::System,
        "system.reload",
        crate::audit::AuditResult::from_success(errors.is_empty()),
    )
    .details(serde_json::json!({ "reloaded": done, "errors": errors }));
    if let Err(e) = crate::audit::record(&state.pool, &entry).await {
        tracing::error!(error = %e, "audit write failed");
    }
}

fn notify_systemd(states: &[sd_notify::NotifyState]) {
    if let Err(e) = sd_notify::notify(states) {
        tracing::warn!(error = %e, "sd_notify failed");
    }
}

/// Resolves on SIGINT or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %e, "cannot listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                tracing::error!(error = %e, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
}
