//! Process wiring for `ikepass serve`: storage, state, three listeners, graceful shutdown.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context as _;
use axum::Router;
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use tokio::task::JoinSet;

use crate::config::{Settings, TlsMode};
use crate::http::{self, AppState, Inner, RateLimits, Readiness};
use crate::oidc::OidcClient;
use crate::{storage, telemetry, tls};

const READINESS_INTERVAL: Duration = Duration::from_secs(5);
const METRICS_UPKEEP_INTERVAL: Duration = Duration::from_secs(5);
const HOUSEKEEPING_INTERVAL: Duration = Duration::from_secs(60);

struct Bound {
    name: &'static str,
    listener: std::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
}

/// A server whose sockets are bound but not yet serving.
pub struct Server {
    state: AppState,
    listeners: Vec<Bound>,
    grace: Duration,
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

        let public_tls = match config.tls.mode {
            TlsMode::Rustls => {
                let (cert, key) = config
                    .tls
                    .cert_file
                    .as_deref()
                    .zip(config.tls.key_file.as_deref())
                    .context("tls.cert_file / tls.key_file")?;
                Some(RustlsConfig::from_config(tls::server_config(cert, key, None)?))
            }
            TlsMode::Proxy => None,
        };
        let internal_tls = match &config.internal_tls {
            Some(t) => Some(RustlsConfig::from_config(tls::server_config(
                &t.cert_file,
                &t.key_file,
                t.client_ca_file.as_deref(),
            )?)),
            None => None,
        };

        tls::install_default_provider();
        let oidc = match &config.oidc {
            Some(o) => Some(Arc::new(
                OidcClient::new(o, secrets.oidc_client_secret, &config.server.public_url)
                    .context("building the OIDC client")?,
            )),
            None => None,
        };

        let state = AppState::new(Inner {
            config: config.clone(),
            pool,
            keyring,
            radius_token: secrets.radius_token,
            readiness: Readiness::default(),
            metrics: telemetry::metrics_handle(),
            oidc,
            limits: RateLimits::default(),
        });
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
        })
    }

    pub fn state(&self) -> &AppState {
        &self.state
    }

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
        {
            let pool = state.pool.clone();
            background.spawn(async move {
                let mut tick = tokio::time::interval(HOUSEKEEPING_INTERVAL);
                loop {
                    tick.tick().await;
                    if let Err(e) = storage::purge_expired(&pool).await {
                        tracing::warn!(error = %e, "housekeeping failed");
                    }
                }
            });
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
        state.pool.close().await;
        tracing::info!("ikepass stopped");
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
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
