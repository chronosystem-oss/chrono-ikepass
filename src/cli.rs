//! Command line interface.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::config::{self, ConfigError, EnvMap, Settings, TlsMode};
use crate::domain::secret::DeviceSecret;
use crate::{server, storage, telemetry, tls};

/// sysexits.h EX_CONFIG; systemd can stop restarting on it.
pub const EXIT_CONFIG: u8 = 78;

#[derive(Debug, Parser)]
#[command(
    name = "ikepass",
    version,
    about = "Per-device, time-limited IKEv2 VPN approval via OIDC"
)]
pub struct Cli {
    /// Config file [default: $IKEPASS_CONFIG or /etc/ikepass/config.toml]
    #[arg(long, global = true, value_name = "PATH")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the public, internal and metrics listeners
    Serve,
    /// Configuration tools
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Apply database migrations and exit
    Migrate,
    /// Print a newly generated device secret (for tests and manual setups)
    GenSecret {
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=100))]
        count: u32,
    },
    /// Print the version
    Version,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Validate the configuration, resolve secrets and load keys and certificates
    Check,
}

pub fn run(cli: Cli) -> ExitCode {
    let env = EnvMap::from_process();
    let path = config::config_path(cli.config.as_deref(), &env);
    match cli.command {
        Command::Version => {
            println!("ikepass {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::GenSecret { count } => gen_secret(count),
        Command::Config {
            command: ConfigCommand::Check,
        } => config_check(&path, &env),
        Command::Migrate => with_settings(&path, &env, |settings| async move {
            let pool = storage::connect(&settings.config.storage).await?;
            storage::migrate(&pool).await?;
            pool.close().await;
            tracing::info!("migrations applied");
            Ok(())
        }),
        Command::Serve => with_settings(&path, &env, |settings| async move {
            let srv = server::Server::prepare(settings).await?;
            srv.run(server::shutdown_signal()).await
        }),
    }
}

fn gen_secret(count: u32) -> ExitCode {
    for _ in 0..count {
        match DeviceSecret::generate() {
            Ok(s) => println!("{}", s.expose()),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

fn load(path: &Path, env: &EnvMap) -> Result<Settings, ExitCode> {
    Settings::load(path, env).map_err(|e| {
        eprintln!("{}: {e}", path.display());
        match e {
            ConfigError::NotFound(_)
            | ConfigError::Parse(_)
            | ConfigError::BadEnvKey(_)
            | ConfigError::Invalid(_) => ExitCode::from(EXIT_CONFIG),
        }
    })
}

fn config_check(path: &Path, env: &EnvMap) -> ExitCode {
    let settings = match load(path, env) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let c = &settings.config;
    let mut tls_errors = Vec::new();
    if c.tls.mode == TlsMode::Rustls
        && let (Some(cert), Some(key)) = (&c.tls.cert_file, &c.tls.key_file)
        && let Err(e) = tls::server_config(cert, key, None)
    {
        tls_errors.push(format!("tls: {e}"));
    }
    if let Some(t) = &c.internal_tls
        && let Err(e) = tls::server_config(&t.cert_file, &t.key_file, t.client_ca_file.as_deref())
    {
        tls_errors.push(format!("internal_tls: {e}"));
    }
    for w in &settings.warnings {
        eprintln!("warning: {w}");
    }
    if !tls_errors.is_empty() {
        eprintln!("{}: invalid configuration:", path.display());
        for e in tls_errors {
            eprintln!("  - {e}");
        }
        return ExitCode::from(EXIT_CONFIG);
    }
    println!(
        "{}: OK (public {} tls={:?}, internal {}, metrics {}, keys {}, nas {})",
        path.display(),
        c.server.public_listen,
        c.tls.mode,
        c.server.internal_listen,
        c.server.metrics_listen,
        settings.keyring.key_ids().collect::<Vec<_>>().join(","),
        c.nas.len()
    );
    ExitCode::SUCCESS
}

fn with_settings<F, Fut>(path: &Path, env: &EnvMap, f: F) -> ExitCode
where
    F: FnOnce(Settings) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    let settings = match load(path, env) {
        Ok(s) => s,
        Err(code) => return code,
    };
    telemetry::init_logging(&settings.config.log);
    let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(f(settings)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "fatal");
            ExitCode::FAILURE
        }
    }
}
