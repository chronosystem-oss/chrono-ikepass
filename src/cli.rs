/*
 * chrono-ikepass
 * cli.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Command line interface.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use crate::config::{self, ConfigError, EnvMap, Settings, TlsMode};
use crate::domain::secret::DeviceSecret;
use crate::{admin, server, storage, telemetry, tls};

/// sysexits.h `EX_CONFIG`; systemd can stop restarting on it.
pub const EXIT_CONFIG: u8 = 78;

#[derive(Debug, Parser)]
#[command(
    name = "ikepass",
    version,
    about = "Per-device, time-limited IKEv2 VPN approval via OIDC"
)]
pub struct Cli {
    /// Config file [default: $`IKEPASS_CONFIG` or /etc/ikepass/config.toml]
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
    /// Administrator tools (API tokens, test devices)
    Admin {
        #[command(subcommand)]
        command: AdminCommand,
    },
    /// Audit log tools
    Audit {
        #[command(subcommand)]
        command: AuditCommand,
    },
    /// Data key rotation (docs/operations.md)
    Keys {
        #[command(subcommand)]
        command: KeysCommand,
    },
    /// Exit 0 if the running server answers `/healthz` on the metrics listener (for container
    /// HEALTHCHECK; distroless images have no curl)
    Healthcheck,
    /// Print the version
    Version,
}

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Admin API tokens (design §4.4). Only their SHA-256 is stored; a new token is shown once.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Devices on behalf of a user (test devices, break-glass). Audited as actor `cli`
    Device {
        #[command(subcommand)]
        command: DeviceCommand,
    },
    /// Approvals of a device
    Approval {
        #[command(subcommand)]
        command: ApprovalCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum DeviceCommand {
    /// Issue a device as the web flow does and print its credentials as JSON on stdout
    /// (shown only now). Needs the data keys (`[crypto]`)
    Issue {
        /// Login name; the user is created when missing (it cannot sign in to the web pages)
        #[arg(long = "user", value_name = "USERNAME")]
        username: String,
        #[arg(long)]
        email: Option<String>,
        /// `IdP` groups for `class_map`, comma separated
        #[arg(long, value_delimiter = ',', required = true)]
        groups: Vec<String>,
        /// ios, ipados, macos, windows, android, other
        #[arg(long)]
        os: String,
        /// Device label [default: "<os> (cli)"]
        #[arg(long)]
        label: Option<String>,
        /// Also approve the device for this many hours (at most `policy.approval_hours`)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        approve_hours: Option<u32>,
    },
    /// Revoke a device and disconnect its sessions (the server sends the Disconnect-Requests
    /// within 30 s)
    Revoke {
        #[arg(value_name = "DEVICE_ID")]
        id: uuid::Uuid,
    },
    /// List a user's devices
    List {
        #[arg(long = "user", value_name = "USERNAME")]
        username: String,
        /// One JSON object per line instead of a table
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApprovalCommand {
    /// End every live approval of a device and disconnect its sessions; the device stays active
    Revoke {
        #[arg(value_name = "DEVICE_ID")]
        device_id: uuid::Uuid,
    },
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create a token and print it once
    Create {
        /// Unique name, e.g. the system that will use it
        #[arg(long)]
        name: String,
        /// devices:read, devices:revoke, audit:read (repeatable; default: all three)
        #[arg(long = "scope", value_name = "SCOPE")]
        scopes: Vec<String>,
        /// Expire after this many days (default: never)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=3650))]
        expires_days: Option<u32>,
    },
    /// List tokens (never the token values)
    List,
    /// Revoke a token by name or id
    Revoke {
        #[arg(value_name = "NAME_OR_ID")]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum KeysCommand {
    /// Count stored values per key id
    Status,
    /// Re-seal every device secret that is not under crypto.primary
    Rotate,
}

#[derive(Debug, Subcommand)]
pub enum AuditCommand {
    /// Check the hash chain and that every device and approval has the audit row that
    /// created it. Exit status 1 names the first bad row
    Verify,
    /// Print audit rows as JSON Lines
    Export {
        /// Only rows with a sequence number greater than this
        #[arg(long, default_value_t = 0)]
        since: i64,
    },
}

/// `audit verify` found a problem.
pub const EXIT_AUDIT_BROKEN: u8 = 1;
/// The command could not run (database, arguments).
pub const EXIT_ERROR: u8 = 2;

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
        Command::Healthcheck => healthcheck(&path, &env),
        Command::Keys {
            command: KeysCommand::Status,
        } => with_storage(&path, &env, keys_status),
        Command::Keys {
            command: KeysCommand::Rotate,
        } => {
            let keyring = match config::load_raw(&path, &env).and_then(|c| config::load_keyring(&c, &env)) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}: {e}", path.display());
                    return ExitCode::from(EXIT_CONFIG);
                }
            };
            with_storage(&path, &env, move |pool| keys_rotate(pool, keyring))
        }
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
        Command::Admin {
            command: AdminCommand::Token { command },
        } => with_storage(&path, &env, |pool| token(pool, command)),
        Command::Admin {
            command: AdminCommand::Device { command },
        } => device(&path, &env, command),
        Command::Admin {
            command:
                AdminCommand::Approval {
                    command: ApprovalCommand::Revoke { device_id },
                },
        } => {
            let operator = crate::operator::operator_name(&env);
            with_storage(&path, &env, move |pool| async move {
                op_result(
                    crate::operator::revoke_approval(&pool, &operator, device_id).await,
                    |n| {
                        if n == 0 {
                            println!("{device_id}: no live approval");
                        } else {
                            println!("{device_id}: ended {n} approval(s); sessions are disconnected");
                        }
                    },
                )
            })
        }
        Command::Audit {
            command: AuditCommand::Verify,
        } => with_storage(&path, &env, audit_verify),
        Command::Audit {
            command: AuditCommand::Export { since },
        } => with_storage(&path, &env, move |pool| audit_export(pool, since)),
    }
}

/// Expected failures (bad arguments, limits) print a message and exit 2; database errors bubble up.
fn op_result<T>(
    r: Result<T, crate::operator::OpError>,
    ok: impl FnOnce(T),
) -> Result<ExitCode, anyhow::Error> {
    use crate::operator::OpError;
    match r {
        Ok(v) => {
            ok(v);
            Ok(ExitCode::SUCCESS)
        }
        Err(OpError::Db(e)) => Err(e.into()),
        Err(e) => {
            eprintln!("error: {e}");
            Ok(ExitCode::from(EXIT_ERROR))
        }
    }
}

fn device(path: &Path, env: &EnvMap, cmd: DeviceCommand) -> ExitCode {
    use crate::operator;
    let operator = operator::operator_name(env);
    let config = match config::load_raw(path, env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    match cmd {
        DeviceCommand::Issue {
            username,
            email,
            groups,
            os,
            label,
            approve_hours,
        } => {
            let keyring = match config::load_keyring(&config, env) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("{}: {e}", path.display());
                    return ExitCode::from(EXIT_CONFIG);
                }
            };
            let args = operator::IssueArgs {
                username,
                email,
                groups,
                os,
                label,
                approve_hours,
            };
            with_storage(path, env, move |pool| async move {
                let r = operator::issue(&pool, &config, &keyring, &operator, &args).await;
                op_result(r, |issued| {
                    eprintln!(
                        "Device {} issued for {}. The secret is shown only now; store it safely.",
                        issued.device_id, issued.user.login_base
                    );
                    println!("{}", issued.to_json(&config));
                })
            })
        }
        DeviceCommand::Revoke { id } => with_storage(path, env, move |pool| async move {
            let r = operator::revoke_device(&pool, &config, &operator, id).await;
            op_result(r, |changed| {
                if changed {
                    println!("revoked {id}; its sessions are disconnected");
                } else {
                    println!("{id} was not active");
                }
            })
        }),
        DeviceCommand::List { username, json } => with_storage(path, env, move |pool| async move {
            let r = operator::list(&pool, &username).await;
            op_result(r, |(user, list)| print_devices(&user, &list, json))
        }),
    }
}

fn print_devices(user: &crate::users::User, list: &[crate::devices::Device], json: bool) {
    if json {
        for d in list {
            println!(
                "{}",
                serde_json::json!({
                    "device_id": d.id.to_string(),
                    "user": user.login_base,
                    "login_name": d.login_name,
                    "label": d.label,
                    "os": d.os,
                    "status": d.status,
                    "created_at": fmt_opt(Some(d.created_at)),
                    "expires_at": fmt_opt(Some(d.expires_at)),
                    "approval_until": d.approval_until.map(crate::notify::render::rfc3339_ms),
                    "last_connect_at": d.last_connect_at.map(crate::notify::render::rfc3339_ms),
                })
            );
        }
        return;
    }
    println!(
        "{:<36}  {:<40}  {:<20}  {:<8}  {:<13}  {:<24}  {:<24}  approval until",
        "id", "login name", "label", "os", "status", "created", "expires"
    );
    for d in list {
        println!(
            "{:<36}  {:<40}  {:<20}  {:<8}  {:<13}  {:<24}  {:<24}  {}",
            d.id,
            d.login_name,
            d.label,
            d.os,
            d.status,
            fmt_opt(Some(d.created_at)),
            fmt_opt(Some(d.expires_at)),
            fmt_opt(d.approval_until),
        );
    }
}

async fn keys_status(pool: sqlx::SqlitePool) -> Result<ExitCode, anyhow::Error> {
    println!("{:<18} {:<12} {:>8}", "TABLE", "KEY_ID", "ROWS");
    for u in crate::keys::status(&pool).await? {
        println!("{:<18} {:<12} {:>8}", u.table, u.key_id, u.rows);
    }
    Ok(ExitCode::SUCCESS)
}

async fn keys_rotate(
    pool: sqlx::SqlitePool,
    keyring: crate::crypto::Keyring,
) -> Result<ExitCode, anyhow::Error> {
    let n = crate::keys::reseal_devices(&pool, &keyring).await?;
    eprintln!(
        "re-sealed {n} device secret(s) under {}; check `ikepass keys status` before removing an old key",
        keyring.primary_id()
    );
    Ok(ExitCode::SUCCESS)
}

/// Plain HTTP/1.1 GET of `/healthz` on `server.metrics_listen` (a wildcard address is reached
/// through loopback).
fn healthcheck(path: &Path, env: &EnvMap) -> ExitCode {
    use std::io::{Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
    use std::time::Duration;

    let config = match config::load_raw(path, env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let mut addr = config.server.metrics_listen;
    if addr.ip().is_unspecified() {
        let lo = match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        };
        addr = SocketAddr::new(lo, addr.port());
    }
    let timeout = Duration::from_secs(3);
    let result = (|| -> std::io::Result<String> {
        let mut s = TcpStream::connect_timeout(&addr, timeout)?;
        s.set_read_timeout(Some(timeout))?;
        s.set_write_timeout(Some(timeout))?;
        s.write_all(
            format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").as_bytes(),
        )?;
        let mut buf = Vec::new();
        s.take(4096).read_to_end(&mut buf)?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    })();
    match result {
        Ok(r) if r.starts_with("HTTP/1.1 200") => ExitCode::SUCCESS,
        Ok(r) => {
            eprintln!("unhealthy: {}", r.lines().next().unwrap_or_default());
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("unhealthy: {addr}: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Runs `f` with the database only. Secrets and keys are not needed (nor read), so the
/// administrator's shell does not need the service's environment file.
fn with_storage<F, Fut>(path: &Path, env: &EnvMap, f: F) -> ExitCode
where
    F: FnOnce(sqlx::SqlitePool) -> Fut,
    Fut: std::future::Future<Output = Result<ExitCode, anyhow::Error>>,
{
    let config = match config::load_raw(path, env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: cannot start runtime: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };
    rt.block_on(async move {
        let pool = match storage::connect(&config.storage).await {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: opening database: {e}");
                return ExitCode::from(EXIT_ERROR);
            }
        };
        if let Err(e) = storage::ensure_migrated(&pool).await {
            eprintln!("error: {e} (run `ikepass migrate`)");
            return ExitCode::from(EXIT_ERROR);
        }
        let code = match f(pool.clone()).await {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: {e:#}");
                ExitCode::from(EXIT_ERROR)
            }
        };
        pool.close().await;
        code
    })
}

fn fmt_opt(ms: Option<i64>) -> String {
    ms.map_or_else(|| "-".into(), crate::notify::render::rfc3339_ms)
}

async fn token(pool: sqlx::SqlitePool, cmd: TokenCommand) -> Result<ExitCode, anyhow::Error> {
    use secrecy::ExposeSecret as _;
    match cmd {
        TokenCommand::Create {
            name,
            scopes,
            expires_days,
        } => match admin::create_token(&pool, &name, &scopes, expires_days).await {
            Ok(t) => {
                eprintln!(
                    "Token {name} ({}) created. It is shown only now; store it safely.",
                    t.id
                );
                println!("{}", t.token.expose_secret());
                Ok(ExitCode::SUCCESS)
            }
            Err(e @ (admin::TokenError::Db(_) | admin::TokenError::Random(_))) => Err(e.into()),
            Err(e) => {
                eprintln!("error: {e}");
                Ok(ExitCode::from(EXIT_ERROR))
            }
        },
        TokenCommand::List => {
            println!(
                "{:<36}  {:<24}  {:<20}  {:<24}  {:<24}  {:<24}  status",
                "id", "name", "scopes", "created", "expires", "last used"
            );
            let now = storage::now_ms();
            for t in admin::list_tokens(&pool).await? {
                let status = if t.revoked_at.is_some() {
                    "revoked"
                } else if t.expires_at.is_some_and(|e| e <= now) {
                    "expired"
                } else {
                    "active"
                };
                let scopes: Vec<String> = serde_json::from_str(&t.scopes).unwrap_or_default();
                println!(
                    "{:<36}  {:<24}  {:<20}  {:<24}  {:<24}  {:<24}  {status}",
                    t.id,
                    t.name,
                    scopes.join(","),
                    fmt_opt(Some(t.created_at)),
                    fmt_opt(t.expires_at),
                    fmt_opt(t.last_used_at),
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        TokenCommand::Revoke { name } => match admin::revoke_token(&pool, &name).await {
            Ok(true) => {
                println!("revoked {name}");
                Ok(ExitCode::SUCCESS)
            }
            Ok(false) => {
                println!("{name} was already revoked");
                Ok(ExitCode::SUCCESS)
            }
            Err(admin::TokenError::NotFound) => {
                eprintln!("error: no token {name:?}");
                Ok(ExitCode::from(EXIT_ERROR))
            }
            Err(e) => Err(e.into()),
        },
    }
}

/// Design §8.3 / threat-model §4: the chain from the oldest kept row, then the cross-check
/// of devices and approvals against the rows that created them.
async fn audit_verify(pool: sqlx::SqlitePool) -> Result<ExitCode, anyhow::Error> {
    let mut ok = true;
    match crate::audit::verify(&pool).await {
        Ok(n) => println!("audit chain: OK ({n} rows)"),
        Err(crate::audit::VerifyError::Db(e)) => return Err(e.into()),
        Err(e) => {
            println!("audit chain: BROKEN: {e}");
            ok = false;
        }
    }
    let orphans = crate::audit::cross_check(&pool).await?;
    if orphans.is_empty() {
        println!("devices and approvals: OK (each has its audit row)");
    } else {
        ok = false;
        for d in &orphans.devices {
            println!("device without device.issue audit row: {d}");
        }
        for a in &orphans.approvals {
            println!("approval without approval.create audit row: {a}");
        }
    }
    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_AUDIT_BROKEN)
    })
}

async fn audit_export(pool: sqlx::SqlitePool, since: i64) -> Result<ExitCode, anyhow::Error> {
    use std::io::Write as _;
    let mut after = since;
    let stdout = std::io::stdout();
    loop {
        let rows = crate::audit::list(
            &pool,
            &crate::audit::Filter {
                after_seq: Some(after),
                limit: 1000,
                ascending: true,
                ..Default::default()
            },
        )
        .await?;
        let Some(last) = rows.last() else {
            break;
        };
        after = last.seq;
        let mut out = stdout.lock();
        for r in &rows {
            writeln!(out, "{}", r.to_json())?;
        }
    }
    Ok(ExitCode::SUCCESS)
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
