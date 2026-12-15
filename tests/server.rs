/*
 * chrono-ikepass
 * server.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Starts the real listeners on ephemeral ports and exercises them over TCP.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ikepass::config::{EnvMap, Settings};
use ikepass::crypto::encode_key;
use ikepass::server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tower::ServiceExt as _;

const TOKEN: &str = "0123456789abcdef0123456789abcdef-test";

struct Env {
    dir: tempfile::TempDir,
    env: EnvMap,
}

impl Env {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("keys.toml");
        std::fs::write(&key, format!("k1 = \"{}\"\n", encode_key(&[9u8; 32]))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let env = EnvMap::from_pairs([
            ("IKEPASS_RADIUS_TOKEN", TOKEN),
            ("IKEPASS_DAE_SECRET_GW1", "dae-secret-0123456789"),
        ]);
        Self { dir, env }
    }

    fn config(&self, tls: &str) -> PathBuf {
        let toml = format!(
            r#"
[server]
public_listen = "127.0.0.1:0"
internal_listen = "127.0.0.1:0"
metrics_listen = "127.0.0.1:0"
public_url = "https://vpn.example.com"
default_locale = "ja"
shutdown_grace_secs = 2

{tls}

[storage]
url = "sqlite://{db}"

[crypto]
primary = "k1"
key_file = "{key}"

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"

[[class_map]]
idp_group = "staff"
class = "vg:staff"

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
"#,
            db = self.dir.path().join("ikepass.db").display(),
            key = self.dir.path().join("keys.toml").display(),
        );
        let path = self.dir.path().join("config.toml");
        std::fs::write(&path, toml).unwrap();
        path
    }

    fn settings(&self, tls: &str) -> Settings {
        Settings::load(&self.config(tls), &self.env).unwrap()
    }
}

const PROXY_TLS: &str = "[tls]\nmode = \"proxy\"\ntrusted_proxies = [\"127.0.0.1\"]";

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

#[tokio::test]
async fn listeners_serve_health_ready_internal_and_metrics() {
    let env = Env::new();
    let srv = Server::prepare(env.settings(PROXY_TLS)).await.unwrap();
    let (public, internal, metrics) = (srv.public_addr(), srv.internal_addr(), srv.metrics_addr());
    assert_ne!(public.port(), 0);
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(srv.run(async move {
        let _ = stop_rx.await;
    }));

    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    // public
    let r = http.get(format!("http://{public}/healthz")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");

    let r = http.get(format!("http://{public}/readyz")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(body["status"], "ready");
    assert_eq!(body["checks"]["database"], "ok");
    assert_eq!(body["checks"]["crypto"], "ok");
    assert_eq!(body["checks"]["oidc"], "not_configured");

    let r = http.get(format!("http://{public}/")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers()["content-language"], "ja");
    assert_eq!(r.headers()["x-content-type-options"], "nosniff");
    assert!(
        r.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("default-src 'self'")
    );
    assert_eq!(r.headers()["referrer-policy"], "same-origin");
    assert!(r.headers().contains_key("strict-transport-security"));
    let html = r.text().await.unwrap();
    assert!(html.contains("<html lang=\"ja\">"));
    assert!(html.contains("VPN 端末の承認"));

    let r = http
        .get(format!("http://{public}/"))
        .header("accept-language", "en-US,en;q=0.9")
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()["content-language"], "en");
    assert!(r.text().await.unwrap().contains("VPN device approval"));

    let r = http.get(format!("http://{public}/nope")).send().await.unwrap();
    assert_eq!(r.status(), 404);
    // The internal API is not reachable on the public listener.
    let r = http.get(format!("http://{public}/metrics")).send().await.unwrap();
    assert_eq!(r.status(), 404);

    // internal
    let r = http
        .get(format!("http://{internal}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    assert!(
        r.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Basic")
    );
    let r = http
        .get(format!("http://{internal}/healthz"))
        .header("authorization", basic("freeradius", "wrong-token"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = http
        .get(format!("http://{internal}/healthz"))
        .header("authorization", basic("someone", TOKEN))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = http
        .get(format!("http://{internal}/healthz"))
        .header("authorization", basic("freeradius", TOKEN))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");

    // metrics
    let r = http
        .get(format!("http://{metrics}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let text = r.text().await.unwrap();
    assert!(text.contains("ikepass_build_info"), "{text}");
    assert!(text.contains("ikepass_ready"), "{text}");
    assert!(
        text.contains("ikepass_http_requests_total{listener=\"public\",route=\"/healthz\",status=\"200\"}"),
        "{text}"
    );
    assert!(!text.contains(TOKEN));

    // graceful shutdown
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .expect("server stops within the grace period")
        .unwrap()
        .unwrap();
    assert!(http.get(format!("http://{public}/healthz")).send().await.is_err());
}

#[tokio::test]
async fn shutdown_writes_merged_rejects() {
    let env = Env::new();
    let srv = Server::prepare(env.settings(PROXY_TLS)).await.unwrap();
    let internal = srv.internal_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(srv.run(async move {
        let _ = stop_rx.await;
    }));
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let body = serde_json::json!({
        "User-Name": { "type": "string", "value": ["nobody+zzzz@vpn.example.com"] },
        "NAS-Identifier": { "type": "string", "value": ["gw1"] },
        "Calling-Station-Id": { "type": "string", "value": ["198.51.100.23[4500]"] },
    });
    for _ in 0..4 {
        let r = http
            .post(format!("http://{internal}/internal/v1/radius/post-auth-reject"))
            .header("authorization", basic("freeradius", TOKEN))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 204);
    }
    stop_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();

    let pool = sqlx::SqlitePool::connect(&format!(
        "sqlite://{}",
        env.dir.path().join("ikepass.db").display()
    ))
    .await
    .unwrap();
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT details FROM audit_log WHERE action = 'radius.reject' ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    let last: serde_json::Value = serde_json::from_str(&rows[1]).unwrap();
    assert_eq!(last["repeated"], 3);
    assert_eq!(last["reason"], "authentication_failed");
}

#[tokio::test]
async fn internal_api_returns_503_when_not_ready() {
    let env = Env::new();
    let srv = Server::prepare(env.settings(PROXY_TLS)).await.unwrap();
    let state = srv.state().clone();
    assert!(state.readiness.is_ready());
    state.readiness.force(false);
    let router = ikepass::http::internal_router(state.clone());

    let req = |auth: Option<String>| {
        let mut b = Request::get("/healthz");
        if let Some(a) = auth {
            b = b.header("authorization", a);
        }
        b.body(Body::empty()).unwrap()
    };
    let r = router
        .clone()
        .oneshot(req(Some(basic("freeradius", TOKEN))))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
    // Authentication is still checked first.
    let r = router.clone().oneshot(req(None)).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

    state.readiness.force(true);
    let r = router
        .oneshot(req(Some(basic("freeradius", TOKEN))))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
}

#[tokio::test]
async fn proxy_mode_logs_forwarded_client() {
    // X-Forwarded-For from a trusted peer must not break request handling.
    let env = Env::new();
    let srv = Server::prepare(env.settings(PROXY_TLS)).await.unwrap();
    let public = srv.public_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(srv.run(async move {
        let _ = stop_rx.await;
    }));
    let r = reqwest::Client::new()
        .get(format!("http://{public}/healthz"))
        .header("x-forwarded-for", "203.0.113.5, not-an-ip")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

fn write_cert(dir: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    std::fs::write(&cert, ck.cert.pem()).unwrap();
    std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    (cert, key, ck.cert.der().to_vec())
}

#[tokio::test]
async fn rustls_mode_serves_https() {
    let env = Env::new();
    let (cert, key, der) = write_cert(env.dir.path());
    let tls = format!(
        "[tls]\nmode = \"rustls\"\ncert_file = \"{}\"\nkey_file = \"{}\"",
        cert.display(),
        key.display()
    );
    let srv = Server::prepare(env.settings(&tls)).await.unwrap();
    let public = srv.public_addr();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(srv.run(async move {
        let _ = stop_rx.await;
    }));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(rustls_pki_types::CertificateDer::from(der)).unwrap();
    let client_cfg = rustls::ClientConfig::builder_with_provider(ikepass::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(public).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let mut stream = connector.connect(name, tcp).await.unwrap();
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert!(resp.ends_with("ok"), "{resp}");

    // Plain HTTP to the TLS port must fail.
    assert!(
        reqwest::Client::new()
            .get(format!("http://{public}/healthz"))
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .is_err()
    );

    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn auto_migrate_off_requires_migrated_db() {
    let env = Env::new();
    let mut settings = env.settings(PROXY_TLS);
    settings.config.storage.auto_migrate = false;
    let err = Server::prepare(settings)
        .await
        .err()
        .expect("must refuse an unmigrated database");
    assert!(format!("{err:#}").contains("ikepass migrate"), "{err:#}");
}

#[test]
fn cli_config_check_and_gen_secret() {
    let bin = env!("CARGO_BIN_EXE_ikepass");
    let env = Env::new();
    let path = env.config(PROXY_TLS);
    let run = |args: &[&str], with_secrets: bool| {
        let mut cmd = std::process::Command::new(bin);
        cmd.args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default());
        if with_secrets {
            cmd.env("IKEPASS_RADIUS_TOKEN", TOKEN)
                .env("IKEPASS_DAE_SECRET_GW1", "dae-secret-0123456789");
        }
        cmd.output().unwrap()
    };

    let ok = run(&["config", "check", "--config", path.to_str().unwrap()], true);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stdout).contains("OK"));
    assert!(!String::from_utf8_lossy(&ok.stdout).contains(TOKEN));

    let missing = run(&["config", "check", "--config", path.to_str().unwrap()], false);
    assert_eq!(missing.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("IKEPASS_RADIUS_TOKEN is not set"));

    let nofile = run(
        &["config", "check", "--config", "/nonexistent/ikepass.toml"],
        true,
    );
    assert_eq!(nofile.status.code(), Some(78));

    let migrate = run(&["migrate", "--config", path.to_str().unwrap()], true);
    assert!(
        migrate.status.success(),
        "{}",
        String::from_utf8_lossy(&migrate.stderr)
    );

    let secret = run(&["gen-secret", "--count", "3"], false);
    assert!(secret.status.success());
    let out = String::from_utf8(secret.stdout).unwrap();
    let lines: Vec<_> = out.lines().collect();
    assert_eq!(lines.len(), 3);
    assert!(
        lines
            .iter()
            .all(|l| ikepass::domain::secret::DeviceSecret::is_well_formed(l))
    );

    let version = run(&["version"], false);
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("ikepass "));
}

/// S-3: a configuration without any `[[nas]]` is refused (exit 78), not accepted with a warning.
#[test]
fn cli_without_nas_exits_78() {
    let bin = env!("CARGO_BIN_EXE_ikepass");
    let env = Env::new();
    let path = env.config(PROXY_TLS);
    let toml = std::fs::read_to_string(&path).unwrap();
    let cut = toml.find("[[nas]]").unwrap();
    std::fs::write(&path, &toml[..cut]).unwrap();
    let out = std::process::Command::new(bin)
        .args(["config", "check", "--config", path.to_str().unwrap()])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("IKEPASS_RADIUS_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(78));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("at least one [[nas]] is required"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let serve = std::process::Command::new(bin)
        .args(["serve", "--config", path.to_str().unwrap()])
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("IKEPASS_RADIUS_TOKEN", TOKEN)
        .output()
        .unwrap();
    assert_eq!(serve.status.code(), Some(78));
}

async fn presented_cert(addr: std::net::SocketAddr, root: &[u8]) -> Result<Vec<u8>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls_pki_types::CertificateDer::from(root.to_vec()))
        .unwrap();
    let client_cfg = rustls::ClientConfig::builder_with_provider(ikepass::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
    let stream = connector.connect(name, tcp).await.map_err(|e| e.to_string())?;
    let (_, conn) = stream.get_ref();
    Ok(conn.peer_certificates().unwrap()[0].to_vec())
}

#[tokio::test]
async fn tls_reload_swaps_the_certificate() {
    let env = Env::new();
    let (cert, key, first) = write_cert(env.dir.path());
    let tls = format!(
        "[tls]\nmode = \"rustls\"\ncert_file = \"{}\"\nkey_file = \"{}\"",
        cert.display(),
        key.display()
    );
    let srv = Server::prepare(env.settings(&tls)).await.unwrap();
    let public = srv.public_addr();
    let reloader = srv.tls_reloader();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(srv.run(async move {
        let _ = stop_rx.await;
    }));
    assert_eq!(presented_cert(public, &first).await.unwrap(), first);

    // Broken files: reload fails and the old certificate stays.
    std::fs::write(&cert, "not a pem").unwrap();
    assert!(reloader.reload().is_err());
    assert_eq!(presented_cert(public, &first).await.unwrap(), first);

    // New files (what certbot does before sending SIGHUP).
    let (_, _, second) = write_cert(env.dir.path());
    assert_eq!(reloader.reload().unwrap(), vec!["public"]);
    assert_eq!(presented_cert(public, &second).await.unwrap(), second);
    assert!(presented_cert(public, &first).await.is_err());

    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
}
