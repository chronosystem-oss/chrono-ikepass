/*
 * chrono-ikepass
 * it_ike.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! IKE integration test (design §10.3 "結合 (IKE)" and "障害"): a strongSwan client doing
//! `IKEv2` + EAP-MSCHAPv2 against a strongSwan gateway (eap-radius, DAE, pools by Class),
//! `FreeRADIUS` with contrib/freeradius, and ikepass on the host.
//!
//! Needs Docker. Run `scripts/it-ike.sh`; plain `cargo test` skips it (`#[ignore]`).

#[path = "support/seed.rs"]
mod seed;

use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use ikepass::config::{EnvMap, Settings};
use ikepass::crypto::encode_key;
use ikepass::dae::packet;
use ikepass::devices::{self, Revoker};
use ikepass::profile::proposals as P;
use ikepass::server::Server;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use seed::{DeviceSpec, HOUR_MS, Seeded, Seeder};
use std::fmt::Write as _;
use tokio::sync::oneshot;

const RADIUS_SECRET: &str = "it-radius-secret-0123456789abcdef";
const DAE_SECRET: &str = "it-dae-secret-0123456789";
const HOST_NAME: &str = "host.docker.internal";
const INTERNAL_PORT: u16 = 18443;
const DAE_PORT: u16 = 13799;
const CROSSCHECK_PORT: u16 = 13800;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn work_dir() -> PathBuf {
    std::env::var_os("IKEPASS_IT_WORK").map_or_else(|| root().join("target/it-ike"), PathBuf::from)
}

fn token() -> String {
    std::env::var("IKEPASS_IT_RADIUS_TOKEN")
        .unwrap_or_else(|_| "it-radius-token-0123456789abcdef-0123".into())
}

fn compose(args: &[&str]) -> Command {
    let mut c = Command::new("docker");
    c.arg("compose")
        .arg("-f")
        .arg(root().join("tests/integration/ike/compose.yaml"))
        .args(args)
        .env("IKEPASS_IT_WORK", work_dir())
        .env("IKEPASS_IT_RADIUS_TOKEN", token());
    c
}

fn run(mut c: Command, stdin: Option<&str>) -> Output {
    use std::io::Write as _;
    c.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = c.spawn().expect("docker is installed");
    if let Some(s) = stdin {
        child.stdin.take().unwrap().write_all(s.as_bytes()).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
}

fn exec(service: &str, cmd: &[&str]) -> Output {
    let mut args = vec!["exec", "-T", service];
    args.extend_from_slice(cmd);
    run(compose(&args), None)
}

fn logs(service: &str) -> String {
    text(&run(compose(&["logs", "--no-color", service]), None))
}

/// Brings the stack down even when an assertion fails.
struct Stack;

impl Drop for Stack {
    fn drop(&mut self) {
        if std::env::var_os("IKEPASS_IT_KEEP").is_none() {
            let _ = run(compose(&["down", "--remove-orphans", "--timeout", "2"]), None);
        }
    }
}

fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name.push(DnType::CommonName, name);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap()
}

fn leaf(name: &str, issuer: &CertifiedIssuer<'static, KeyPair>) -> (String, String) {
    let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
    p.subject_alt_names = vec![SanType::DnsName(name.try_into().unwrap())];
    p.distinguished_name.push(DnType::CommonName, name);
    p.use_authority_key_identifier_extension = true;
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = p.signed_by(&key, issuer).unwrap();
    (cert.pem(), key.serialize_pem())
}

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

/// Internal-API TLS for `FreeRADIUS` (CA mounted into the `FreeRADIUS` container).
fn write_internal_certs(dir: &Path) -> (PathBuf, PathBuf) {
    let internal_ca = ca("ikepass integration test CA");
    let (cert, key) = leaf(HOST_NAME, &internal_ca);
    write(&dir.join("ikepass-ca.pem"), &internal_ca.pem());
    let (c, k) = (dir.join("internal.pem"), dir.join("internal.key"));
    write(&c, &cert);
    write(&k, &key);
    (c, k)
}

/// The gateway certificate and the strongSwan files built from contrib/strongswan with
/// test values; one client connection per device.
/// (connection, device, client `over_time`, client (IKE, ESP) proposals)
type ClientConn<'a> = (&'a str, &'a Seeded, Option<&'a str>, Option<(&'a str, &'a str)>);

fn write_ike_files(dir: &Path, devices: &[ClientConn<'_>]) {
    let _ = std::fs::remove_dir_all(dir.join("gw"));
    let _ = std::fs::remove_dir_all(dir.join("client"));
    let vpn_ca = ca("ikepass IKE test CA");
    let (gw_cert, gw_key) = leaf("vpn.example.com", &vpn_ca);
    write(&dir.join("gw/swanctl/x509/vpn.example.com.pem"), &gw_cert);
    write(&dir.join("gw/swanctl/private/vpn.example.com.key"), &gw_key);
    write(
        &dir.join("gw/swanctl/swanctl.conf"),
        &std::fs::read_to_string(root().join("contrib/strongswan/swanctl.conf")).unwrap(),
    );
    let eap = std::fs::read_to_string(root().join("contrib/strongswan/eap-radius.conf"))
        .unwrap()
        .replace("CHANGE-ME-to-32-or-more-random-characters", RADIUS_SECRET)
        .replace("CHANGE-ME-dae-secret", DAE_SECRET)
        // Reachable through the published port from the Docker host.
        .replace("listen = 127.0.0.1", "listen = 0.0.0.0");
    write(&dir.join("gw/eap-radius.conf"), &eap);
    std::fs::copy(
        root().join("tests/integration/ike/gw-strongswan.conf"),
        dir.join("gw/strongswan.conf"),
    )
    .unwrap();

    write(&dir.join("client/swanctl/x509ca/ca.pem"), &vpn_ca.pem());
    std::fs::copy(
        root().join("tests/integration/ike/client-strongswan.conf"),
        dir.join("client/strongswan.conf"),
    )
    .unwrap();
    let mut conns = String::from("connections {\n");
    let mut secrets = String::from("secrets {\n");
    for (name, d, over_time, props) in devices {
        // over_time: how long before the received AUTH_LIFETIME the client reauthenticates
        // (strongSwan's default is 10 % of rekey_time = 24 min).
        let over = over_time.map_or_default(|o| format!("over_time = {o}\n"));
        // Pinned proposals: the client offers exactly what one OS's profile offers.
        let (ike, esp) = props.map_or_default(|(i, e)| {
            (
                format!("proposals = {i}\n    "),
                format!("esp_proposals = {e}\n        "),
            )
        });
        write!(
            conns,
            "  {name} {{\n    version = 2\n    remote_addrs = gw\n    vips = 0.0.0.0\n    {over}{ike}\
             local {{\n      auth = eap-mschapv2\n      id = {login}\n      eap_id = {login}\n    }}\n    \
             remote {{\n      auth = pubkey\n      id = vpn.example.com\n    }}\n    \
             children {{\n      {name} {{\n        {esp}remote_ts = 10.64.0.0/16\n      }}\n    }}\n  }}\n",
            login = d.login,
        )
        .unwrap();
        write!(
            secrets,
            "  eap-{name} {{\n    id = {login}\n    secret = \"{secret}\"\n  }}\n",
            login = d.login,
            secret = d.secret,
        )
        .unwrap();
    }
    conns.push_str("}\n");
    secrets.push_str("}\n");
    write(&dir.join("client/swanctl/swanctl.conf"), &(conns + &secrets));
}

fn settings(dir: &Path, cert: &Path, key: &Path) -> Settings {
    let keys = dir.join("keys.toml");
    let _ = std::fs::remove_file(&keys);
    std::fs::write(&keys, format!("k1 = \"{}\"\n", encode_key(&[5u8; 32]))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let bind = if cfg!(target_os = "macos") {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    };
    let toml = format!(
        r#"
[server]
public_listen = "127.0.0.1:0"
internal_listen = "{bind}:{INTERNAL_PORT}"
metrics_listen = "127.0.0.1:0"
public_url = "https://vpn.example.com"
shutdown_grace_secs = 1

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]

[internal_tls]
cert_file = "{cert}"
key_file = "{key}"

[storage]
url = "sqlite://{db}"

[crypto]
primary = "k1"
key_file = "{keys}"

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
dae_address = "127.0.0.1:{DAE_PORT}"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"

[scheduler]
interval_secs = 5
"#,
        cert = cert.display(),
        key = key.display(),
        db = dir.join("ikepass.db").display(),
        keys = keys.display(),
    );
    let path = dir.join("config.toml");
    std::fs::write(&path, toml).unwrap();
    let env = EnvMap::from_pairs([
        ("IKEPASS_RADIUS_TOKEN", token().as_str()),
        ("IKEPASS_DAE_SECRET_GW1", DAE_SECRET),
    ]);
    Settings::load(&path, &env).unwrap()
}

fn wait_until(what: &str, secs: u64, mut ok: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    eprintln!("timed out waiting for {what}");
    false
}

fn ready() {
    let fr = wait_until("FreeRADIUS", 60, || {
        logs("freeradius").contains("Ready to process requests")
    });
    let gw = wait_until("gateway connections", 60, || {
        text(&exec("gw", &["swanctl", "--list-conns"])).contains("rw-contractor")
    });
    let client = wait_until("client connections", 60, || {
        text(&exec("client", &["swanctl", "--list-conns"])).contains("d-staff")
    });
    assert!(
        fr && gw && client,
        "stack did not start:\n{}\n{}",
        logs("gw"),
        logs("freeradius")
    );
}

/// `swanctl --initiate`; returns (success, output).
fn initiate(conn: &str) -> (bool, String) {
    let o = exec(
        "client",
        &["swanctl", "--initiate", "--child", conn, "--timeout", "30"],
    );
    let t = text(&o);
    std::fs::write(work_dir().join(format!("initiate-{conn}.log")), &t).unwrap();
    (o.status.success() && t.contains("successfully"), t)
}

/// The client's `IKE_SAs` for `conn` (empty when none).
fn sas(conn: &str) -> String {
    text(&exec("client", &["swanctl", "--list-sas", "--ike", conn]))
}

fn has_sa(conn: &str) -> bool {
    sas(conn).contains("ESTABLISHED")
}

/// The virtual IP the client got for `conn`, from `swanctl --list-sas`.
fn virtual_ip(conn: &str) -> Option<String> {
    let s = sas(conn);
    s.lines()
        .find(|l| l.trim_start().starts_with("local"))
        .and_then(|l| {
            l.rsplit_once('[')
                .map(|(_, r)| r.trim_end_matches(']').to_owned())
        })
        .filter(|ip| ip.starts_with("10.64."))
}

async fn query_i64(pool: &sqlx::SqlitePool, sql: &'static str, arg: &str) -> i64 {
    sqlx::query_scalar(sql).bind(arg).fetch_one(pool).await.unwrap()
}

async fn last_reject_reason(pool: &sqlx::SqlitePool, login: &str) -> Option<String> {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT details FROM audit_log WHERE action = 'radius.reject' ORDER BY seq DESC")
            .fetch_all(pool)
            .await
            .unwrap();
    rows.iter()
        .filter_map(|d| serde_json::from_str::<serde_json::Value>(d).ok())
        .find(|v| v["login_name"] == login)
        .and_then(|v| v["reason"].as_str().map(str::to_owned))
}

async fn dae_result(pool: &sqlx::SqlitePool, device: uuid::Uuid) -> Option<(String, String, i64)> {
    sqlx::query_as(
        "SELECT reason, result, attempts FROM dae_requests WHERE device_id = ?1 AND result IS NOT NULL \
         ORDER BY created_at DESC LIMIT 1",
    )
    .bind(device)
    .fetch_optional(pool)
    .await
    .unwrap()
}

async fn wait_async<T>(secs: u64, mut f: impl AsyncFnMut() -> Option<T>) -> Option<T> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if let Some(v) = f().await {
            return Some(v);
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    None
}

struct Row {
    case: &'static str,
    expect: String,
    got: String,
    pass: bool,
}

/// radclient (`FreeRADIUS` 3.2.10) sends a Disconnect-Request to a socket of this test:
/// the bytes must equal ikepass's own encoding and radclient must accept ikepass's ACK.
fn radclient_crosscheck() -> Row {
    let sock = UdpSocket::bind(("0.0.0.0", CROSSCHECK_PORT)).unwrap();
    sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let listener = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (n, from) = sock.recv_from(&mut buf).ok()?;
        let req = buf[..n].to_vec();
        let ack =
            packet::build_reply(&req, packet::DISCONNECT_ACK, None, true, DAE_SECRET.as_bytes()).ok()?;
        sock.send_to(&ack, from).ok()?;
        Some(req)
    });
    let input = "User-Name = \"alice+k7mq@vpn.example.com\"\nAcct-Session-Id = \"5f3a0b7c-00000001\"\n\
                 Event-Timestamp = 1795000000\nMessage-Authenticator = 0x00\n";
    let out = run(
        compose(&[
            "exec",
            "-T",
            "freeradius",
            "radclient",
            "-x",
            "-r",
            "1",
            "-t",
            "5",
            "-i",
            "42",
            &format!("{HOST_NAME}:{CROSSCHECK_PORT}"),
            "disconnect",
            DAE_SECRET,
        ]),
        Some(input),
    );
    let log = text(&out);
    std::fs::write(work_dir().join("radclient-crosscheck.log"), &log).unwrap();
    let got = listener.join().unwrap();
    let ours = packet::build_disconnect(
        &packet::Disconnect {
            identifier: 42,
            user_name: "alice+k7mq@vpn.example.com",
            acct_session_id: Some("5f3a0b7c-00000001"),
            event_timestamp: 1_795_000_000,
        },
        DAE_SECRET.as_bytes(),
    )
    .unwrap();
    let same = got.as_deref() == Some(ours.as_slice());
    let verified = got
        .as_deref()
        .is_some_and(|g| packet::verify_request(g, DAE_SECRET.as_bytes()) == Ok(true));
    let acked = log.contains("Received Disconnect-ACK");
    if let Some(g) = &got {
        std::fs::write(work_dir().join("radclient-disconnect.hex"), hex::encode(g)).unwrap();
    }
    Row {
        case: "DAE encoding vs radclient 3.2.10",
        expect: "radclient's Disconnect-Request == ikepass's bytes; radclient accepts ikepass's ACK".into(),
        got: format!(
            "received={} identical={same} verified={verified} radclient_ack={acked}",
            got.is_some()
        ),
        pass: same && verified && acked,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Docker; run scripts/it-ike.sh"]
async fn strongswan_ikev2_eap_radius_end_to_end() {
    let dir = work_dir();
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["ikepass.db", "ikepass.db-wal", "ikepass.db-shm"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let (cert, key) = write_internal_certs(&dir);
    let server = Server::prepare(settings(&dir, &cert, &key)).await.unwrap();
    let state = server.state().clone();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let task = tokio::spawn(server.run(async {
        let _ = stop_rx.await;
    }));
    let s = Seeder {
        pool: state.pool.clone(),
        keyring: state.keyring.clone(),
    };
    let pool = state.pool.clone();

    let staff = s.ready("alice", "st4f", "st4f-x3ta-abcd-efgh-jkmn-pqrs").await;
    let contractor = s
        .device(DeviceSpec::active("bob", "c0nt", "c0nt-secret-value-0001"))
        .await;
    s.approval(contractor.device_id, 9 * HOUR_MS, Some("vg:contractor"))
        .await;
    let short = s
        .device(DeviceSpec::active("carol", "sh0r", "sh0r-secret-value-0001"))
        .await;
    let storm = s
        .device(DeviceSpec::active("carol", "st0r", "st0r-secret-value-0001"))
        .await;
    let tiny = s
        .device(DeviceSpec::active("dave", "t1ny", "t1ny-secret-value-0001"))
        .await;
    let later = s.ready("erin", "l4te", "l4te-secret-value-0001").await;
    let win = s.ready("frank", "w1nd", "w1nd-secret-value-0001").await;
    let droid = s.ready("grace", "andr", "andr-secret-value-0001").await;
    let apple = s.ready("heidi", "appl", "appl-secret-value-0001").await;
    let apple_pq = s.ready("ivan", "appq", "appq-secret-value-0001").await;
    write_ike_files(
        &dir,
        &[
            ("d-staff", &staff, None, None),
            ("d-contractor", &contractor, None, None),
            ("d-short", &short, Some("10s"), None),
            ("d-storm", &storm, None, None),
            ("d-tiny", &tiny, None, None),
            ("d-later", &later, None, None),
            (
                "d-windows",
                &win,
                None,
                Some((P::STRONGSWAN_WINDOWS_IKE, P::STRONGSWAN_WINDOWS_ESP)),
            ),
            (
                "d-android",
                &droid,
                None,
                Some((P::STRONGSWAN_ANDROID_IKE, P::STRONGSWAN_ANDROID_ESP)),
            ),
            (
                "d-apple",
                &apple,
                None,
                Some((P::STRONGSWAN_APPLE_IKE, P::STRONGSWAN_APPLE_ESP)),
            ),
            (
                "d-apple-pq",
                &apple_pq,
                None,
                Some((P::STRONGSWAN_APPLE_PQ_IKE, P::STRONGSWAN_APPLE_PQ_ESP)),
            ),
        ],
    );
    let _stack = Stack;
    let up = run(compose(&["up", "-d", "--no-build"]), None);
    assert!(up.status.success(), "{}", text(&up));
    ready();
    let mut rows = Vec::new();

    // 1. Pools by Class.
    let (ok_staff, out_staff) = initiate("d-staff");
    let ip_staff = virtual_ip("d-staff");
    let (ok_con, out_con) = initiate("d-contractor");
    let ip_con = virtual_ip("d-contractor");
    let gw_log = logs("gw");
    rows.push(Row {
        case: "connect, pool chosen by Class",
        expect: "vg:staff -> 10.64.10.x, vg:contractor -> 10.64.20.x".into(),
        got: format!(
            "staff ok={ok_staff} vip={ip_staff:?}; contractor ok={ok_con} vip={ip_con:?}; switched={}",
            gw_log.contains("switching to peer config 'rw-contractor'")
        ),
        pass: ok_staff
            && ok_con
            && ip_staff.as_deref().is_some_and(|i| i.starts_with("10.64.10."))
            && ip_con.as_deref().is_some_and(|i| i.starts_with("10.64.20.")),
    });
    if !(ok_staff && ok_con) {
        eprintln!("staff:\n{out_staff}\ncontractor:\n{out_con}");
    }

    // 2. Accounting Start recorded with the virtual IP.
    let acct = wait_async(20, async || {
        let n = query_i64(
            &pool,
            "SELECT COUNT(*) FROM sessions s JOIN devices d ON d.id = s.device_id \
             WHERE s.stopped_at IS NULL AND s.framed_ip IS NOT NULL AND d.login_name = ?1",
            &staff.login,
        )
        .await;
        (n > 0).then_some(n)
    })
    .await;
    rows.push(Row {
        case: "Accounting-Start from strongSwan",
        expect: "open session with Framed-IP-Address".into(),
        got: format!("open sessions for staff = {acct:?}"),
        pass: acct.is_some(),
    });

    // 2b. Each OS's proposal set alone is accepted by the contrib gateway (design §7.1).
    for (conn, os, want_ike) in [
        (
            "d-windows",
            "Windows ps1",
            "AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048",
        ),
        (
            "d-android",
            "Android",
            "AES_CBC-256/HMAC_SHA2_256_128/PRF_HMAC_SHA2_256/MODP_2048",
        ),
        ("d-apple", "Apple", "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384"),
        (
            "d-apple-pq",
            "Apple 26",
            "AES_GCM_16-256/PRF_HMAC_SHA2_384/ECP_384/KE1_ML_KEM_768",
        ),
    ] {
        let (ok, out) = initiate(conn);
        let sa = sas(conn);
        let child = sa.contains("AES_GCM_16-256");
        rows.push(Row {
            case: match os {
                "Windows ps1" => "proposals of the Windows ps1 only",
                "Android" => "proposals of Android only",
                "Apple 26" => "proposals of the mobileconfig with ML-KEM-768 only",
                _ => "proposals of the mobileconfig only",
            },
            expect: format!("IKE {want_ike}, ESP AES_GCM_16-256"),
            got: format!("ok={ok} ike={} esp_gcm={child}", sa.contains(want_ike)),
            pass: ok && sa.contains(want_ike) && child,
        });
        if !ok {
            eprintln!("{conn}:\n{out}");
        }
        exec("client", &["swanctl", "--terminate", "--ike", conn]);
    }

    // 3. Approval revoke during a live session: DAE tears the IKE_SA down.
    {
        let user = ikepass::users::get(&mut state.pool.acquire().await.unwrap(), contractor.user_id)
            .await
            .unwrap()
            .unwrap();
        let ctx = devices::Context {
            user: &user,
            session_id: uuid::Uuid::nil(),
            ip: None,
            auth_time: None,
            acr: None,
            amr: Vec::new(),
            geo: ikepass::radius::geo::GeoInfo::default(),
            operator: None,
        };
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        ikepass::approvals::revoke(&mut tx, &ctx, contractor.device_id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        state.dae.wake();
    }
    let dae_con = wait_async(20, async || dae_result(&pool, contractor.device_id).await).await;
    let gone = wait_until("contractor SA gone", 20, || !has_sa("d-contractor"));
    let stop_con = wait_async(20, async || {
        sqlx::query_scalar::<_, Option<String>>(
            "SELECT s.terminate_cause FROM sessions s JOIN devices d ON d.id = s.device_id \
             WHERE d.login_name = ?1 AND s.stopped_at IS NOT NULL LIMIT 1",
        )
        .bind(&contractor.login)
        .fetch_optional(&pool)
        .await
        .unwrap()
    })
    .await;
    rows.push(Row {
        case: "approval revoked while connected (DAE)",
        expect: "Disconnect-ACK, client IKE_SA gone, Accounting-Stop".into(),
        got: format!("dae={dae_con:?} sa_gone={gone} stop={stop_con:?}"),
        pass: dae_con.as_ref().is_some_and(|d| d.1 == "ack") && gone && stop_con.is_some(),
    });

    // 4. Device revoke while connected.
    {
        let user = ikepass::users::get(&mut state.pool.acquire().await.unwrap(), staff.user_id)
            .await
            .unwrap()
            .unwrap();
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
        devices::revoke_as(
            &mut tx,
            &state.config,
            &user,
            staff.device_id,
            ikepass::domain::device::RevokeReason::User,
            Revoker::User(user.id),
            None,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        state.dae.wake();
    }
    let dae_staff = wait_async(20, async || dae_result(&pool, staff.device_id).await).await;
    let gone = wait_until("staff SA gone", 20, || !has_sa("d-staff"));
    let (again, _) = initiate("d-staff");
    rows.push(Row {
        case: "device revoked while connected (DAE)",
        expect: "Disconnect-ACK, IKE_SA gone, reconnect refused".into(),
        got: format!("dae={dae_staff:?} sa_gone={gone} reconnect={again}"),
        pass: dae_staff.as_ref().is_some_and(|d| d.1 == "ack") && gone && !again,
    });

    // 5. Session-Timeout as the IKE auth lifetime: two 100 s approvals. d-short reauthenticates
    // 10 s before the AUTH_LIFETIME it receives (too late: < 60 s left, refused); d-storm keeps
    // strongSwan's 24 min default margin and reauthenticates at once, repeatedly.
    s.approval(short.device_id, 100_000, Some("vg:staff")).await;
    s.approval(storm.device_id, 100_000, Some("vg:staff")).await;
    let t0 = Instant::now();
    let (ok_short, _) = initiate("d-short");
    let (ok_storm, _) = initiate("d-storm");
    let gw_log = logs("gw");
    let short_lifetime = |l: &&str| {
        l.split("AUTH_LIFETIME of ")
            .nth(1)
            .and_then(|r| r.split('s').next())
            .and_then(|n| n.parse::<u32>().ok())
            .is_some_and(|n| n < 200)
    };
    let st_short = gw_log
        .lines()
        .filter(|l| l.contains("received AUTH_LIFETIME"))
        .find(short_lifetime)
        .map(str::to_owned);
    let client_log = logs("client");
    let lt_short = client_log
        .lines()
        .filter(|l| l.contains("received AUTH_LIFETIME"))
        .find(short_lifetime)
        .map(str::to_owned);
    let ended_short = wait_until("d-short SA gone", 130, || !has_sa("d-short"));
    let after_short = t0.elapsed().as_secs();
    // Measured from t0, not from d-short's end: d-short can finish early and leave too little time.
    let storm_wait = 115u64.saturating_sub(t0.elapsed().as_secs());
    let ended_storm = wait_until("d-storm SA gone", storm_wait, || !has_sa("d-storm"));
    let after_storm = t0.elapsed().as_secs();
    let reason_short = last_reject_reason(&pool, &short.login).await;
    let reason_storm = last_reject_reason(&pool, &storm.login).await;
    let accepts_storm =
        sqlx::query_scalar::<_, String>("SELECT details FROM audit_log WHERE action = 'radius.accept'")
            .fetch_all(&pool)
            .await
            .unwrap()
            .iter()
            .filter(|d| d.contains(&storm.login))
            .count();
    rows.push(Row {
        case: "Session-Timeout -> AUTH_LIFETIME, late reauth refused",
        expect: "gateway AUTH_LIFETIME = Session-Timeout (~99 s), client told ~30 s less, SA gone by ~100 s"
            .into(),
        got: format!(
            "ok={ok_short} gw={:?} client={:?} gone_after={after_short}s reauth_reject={reason_short:?}",
            st_short
                .as_deref()
                .map(|l| l.split("[IKE]").last().unwrap_or(l).trim()),
            lt_short
                .as_deref()
                .map(|l| l.split("[IKE]").last().unwrap_or(l).trim()),
        ),
        pass: ok_short
            && ended_short
            && after_short <= 110
            && reason_short.as_deref() == Some("approval_too_short"),
    });
    rows.push(Row {
        case: "reauthentication loop (client margin > AUTH_LIFETIME)",
        expect: format!(
            "at most {} accepts, then reauth_loop; SA gone by ~100 s",
            ikepass::radius::memo::ACCEPT_BURST + 1
        ),
        got: format!(
            "ok={ok_storm} accepts={accepts_storm} reject={reason_storm:?} gone_after={after_storm}s"
        ),
        pass: ok_storm
            && ended_storm
            && after_storm <= 115
            && accepts_storm <= ikepass::radius::memo::ACCEPT_BURST as usize + 1
            && reason_storm.is_some(),
    });

    // 6. post-auth refuses after MSCHAPv2 succeeded (45 s left): no SA despite EAP-Success.
    s.approval(tiny.device_id, 45_000, Some("vg:staff")).await;
    let (ok_tiny, out_tiny) = initiate("d-tiny");
    let reason = last_reject_reason(&pool, &tiny.login).await;
    rows.push(Row {
        case: "post-auth reject (Access-Reject carrying EAP-Success)",
        expect: "no IKE_SA, reason approval_too_short".into(),
        got: format!(
            "initiate_ok={ok_tiny} sa={} reason={reason:?} client_says_failed={}",
            has_sa("d-tiny"),
            out_tiny.contains("failed")
        ),
        pass: !ok_tiny && !has_sa("d-tiny") && reason.as_deref() == Some("approval_too_short"),
    });

    // 7. DAE encoding cross-checked with radclient.
    rows.push(radclient_crosscheck());

    // 8. ikepass stopped: fail closed.
    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    let (ok_later, _) = initiate("d-later");
    rows.push(Row {
        case: "ikepass stopped",
        expect: "connection refused".into(),
        got: format!("initiate_ok={ok_later} sa={}", has_sa("d-later")),
        pass: !ok_later && !has_sa("d-later"),
    });

    for svc in ["gw", "client", "freeradius"] {
        std::fs::write(dir.join(format!("{svc}.log")), logs(svc)).unwrap();
    }
    println!("\n| case | expected | got | result |\n|---|---|---|---|");
    for r in &rows {
        println!(
            "| {} | {} | {} | {} |",
            r.case,
            r.expect,
            r.got,
            if r.pass { "PASS" } else { "FAIL" }
        );
    }
    println!("\nlogs: {}", dir.display());
    assert!(
        rows.iter().all(|r| r.pass),
        "some cases failed; see the table and {}",
        dir.display()
    );
}
