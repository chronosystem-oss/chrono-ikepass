/*
 * chrono-ikepass
 * it_radius.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! RADIUS integration test (design §10.3): `FreeRADIUS` 3.2 with contrib/freeradius,
//! `eapol_test` doing EAP-MSCHAPv2 as strongSwan relays it, and ikepass on the host.
//!
//! Needs Docker. Run `scripts/it-radius.sh`; plain `cargo test` skips it (`#[ignore]`).

#[path = "support/seed.rs"]
mod seed;

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use ikepass::config::{EnvMap, Settings};
use ikepass::crypto::encode_key;
use ikepass::server::Server;
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use seed::{DeviceSpec, HOUR_MS, Seeded, Seeder};
use tokio::sync::oneshot;

type SessionRow = (Option<i64>, Option<i64>, Option<String>, Option<String>);

const RADIUS_SECRET: &str = "it-radius-secret-0123456789abcdef";
const HOST_NAME: &str = "host.docker.internal";
const INTERNAL_PORT: u16 = 18443;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn work_dir() -> PathBuf {
    std::env::var_os("IKEPASS_IT_WORK").map_or_else(|| root().join("target/it-radius"), PathBuf::from)
}

fn token() -> String {
    std::env::var("IKEPASS_IT_RADIUS_TOKEN")
        .unwrap_or_else(|_| "it-radius-token-0123456789abcdef-0123".into())
}

fn compose(args: &[&str]) -> Command {
    let mut c = Command::new("docker");
    c.arg("compose")
        .arg("-f")
        .arg(root().join("tests/integration/radius/compose.yaml"))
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

/// Brings the stack down even when an assertion fails.
struct Stack;

impl Drop for Stack {
    fn drop(&mut self) {
        if std::env::var_os("IKEPASS_IT_KEEP").is_none() {
            let _ = run(compose(&["down", "--remove-orphans", "--timeout", "2"]), None);
        }
    }
}

fn write_certs(dir: &Path) -> (PathBuf, PathBuf) {
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(DnType::CommonName, "ikepass integration test CA");
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let mut leaf = CertificateParams::new(vec![HOST_NAME.to_owned()]).unwrap();
    leaf.distinguished_name.push(DnType::CommonName, HOST_NAME);
    // OpenSSL 3 strict verification wants these (libcurl in the FreeRADIUS image).
    leaf.use_authority_key_identifier_extension = true;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate().unwrap();
    let cert = leaf.signed_by(&leaf_key, &ca).unwrap();
    std::fs::write(dir.join("ikepass-ca.pem"), ca.pem()).unwrap();
    let (c, k) = (dir.join("internal.pem"), dir.join("internal.key"));
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&k, leaf_key.serialize_pem()).unwrap();
    (c, k)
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
    // Docker Desktop forwards host.docker.internal to the host's loopback; on Linux the
    // bridge gateway address is used, so listen on all addresses there.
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
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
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
        ("IKEPASS_DAE_SECRET_GW1", "dae-secret-0123456789"),
    ]);
    Settings::load(&path, &env).unwrap()
}

#[derive(Debug)]
struct Eap {
    success: bool,
    accept: bool,
    session_timeout: Option<i64>,
    class: Option<String>,
    interim: Option<i64>,
    log: String,
}

/// Value printed by `eapol_test` after `Attribute <n> (<name>)`.
fn attribute(log: &str, n: u8) -> Option<String> {
    let marker = format!("Attribute {n} (");
    let mut lines = log.lines().skip_while(|l| !l.contains(&marker));
    lines.next()?;
    let v = lines.next()?.trim().strip_prefix("Value: ")?;
    Some(v.trim_matches('\'').to_owned())
}

fn eapol(case: &str, identity: &str, password: &str) -> Eap {
    let conf = format!(
        "network={{\n  key_mgmt=IEEE8021X\n  eap=MSCHAPV2\n  identity=\"{identity}\"\n  password=\"{password}\"\n}}\n"
    );
    std::fs::write(work_dir().join(format!("{case}.conf")), conf).unwrap();
    let out = run(
        compose(&[
            "exec",
            "-T",
            "eapol",
            "eapol_test",
            "-c",
            &format!("/work/{case}.conf"),
            "-a",
            "127.0.0.1",
            "-p",
            "1812",
            "-s",
            RADIUS_SECRET,
            "-N",
            "32:s:gw1",
            "-t",
            "10",
        ]),
        None,
    );
    let log = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    std::fs::write(work_dir().join(format!("{case}.log")), &log).unwrap();
    Eap {
        success: out.status.success() && log.lines().any(|l| l.trim() == "SUCCESS"),
        accept: log.contains("(Access-Accept)"),
        session_timeout: attribute(&log, 27).and_then(|v| v.parse().ok()),
        // eapol_test prints octets as hex.
        class: attribute(&log, 25).map(|v| {
            hex::decode(&v)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or(v)
        }),
        interim: attribute(&log, 85).and_then(|v| v.parse().ok()),
        log,
    }
}

fn radclient_acct(attrs: &str) -> bool {
    let out = run(
        compose(&[
            "exec",
            "-T",
            "freeradius",
            "radclient",
            "-r",
            "1",
            "-t",
            "3",
            "-x",
            "127.0.0.1:1813",
            "acct",
            RADIUS_SECRET,
        ]),
        Some(attrs),
    );
    String::from_utf8_lossy(&out.stdout).contains("Received Accounting-Response")
}

async fn last_reject_reason(pool: &sqlx::SqlitePool) -> Option<String> {
    let d: Option<String> = sqlx::query_scalar(
        "SELECT details FROM audit_log WHERE action = 'radius.reject' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_optional(pool)
    .await
    .unwrap();
    d.and_then(|d| serde_json::from_str::<serde_json::Value>(&d).ok())
        .and_then(|v| v["reason"].as_str().map(str::to_owned))
}

async fn count(pool: &sqlx::SqlitePool, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
}

fn wait_for_freeradius() {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let out = run(compose(&["logs", "freeradius"]), None);
        let log = String::from_utf8_lossy(&out.stdout);
        if log.contains("Ready to process requests") {
            return;
        }
        if Instant::now() > deadline
            || log.contains("Errors reading or parsing")
            || log.contains("Instantiation failed")
        {
            panic!("FreeRADIUS did not start:\n{log}");
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// One row of the result table printed at the end.
struct Row {
    case: &'static str,
    expect: String,
    got: String,
    pass: bool,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs Docker; run scripts/it-radius.sh"]
async fn freeradius_eap_mschapv2_end_to_end() {
    let dir = work_dir();
    std::fs::create_dir_all(&dir).unwrap();
    for f in ["ikepass.db", "ikepass.db-wal", "ikepass.db-shm"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    let (cert, key) = write_certs(&dir);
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

    let ok = s.ready("alice", "k7mq", "k7mq-x3ta-abcd-efgh-jkmn-pqrs").await;
    let revoked = s
        .device(DeviceSpec {
            status: "revoked",
            ..DeviceSpec::active("alice", "rvkd", "revoked-secret")
        })
        .await;
    let over = s.device(DeviceSpec::active("alice", "over", "over-secret")).await;
    s.approval(over.device_id, -60_000, Some("vg:staff")).await;
    let short = s
        .device(DeviceSpec::active("alice", "shrt", "short-secret"))
        .await;
    s.approval(short.device_id, 45_000, Some("vg:staff")).await;
    let cred_expired = s
        .device(DeviceSpec {
            expires_in_ms: -1000,
            ..DeviceSpec::active("alice", "cexp", "cred-expired")
        })
        .await;
    s.approval(cred_expired.device_id, HOUR_MS, Some("vg:staff"))
        .await;
    let rotated: Seeded = s
        .device(DeviceSpec {
            replaces: Some(ok.device_id),
            ..DeviceSpec::active("alice", "newd", "rotated-secret")
        })
        .await;
    s.approval(rotated.device_id, 2 * HOUR_MS, Some("vg:contractor"))
        .await;

    let _stack = Stack;
    let up = run(compose(&["up", "-d", "--no-build"]), None);
    assert!(up.status.success(), "{}", String::from_utf8_lossy(&up.stderr));
    wait_for_freeradius();

    let pool = &state.pool;
    let mut rows = Vec::new();

    // A: accepted with Session-Timeout, Class and Acct-Interim-Interval.
    let r = eapol("accept", &ok.login, &ok.secret);
    let pass = r.success
        && r.accept
        && r.session_timeout
            .is_some_and(|t| (9 * 3600 - 120..=9 * 3600).contains(&t))
        && r.class.as_deref() == Some("vg:staff")
        && r.interim == Some(300)
        && count(
            pool,
            "SELECT COUNT(*) FROM audit_log WHERE action = 'radius.accept'",
        )
        .await
            == 1;
    rows.push(Row {
        case: "approved device, right secret",
        expect: "Accept, Session-Timeout ~32400, Class vg:staff, Interim 300".into(),
        got: format!(
            "{} Session-Timeout={:?} Class={:?} Interim={:?}",
            if r.accept { "Accept" } else { "Reject" },
            r.session_timeout,
            r.class,
            r.interim
        ),
        pass,
    });

    let mut reject = |case: &'static str, r: Eap, want: &'static str, reason: Option<String>| {
        let pass =
            !r.success && !r.accept && r.log.contains("(Access-Reject)") && reason.as_deref() == Some(want);
        rows.push(Row {
            case,
            expect: format!("Reject, audit reason {want}"),
            got: format!(
                "{} reason={:?}",
                if r.accept {
                    "Accept"
                } else if r.log.contains("(Access-Reject)") {
                    "Reject"
                } else {
                    "no answer"
                },
                reason
            ),
            pass,
        });
    };

    let r = eapol("wrong-secret", &ok.login, "wrong-secret-0000");
    let why = last_reject_reason(pool).await;
    reject("wrong secret", r, "authentication_failed", why);
    let r = eapol("revoked", &revoked.login, &revoked.secret);
    let why = last_reject_reason(pool).await;
    reject("revoked device", r, "revoked", why);
    let r = eapol("approval-over", &over.login, &over.secret);
    let why = last_reject_reason(pool).await;
    reject("approval expired", r, "no_approval", why);
    // The phone retries on its own: identical rejects are counted, written as one row later.
    let before = count(
        pool,
        "SELECT COUNT(*) FROM audit_log WHERE action = 'radius.reject'",
    )
    .await;
    let retries: Vec<bool> = (0..3)
        .map(|_| {
            let r = eapol("approval-over-again", &over.login, &over.secret);
            !r.accept && r.log.contains("(Access-Reject)")
        })
        .collect();
    let after = count(
        pool,
        "SELECT COUNT(*) FROM audit_log WHERE action = 'radius.reject'",
    )
    .await;
    let later = ikepass::storage::now_ms() + 61_000;
    let flushed = ikepass::radius::flush_rejects(pool, &state.radius, later, false).await;
    let merged: Option<i64> = sqlx::query_scalar(
        "SELECT json_extract(details, '$.repeated') FROM audit_log WHERE action = 'radius.reject' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let repeat_row = Row {
        case: "same reject 3 more times",
        expect: "3 Rejects, no new row; then one row with repeated 3".into(),
        got: format!(
            "rejects={retries:?} new_rows={} flushed={flushed} repeated={merged:?}",
            after - before
        ),
        pass: retries.iter().all(|x| *x) && after == before && flushed == 1 && merged == Some(3),
    };
    let r = eapol("unknown", "nobody+zzzz@vpn.example.com", "whatever");
    let why = last_reject_reason(pool).await;
    reject("unknown user", r, "unknown", why);
    let r = eapol("cred-expired", &cred_expired.login, &cred_expired.secret);
    let why = last_reject_reason(pool).await;
    reject("credential expired", r, "expired", why);
    // Passes MSCHAPv2, then post-auth refuses (< 60 s left): must still be a Reject.
    let r = eapol("approval-short", &short.login, &short.secret);
    let why = last_reject_reason(pool).await;
    reject("approval < 60 s (post-auth 401)", r, "approval_too_short", why);
    rows.push(repeat_row);

    // Rotation: the new device's first login revokes the old one.
    let r = eapol("rotated", &rotated.login, &rotated.secret);
    let old_status: String = sqlx::query_scalar("SELECT status FROM devices WHERE id = ?1")
        .bind(ok.device_id)
        .fetch_one(pool)
        .await
        .unwrap();
    let r_old = eapol("rotated-old", &ok.login, &ok.secret);
    rows.push(Row {
        case: "rotation: new device logs in",
        expect: "Accept Class vg:contractor; old device revoked and then Rejected".into(),
        got: format!(
            "accept={} class={:?} old={old_status} old_accept={}",
            r.accept, r.class, r_old.accept
        ),
        pass: r.success
            && r.class.as_deref() == Some("vg:contractor")
            && old_status == "revoked"
            && !r_old.accept,
    });

    // Accounting through FreeRADIUS.
    let acct = |status: &str, extra: &str| {
        format!(
            "User-Name = \"{}\"\nNAS-Identifier = \"gw1\"\nAcct-Status-Type = {status}\nAcct-Session-Id = \"it-1\"\n\
             Calling-Station-Id = \"198.51.100.23[4500]\"\nFramed-IP-Address = 10.64.10.5\n{extra}",
            rotated.login
        )
    };
    let a1 = radclient_acct(&acct("Start", ""));
    let a1_dup = radclient_acct(&acct("Start", ""));
    let a2 = radclient_acct(&acct("Interim-Update", "Acct-Session-Time = 300\n"));
    let a3 = radclient_acct(&acct(
        "Stop",
        "Acct-Session-Time = 600\nAcct-Terminate-Cause = User-Request\n",
    ));
    let row: Option<SessionRow> = sqlx::query_as(
        "SELECT last_interim_at, stopped_at, terminate_cause, framed_ip FROM sessions WHERE acct_session_id = 'it-1'",
    )
    .fetch_optional(pool)
    .await
    .unwrap();
    let sessions = count(pool, "SELECT COUNT(*) FROM sessions").await;
    rows.push(Row {
        case: "accounting Start, Start again, Interim, Stop",
        expect: "4 Accounting-Responses, 1 session row closed with User-Request".into(),
        got: format!(
            "responses={:?} sessions={sessions} row={row:?}",
            [a1, a1_dup, a2, a3]
        ),
        pass: a1
            && a1_dup
            && a2
            && a3
            && sessions == 1
            && row.as_ref().is_some_and(|r| {
                r.0.is_some()
                    && r.1.is_some()
                    && r.2.as_deref() == Some("User-Request")
                    && r.3.as_deref() == Some("10.64.10.5")
            }),
    });

    // Fail closed: not ready (503), then ikepass stopped.
    state.readiness.force(false);
    let r = eapol("not-ready", &rotated.login, &rotated.secret);
    rows.push(Row {
        case: "ikepass not ready (503)",
        expect: "Reject".into(),
        got: format!("accept={} reject={}", r.accept, r.log.contains("(Access-Reject)")),
        pass: !r.success && !r.accept && r.log.contains("(Access-Reject)"),
    });
    stop_tx.send(()).unwrap();
    task.await.unwrap().unwrap();
    let r = eapol("stopped", &rotated.login, &rotated.secret);
    let acct_stopped = radclient_acct(&acct("Start", ""));
    rows.push(Row {
        case: "ikepass stopped",
        expect: "Reject; accounting not acknowledged".into(),
        got: format!(
            "accept={} reject={} acct_response={acct_stopped}",
            r.accept,
            r.log.contains("(Access-Reject)")
        ),
        pass: !r.success && !r.accept && r.log.contains("(Access-Reject)") && !acct_stopped,
    });

    let log = run(compose(&["logs", "freeradius"]), None);
    std::fs::write(dir.join("freeradius.log"), &log.stdout).unwrap();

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
