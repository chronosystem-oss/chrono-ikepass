/*
 * chrono-ikepass
 * m2.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M2: the `rlm_rest` internal API (authorize, post-auth, post-auth-reject, accounting),
//! driven through the internal router with bodies shaped like `FreeRADIUS` 3.2 sends them.

#[path = "support/mmdb.rs"]
mod mmdb;
#[path = "support/seed.rs"]
mod seed;

use std::net::IpAddr;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use ikepass::config::{EnvMap, Settings};
use ikepass::crypto::encode_key;
use ikepass::domain::nthash::NtHash;
use ikepass::http::AppState;
use ikepass::radius::geo::{GeoInfo, GeoLookup};
use ikepass::server::Server;
use seed::{DeviceSpec, HOUR_MS, Seeded, Seeder};
use serde_json::{Value, json};
use tower::ServiceExt as _;

const TOKEN: &str = "0123456789abcdef0123456789abcdef-test";

struct Env {
    _dir: tempfile::TempDir,
    _server: Server,
    state: AppState,
    router: Router,
    seed: Seeder,
}

async fn setup() -> Env {
    setup_with("").await
}

async fn setup_with(extra: &str) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("keys.toml");
    std::fs::write(&key, format!("k1 = \"{}\"\n", encode_key(&[7u8; 32]))).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
    let toml = format!(
        r#"
[server]
public_listen = "127.0.0.1:0"
internal_listen = "127.0.0.1:0"
metrics_listen = "127.0.0.1:0"
public_url = "https://vpn.example.com"

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]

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

[[nas]]
name = "gw2"
nas_identifier = "gw2"
nas_ip_address = "192.0.2.20"
dae_address = "192.0.2.20:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"

# Queued only: these tests do not run the delivery worker.
[notify.smtp]
host = "smtp.example.com"
from = "ikepass@example.com"
{extra}
"#,
        db = dir.path().join("ikepass.db").display(),
        key = key.display(),
    );
    let path = dir.path().join("config.toml");
    std::fs::write(&path, toml).unwrap();
    let env = EnvMap::from_pairs([
        ("IKEPASS_RADIUS_TOKEN", TOKEN),
        ("IKEPASS_DAE_SECRET_GW1", "dae-secret-0123456789"),
    ]);
    let server = Server::prepare(Settings::load(&path, &env).unwrap())
        .await
        .unwrap();
    let state = server.state().clone();
    let seed = Seeder {
        pool: state.pool.clone(),
        keyring: state.keyring.clone(),
    };
    Env {
        router: ikepass::http::internal_router(state.clone()),
        state,
        _server: server,
        _dir: dir,
        seed,
    }
}

fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

/// `rlm_rest` `body = 'json'` attribute object.
fn attrs(pairs: &[(&str, &str, Value)]) -> Value {
    let mut m = serde_json::Map::new();
    for (name, ty, v) in pairs {
        m.insert((*name).into(), json!({ "type": ty, "value": [v] }));
    }
    Value::Object(m)
}

fn auth_body(login: &str) -> Value {
    attrs(&[
        ("User-Name", "string", json!(login)),
        ("NAS-IP-Address", "ipaddr", json!("127.0.0.1")),
        ("NAS-Identifier", "string", json!("gw1")),
        ("Calling-Station-Id", "string", json!("198.51.100.23[4500]")),
        ("Called-Station-Id", "string", json!("192.0.2.10[4500]")),
    ])
}

fn acct_body(login: &str, status: &str, session: &str, extra: &[(&str, &str, Value)]) -> Value {
    let mut v = attrs(&[
        ("User-Name", "string", json!(login)),
        ("NAS-Identifier", "string", json!("gw1")),
        ("Acct-Status-Type", "integer", json!(status)),
        ("Acct-Session-Id", "string", json!(session)),
        ("Calling-Station-Id", "string", json!("198.51.100.23[4500]")),
        ("Event-Timestamp", "date", json!("Nov 18 2026 11:06:40 UTC")),
    ]);
    for (k, t, val) in extra {
        v[*k] = json!({ "type": t, "value": [val] });
    }
    v
}

struct Resp {
    status: StatusCode,
    body: Value,
}

impl Env {
    async fn raw(&self, path: &str, auth: Option<String>, body: Vec<u8>) -> Resp {
        let mut b = Request::post(path).header("content-type", "application/json");
        if let Some(a) = auth {
            b = b.header("authorization", a);
        }
        let resp = self
            .router
            .clone()
            .oneshot(b.body(Body::from(body)).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Resp { status, body }
    }

    async fn call(&self, endpoint: &str, body: &Value) -> Resp {
        self.raw(
            &format!("/internal/v1/radius/{endpoint}"),
            Some(basic("freeradius", TOKEN)),
            body.to_string().into_bytes(),
        )
        .await
    }

    async fn audit(&self, action: &str) -> Vec<Value> {
        let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
            "SELECT details, actor_type, target FROM audit_log WHERE action = ?1 ORDER BY seq",
        )
        .bind(action)
        .fetch_all(&self.state.pool)
        .await
        .unwrap();
        rows.into_iter()
            .map(|(d, actor, target)| {
                let mut v: Value = serde_json::from_str(&d).unwrap();
                v["_actor_type"] = json!(actor);
                v["_target"] = json!(target);
                v
            })
            .collect()
    }

    async fn session(
        &self,
        acct_id: &str,
    ) -> Option<(Option<i64>, Option<i64>, Option<String>, Option<String>, String)> {
        sqlx::query_as(
            "SELECT last_interim_at, stopped_at, terminate_cause, framed_ip, flags FROM sessions \
             WHERE acct_session_id = ?1",
        )
        .bind(acct_id)
        .fetch_optional(&self.state.pool)
        .await
        .unwrap()
    }

    async fn count(&self, sql: &'static str) -> i64 {
        sqlx::query_scalar(sql).fetch_one(&self.state.pool).await.unwrap()
    }
}

fn nt_hex(d: &Seeded) -> String {
    NtHash::from_password(&d.secret).to_radius_hex().to_string()
}

#[tokio::test]
async fn authorize_returns_the_nt_hash_for_an_approved_device() {
    let env = setup().await;
    let d = env
        .seed
        .ready("alice", "k7mq", "k7mq-x3ta-abcd-efgh-jkmn-pqrs")
        .await;
    let r = env.call("authorize", &auth_body(&d.login)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.body, json!({ "control:NT-Password": nt_hex(&d) }));
    assert_eq!(r.body["control:NT-Password"].as_str().unwrap().len(), 34);
    // Case-insensitive User-Name; repeated calls are read-only.
    let r = env.call("authorize", &auth_body(&d.login.to_uppercase())).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'radius.%'")
            .await,
        0
    );
    let first: Option<i64> = sqlx::query_scalar("SELECT first_connect_at FROM devices WHERE id = ?1")
        .bind(d.device_id)
        .fetch_one(&env.state.pool)
        .await
        .unwrap();
    assert_eq!(first, None);
}

#[tokio::test]
async fn authorize_refusals() {
    let env = setup().await;
    let s = &env.seed;
    let revoked = s
        .device(DeviceSpec {
            status: "revoked",
            ..DeviceSpec::active("bob", "aaaa", "secret-a")
        })
        .await;
    let expired_status = s
        .device(DeviceSpec {
            status: "expired",
            ..DeviceSpec::active("bob", "bbbb", "secret-b")
        })
        .await;
    let past_credential = s
        .device(DeviceSpec {
            expires_in_ms: -1000,
            ..DeviceSpec::active("bob", "cccc", "secret-c")
        })
        .await;
    s.approval(past_credential.device_id, HOUR_MS, Some("vg:staff"))
        .await;
    let pending = s
        .device(DeviceSpec {
            status: "pending_admin",
            ..DeviceSpec::active("bob", "dddd", "secret-d")
        })
        .await;
    let no_approval = s.device(DeviceSpec::active("bob", "eeee", "secret-e")).await;
    let approval_over = s.device(DeviceSpec::active("bob", "ffff", "secret-f")).await;
    s.approval(approval_over.device_id, -1000, Some("vg:staff")).await;
    let approval_revoked = s.device(DeviceSpec::active("bob", "gggg", "secret-g")).await;
    let a = s
        .approval(approval_revoked.device_id, HOUR_MS, Some("vg:staff"))
        .await;
    s.revoke_approval(a).await;

    for (d, why) in [
        (&revoked, "revoked"),
        (&expired_status, "expired"),
        (&past_credential, "expired"),
        (&pending, "pending_admin"),
        (&no_approval, "no_approval"),
        (&approval_over, "no_approval"),
        (&approval_revoked, "no_approval"),
    ] {
        let r = env.call("authorize", &auth_body(&d.login)).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{why}");
        // Nothing explains the refusal to RADIUS.
        assert_eq!(r.body, Value::Null, "{why}");
    }
    let r = env
        .call("authorize", &auth_body("nobody+zzzz@vpn.example.com"))
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(r.body, Value::Null);

    // Missing User-Name.
    let r = env
        .call("authorize", &attrs(&[("NAS-Identifier", "string", json!("gw1"))]))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);

    let metrics = env.state.metrics.render();
    for label in ["revoked", "expired", "pending_admin", "no_approval", "unknown"] {
        assert!(
            metrics.contains(&format!("ikepass_radius_authorize_total{{result=\"{label}\"}}")),
            "{label}"
        );
    }
    assert!(!metrics.contains("bob+"), "login names must not be metric labels");
    assert!(
        !metrics.contains("198.51.100.23"),
        "addresses must not be metric labels"
    );
}

#[tokio::test]
async fn nas_must_be_configured() {
    let env = setup().await;
    let d = env.seed.ready("carol", "k7mq", "carol-secret").await;
    let with_nas = |id: &str, ip: &str| {
        attrs(&[
            ("User-Name", "string", json!(d.login)),
            ("NAS-Identifier", "string", json!(id)),
            ("NAS-IP-Address", "ipaddr", json!(ip)),
        ])
    };
    assert_eq!(
        env.call("authorize", &with_nas("gw9", "127.0.0.1")).await.status,
        StatusCode::UNAUTHORIZED
    );
    // gw2 also pins the address.
    assert_eq!(
        env.call("authorize", &with_nas("gw2", "192.0.2.21")).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.call("authorize", &with_nas("gw2", "192.0.2.20")).await.status,
        StatusCode::OK
    );
    assert_eq!(
        env.call("post-auth", &with_nas("gw9", "127.0.0.1")).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Accounting from an unknown NAS is acknowledged but not recorded.
    let mut b = acct_body(&d.login, "Start", "nas-x", &[]);
    b["NAS-Identifier"] = json!({ "type": "string", "value": ["gw9"] });
    assert_eq!(env.call("accounting", &b).await.status, StatusCode::NO_CONTENT);
    assert!(env.session("nas-x").await.is_none());
}

#[tokio::test]
async fn internal_api_requires_basic_auth_and_readiness() {
    let env = setup().await;
    let d = env.seed.ready("dave", "k7mq", "dave-secret").await;
    let body = auth_body(&d.login).to_string().into_bytes();
    for endpoint in ["authorize", "post-auth", "post-auth-reject", "accounting"] {
        let path = format!("/internal/v1/radius/{endpoint}");
        for auth in [
            None,
            Some(basic("freeradius", "wrong")),
            Some(basic("other", TOKEN)),
        ] {
            let r = env.raw(&path, auth, body.clone()).await;
            assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{endpoint}");
        }
    }
    env.state.readiness.force(false);
    let r = env.call("authorize", &auth_body(&d.login)).await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    env.state.readiness.force(true);
    assert_eq!(
        env.call("authorize", &auth_body(&d.login)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn malformed_bodies_are_400() {
    let env = setup().await;
    for endpoint in ["authorize", "post-auth", "post-auth-reject", "accounting"] {
        for body in [&b"not json"[..], b"[]", b"\"x\"", b""] {
            let r = env
                .raw(
                    &format!("/internal/v1/radius/{endpoint}"),
                    Some(basic("freeradius", TOKEN)),
                    body.to_vec(),
                )
                .await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{endpoint} {body:?}");
        }
    }
    // Oversized bodies are refused before parsing.
    let big = vec![b' '; 128 * 1024];
    let r = env
        .raw(
            "/internal/v1/radius/authorize",
            Some(basic("freeradius", TOKEN)),
            big,
        )
        .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn post_auth_returns_timeout_class_and_interim() {
    let env = setup().await;
    let d = env
        .seed
        .device(DeviceSpec::active("erin", "k7mq", "erin-secret"))
        .await;
    env.seed
        .approval(d.device_id, 2 * HOUR_MS, Some("vg:staff"))
        .await;
    let r = env.call("post-auth", &auth_body(&d.login)).await;
    assert_eq!(r.status, StatusCode::OK);
    let timeout = r.body["reply:Session-Timeout"].as_i64().unwrap();
    assert!((7190..=7200).contains(&timeout), "{timeout}");
    assert_eq!(r.body["reply:Class"], "vg:staff");
    assert_eq!(r.body["reply:Acct-Interim-Interval"], 300);
    assert_eq!(r.body.as_object().unwrap().len(), 3);

    let (first, last): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT first_connect_at, last_connect_at FROM devices WHERE id = ?1")
            .bind(d.device_id)
            .fetch_one(&env.state.pool)
            .await
            .unwrap();
    assert!(first.is_some() && last.is_some());
    let accepted = env.audit("radius.accept").await;
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0]["login_name"], d.login);
    assert_eq!(accepted[0]["nas"], "gw1");
    assert_eq!(accepted[0]["session_timeout"], timeout);
    assert_eq!(accepted[0]["first_connect"], true);
    assert_eq!(accepted[0]["_target"], d.device_id.to_string());

    // The latest approval wins and the credential end caps the timeout.
    let short = env
        .seed
        .device(DeviceSpec {
            expires_in_ms: 30 * 60 * 1000,
            ..DeviceSpec::active("erin", "abcd", "erin-secret-2")
        })
        .await;
    env.seed
        .approval(short.device_id, HOUR_MS, Some("vg:other"))
        .await;
    let r = env.call("post-auth", &auth_body(&short.login)).await;
    let t = r.body["reply:Session-Timeout"].as_i64().unwrap();
    assert!((1790..=1800).contains(&t), "{t}");
    assert_eq!(r.body["reply:Class"], "vg:other");
}

#[tokio::test]
async fn post_auth_refusals() {
    let env = setup().await;
    let s = &env.seed;
    let short = s.device(DeviceSpec::active("fred", "aaaa", "s1")).await;
    s.approval(short.device_id, 59_000, Some("vg:staff")).await;
    let just_enough = s.device(DeviceSpec::active("fred", "bbbb", "s2")).await;
    s.approval(just_enough.device_id, 61_500, Some("vg:staff")).await;
    let no_class = s.device(DeviceSpec::active("fred", "cccc", "s3")).await;
    s.approval(no_class.device_id, HOUR_MS, None).await;
    let revoked = s
        .device(DeviceSpec {
            status: "revoked",
            ..DeviceSpec::active("fred", "dddd", "s4")
        })
        .await;

    assert_eq!(
        env.call("post-auth", &auth_body(&short.login)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = env.call("post-auth", &auth_body(&just_enough.login)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body["reply:Session-Timeout"].as_i64().unwrap() >= 60);
    assert_eq!(
        env.call("post-auth", &auth_body(&no_class.login)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.call("post-auth", &auth_body(&revoked.login)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = env
        .call("post-auth", &auth_body("ghost+zzzz@vpn.example.com"))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Refusals write nothing in post-auth; post-auth-reject records them.
    assert_eq!(env.audit("radius.accept").await.len(), 1);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM audit_log WHERE action = 'radius.reject'")
            .await,
        0
    );

    for d in [&short, &no_class] {
        assert_eq!(
            env.call("post-auth-reject", &auth_body(&d.login)).await.status,
            StatusCode::NO_CONTENT
        );
    }
    let rejects = env.audit("radius.reject").await;
    assert_eq!(rejects[0]["reason"], "approval_too_short");
    assert_eq!(rejects[1]["reason"], "no_class");
}

#[tokio::test]
async fn post_auth_reject_records_the_reason() {
    let env = setup().await;
    let ok = env.seed.ready("gina", "k7mq", "gina-secret").await;
    let unapproved = env
        .seed
        .device(DeviceSpec::active("gina", "abcd", "gina-2"))
        .await;

    // Wrong secret: authorize said yes, mschap failed.
    assert_eq!(
        env.call("authorize", &auth_body(&ok.login)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        env.call("post-auth-reject", &auth_body(&ok.login)).await.status,
        StatusCode::NO_CONTENT
    );
    // No approval: the reason from authorize is carried over.
    assert_eq!(
        env.call("authorize", &auth_body(&unapproved.login)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        env.call("post-auth-reject", &auth_body(&unapproved.login))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    // Unknown user.
    let unknown = "nobody+zzzz@vpn.example.com";
    assert_eq!(
        env.call("authorize", &auth_body(unknown)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.call("post-auth-reject", &auth_body(unknown)).await.status,
        StatusCode::NO_CONTENT
    );

    let rows = env.audit("radius.reject").await;
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["reason"], "authentication_failed");
    assert_eq!(rows[0]["_target"], ok.device_id.to_string());
    assert_eq!(rows[0]["_actor_type"], "radius");
    assert_eq!(rows[0]["calling_station"], "198.51.100.23[4500]");
    assert_eq!(rows[1]["reason"], "no_approval");
    assert_eq!(rows[2]["reason"], "unknown");
    assert_eq!(rows[2]["_target"], Value::Null);
    let all = env.count("SELECT COUNT(*) FROM audit_log").await;
    assert_eq!(ikepass::audit::verify(&env.state.pool).await.unwrap(), all as u64);
    let m = env.state.metrics.render();
    assert!(m.contains("ikepass_radius_rejects_total{reason=\"authentication_failed\"}"));
}

#[tokio::test]
async fn repeated_rejects_are_merged_into_one_row() {
    let env = setup().await;
    let unapproved = env
        .seed
        .device(DeviceSpec::active("ivy", "abcd", "ivy-secret"))
        .await;
    let unknown = "nobody+zzzz@vpn.example.com";
    // A phone whose approval was cancelled retries on its own.
    for _ in 0..5 {
        for login in [unapproved.login.as_str(), unknown] {
            env.call("authorize", &auth_body(login)).await;
            assert_eq!(
                env.call("post-auth-reject", &auth_body(login)).await.status,
                StatusCode::NO_CONTENT
            );
        }
    }
    // Another NAS is another key.
    let mut gw2 = auth_body(&unapproved.login);
    gw2["NAS-Identifier"] = json!({ "type": "string", "value": ["gw2"] });
    gw2["NAS-IP-Address"] = json!({ "type": "ipaddr", "value": ["192.0.2.20"] });
    env.call("authorize", &gw2).await;
    env.call("post-auth-reject", &gw2).await;

    let rows = env.audit("radius.reject").await;
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert_eq!(rows[0]["reason"], "no_approval");
    assert_eq!(rows[1]["reason"], "unknown");
    assert_eq!(rows[1]["login_name"], unknown);
    assert_eq!(rows[2]["nas"], "gw2");
    assert!(rows.iter().all(|r| r.get("repeated").is_none()));
    // Every attempt is still counted.
    let m = env.state.metrics.render();
    // (The recorder is shared by the tests in this binary, so at least.)
    let n: u64 = m
        .lines()
        .find_map(|l| l.strip_prefix("ikepass_radius_rejects_total{reason=\"no_approval\"} "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap();
    assert!(n >= 6, "{m}");

    // Scheduler pass after the window: one row per key with the count.
    let later = ikepass::storage::now_ms() + 61_000;
    assert_eq!(
        ikepass::radius::flush_rejects(&env.state.pool, &env.state.radius, later, false).await,
        2
    );
    let rows = env.audit("radius.reject").await;
    assert_eq!(rows.len(), 5);
    for r in &rows[3..] {
        assert_eq!(r["repeated"], 4, "{r}");
        assert!(r["first_at"].as_i64().unwrap() <= r["last_at"].as_i64().unwrap());
        assert_eq!(r["_actor_type"], "radius");
    }
    let merged: Vec<&Value> = rows[3..].iter().collect();
    let known = merged.iter().find(|r| r["reason"] == "no_approval").unwrap();
    assert_eq!(known["_target"], unapproved.device_id.to_string());
    assert_eq!(known["calling_station"], "198.51.100.23[4500]");
    // Nothing left to write; the shutdown flush has nothing either.
    assert_eq!(
        ikepass::radius::flush_rejects(&env.state.pool, &env.state.radius, later, false).await,
        0
    );
    assert_eq!(
        ikepass::radius::flush_rejects(&env.state.pool, &env.state.radius, later, true).await,
        0
    );
    let all = env.count("SELECT COUNT(*) FROM audit_log").await;
    assert_eq!(ikepass::audit::verify(&env.state.pool).await.unwrap(), all as u64);
}

#[tokio::test]
async fn reject_window_zero_writes_every_attempt() {
    let env = setup_with("[radius]\nreject_audit_window_secs = 0\n").await;
    let unapproved = env
        .seed
        .device(DeviceSpec::active("jun", "abcd", "jun-secret"))
        .await;
    for _ in 0..3 {
        env.call("authorize", &auth_body(&unapproved.login)).await;
        env.call("post-auth-reject", &auth_body(&unapproved.login)).await;
    }
    let rows = env.audit("radius.reject").await;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.get("repeated").is_none()));
}

#[tokio::test]
async fn rotation_retires_the_old_device_on_first_login() {
    let env = setup().await;
    let old = env.seed.ready("hana", "aaaa", "old-secret").await;
    let new = env
        .seed
        .device(DeviceSpec {
            replaces: Some(old.device_id),
            ..DeviceSpec::active("hana", "bbbb", "new-secret")
        })
        .await;
    env.seed
        .approval(new.device_id, 9 * HOUR_MS, Some("vg:staff"))
        .await;

    // authorize alone (secret not yet proven) does not retire anything.
    assert_eq!(
        env.call("authorize", &auth_body(&new.login)).await.status,
        StatusCode::OK
    );
    assert_eq!(
        env.call("authorize", &auth_body(&old.login)).await.status,
        StatusCode::OK
    );

    assert_eq!(
        env.call("post-auth", &auth_body(&new.login)).await.status,
        StatusCode::OK
    );
    let (status, ct, by, reason): (String, Option<Vec<u8>>, Option<String>, Option<String>) =
        sqlx::query_as("SELECT status, nt_hash_ct, revoked_by, revoke_reason FROM devices WHERE id = ?1")
            .bind(old.device_id)
            .fetch_one(&env.state.pool)
            .await
            .unwrap();
    assert_eq!(status, "revoked");
    assert!(ct.is_none(), "NT hash is crypto-shredded");
    assert_eq!(by.as_deref(), Some("system"));
    assert_eq!(reason.as_deref(), Some("rotated"));
    let revokes = env.audit("device.revoke").await;
    assert_eq!(revokes.len(), 1);
    assert_eq!(revokes[0]["_actor_type"], "system");
    assert_eq!(revokes[0]["reason"], "rotated");
    assert_eq!(
        env.count("SELECT COUNT(*) FROM outbox WHERE event = 'device_revoked'")
            .await,
        1
    );
    assert_eq!(
        env.call("authorize", &auth_body(&old.login)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A second login does not revoke again.
    assert_eq!(
        env.call("post-auth", &auth_body(&new.login)).await.status,
        StatusCode::OK
    );
    assert_eq!(env.audit("device.revoke").await.len(), 1);
}

#[tokio::test]
async fn accounting_maintains_sessions_idempotently() {
    let env = setup().await;
    let d = env.seed.ready("ivan", "k7mq", "ivan-secret").await;
    let framed = ("Framed-IP-Address", "ipaddr", json!("10.64.10.5"));

    let start = acct_body(&d.login, "Start", "s-1", std::slice::from_ref(&framed));
    assert_eq!(
        env.call("accounting", &start).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.call("accounting", &start).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(env.count("SELECT COUNT(*) FROM sessions").await, 1);
    assert_eq!(env.audit("session.start").await.len(), 1);
    let (interim, stopped, _, ip, flags) = env.session("s-1").await.unwrap();
    assert_eq!(
        (interim, stopped, ip.as_deref(), flags.as_str()),
        (None, None, Some("10.64.10.5"), "[]")
    );

    let upd = acct_body(
        &d.login,
        "Interim-Update",
        "s-1",
        &[("Acct-Session-Time", "integer", json!(300))],
    );
    assert_eq!(env.call("accounting", &upd).await.status, StatusCode::NO_CONTENT);
    assert_eq!(env.call("accounting", &upd).await.status, StatusCode::NO_CONTENT);
    assert!(env.session("s-1").await.unwrap().0.is_some());

    let stop = acct_body(
        &d.login,
        "Stop",
        "s-1",
        &[
            ("Acct-Terminate-Cause", "integer", json!("User-Request")),
            ("Acct-Session-Time", "integer", json!(600)),
        ],
    );
    assert_eq!(env.call("accounting", &stop).await.status, StatusCode::NO_CONTENT);
    assert_eq!(env.call("accounting", &stop).await.status, StatusCode::NO_CONTENT);
    let (_, stopped, cause, _, _) = env.session("s-1").await.unwrap();
    assert!(stopped.is_some());
    assert_eq!(cause.as_deref(), Some("User-Request"));
    assert_eq!(env.audit("session.stop").await.len(), 1);
    // A late interim after the stop changes nothing.
    assert_eq!(env.call("accounting", &upd).await.status, StatusCode::NO_CONTENT);
    assert_eq!(env.session("s-1").await.unwrap().1, stopped);

    let last: Option<i64> = sqlx::query_scalar("SELECT last_connect_at FROM devices WHERE id = ?1")
        .bind(d.device_id)
        .fetch_one(&env.state.pool)
        .await
        .unwrap();
    assert!(last.is_some());
    let m = env.state.metrics.render();
    assert!(m.contains("ikepass_radius_accounting_total{status=\"start\",result=\"duplicate\"}"));
}

#[tokio::test]
async fn accounting_without_start_and_nas_reboot() {
    let env = setup().await;
    let d = env.seed.ready("judy", "k7mq", "judy-secret").await;
    // Interim for a session whose Start was lost.
    let upd = acct_body(
        &d.login,
        "Interim-Update",
        "s-2",
        &[("Acct-Session-Time", "integer", json!(600))],
    );
    assert_eq!(env.call("accounting", &upd).await.status, StatusCode::NO_CONTENT);
    let started: i64 = sqlx::query_scalar("SELECT started_at FROM sessions WHERE acct_session_id = 's-2'")
        .fetch_one(&env.state.pool)
        .await
        .unwrap();
    assert!(seed::now_ms() - started >= 600_000);
    assert_eq!(env.audit("session.start").await[0]["missed_start"], true);
    // Stop with no prior record at all.
    let stop = acct_body(
        &d.login,
        "Stop",
        "s-3",
        &[("Acct-Terminate-Cause", "integer", json!("Idle-Timeout"))],
    );
    assert_eq!(env.call("accounting", &stop).await.status, StatusCode::NO_CONTENT);
    let (_, stopped, cause, _, _) = env.session("s-3").await.unwrap();
    assert!(stopped.is_some());
    assert_eq!(cause.as_deref(), Some("Idle-Timeout"));

    // Accounting-On closes every open session of that NAS.
    let start = acct_body(&d.login, "Start", "s-4", &[]);
    assert_eq!(
        env.call("accounting", &start).await.status,
        StatusCode::NO_CONTENT
    );
    let on = attrs(&[
        ("NAS-Identifier", "string", json!("gw1")),
        ("Acct-Status-Type", "integer", json!("Accounting-On")),
    ]);
    assert_eq!(env.call("accounting", &on).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        env.count("SELECT COUNT(*) FROM sessions WHERE stopped_at IS NULL")
            .await,
        0
    );
    assert_eq!(env.session("s-4").await.unwrap().2.as_deref(), Some("NAS-Reboot"));

    // Ignored, but acknowledged: unknown user, missing session id, unsupported status,
    // a numeric status (raw_value = yes) still works.
    let unknown = acct_body("nobody+zzzz@vpn.example.com", "Start", "s-5", &[]);
    assert_eq!(
        env.call("accounting", &unknown).await.status,
        StatusCode::NO_CONTENT
    );
    let no_id = attrs(&[
        ("User-Name", "string", json!(d.login)),
        ("NAS-Identifier", "string", json!("gw1")),
        ("Acct-Status-Type", "integer", json!("Start")),
    ]);
    assert_eq!(
        env.call("accounting", &no_id).await.status,
        StatusCode::NO_CONTENT
    );
    let failed = acct_body(&d.login, "Failed", "s-6", &[]);
    assert_eq!(
        env.call("accounting", &failed).await.status,
        StatusCode::NO_CONTENT
    );
    let numeric = acct_body(&d.login, "1", "s-7", &[]);
    assert_eq!(
        env.call("accounting", &numeric).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(env.session("s-5").await.is_none());
    assert!(env.session("s-6").await.is_none());
    assert!(env.session("s-7").await.is_some());

    // The same Acct-Session-Id from another device is not merged.
    let other = env.seed.ready("judy", "abcd", "judy-2").await;
    let clash = acct_body(&other.login, "Stop", "s-7", &[]);
    assert_eq!(
        env.call("accounting", &clash).await.status,
        StatusCode::NO_CONTENT
    );
    assert!(env.session("s-7").await.unwrap().1.is_none());
}

struct FakeGeo;

impl GeoLookup for FakeGeo {
    fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let (country, asn) = match ip.to_string().as_str() {
            "203.0.113.5" => ("JP", "AS64500"),
            "198.51.100.23" => ("US", "AS64501"),
            _ => return GeoInfo::default(),
        };
        GeoInfo {
            country: Some(country.into()),
            asn: Some(asn.into()),
        }
    }
}

#[tokio::test]
async fn geo_mismatch_flags_the_session() {
    // An empty database: lookups answer nothing.
    let geo_dir = tempfile::tempdir().unwrap();
    let mmdb_path = geo_dir.path().join("empty.mmdb");
    std::fs::write(&mmdb_path, mmdb::build(&[])).unwrap();
    let env = setup_with(&format!(
        "[geo]\nenabled = true\ncountry_mmdb = \"{}\"\n",
        mmdb_path.display()
    ))
    .await;
    let d = env.seed.ready("kate", "k7mq", "kate-secret").await;
    // Without an answer nothing is flagged.
    assert_eq!(
        env.call("accounting", &acct_body(&d.login, "Start", "g-0", &[]))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(env.session("g-0").await.unwrap().4, "[]");

    env.state.radius.set_geo(Some(Arc::new(FakeGeo)));
    assert_eq!(
        env.call("accounting", &acct_body(&d.login, "Start", "g-1", &[]))
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        env.session("g-1").await.unwrap().4,
        r#"["country_change","asn_change"]"#
    );
    let flags = env.audit("flag.raise").await;
    assert_eq!(flags.len(), 1);
    assert_eq!(flags[0]["kinds"], json!(["country_change", "asn_change"]));
    // Queued for the administrators (delivery is M5); the default notifies admins on flags.
    assert!(
        env.state
            .metrics
            .render()
            .contains("ikepass_flags_total{kind=\"country_change\"}")
    );

    // Same country and ASN: no flag.
    let mut same = acct_body(&d.login, "Start", "g-2", &[]);
    same["Calling-Station-Id"] = json!({ "type": "string", "value": ["203.0.113.5[4500]"] });
    assert_eq!(env.call("accounting", &same).await.status, StatusCode::NO_CONTENT);
    assert_eq!(env.session("g-2").await.unwrap().4, "[]");
}

#[tokio::test]
async fn database_and_crypto_errors_fail_closed() {
    let env = setup().await;
    let d = env.seed.ready("leo", "k7mq", "leo-secret").await;
    let tampered = env.seed.ready("leo", "abcd", "leo-secret-2").await;
    sqlx::query("UPDATE devices SET nt_hash_ct = zeroblob(32) WHERE id = ?1")
        .bind(tampered.device_id)
        .execute(&env.state.pool)
        .await
        .unwrap();
    let r = env.call("authorize", &auth_body(&tampered.login)).await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(r.body, Value::Null);

    env.state.pool.close().await;
    for endpoint in ["authorize", "post-auth", "post-auth-reject"] {
        let r = env.call(endpoint, &auth_body(&d.login)).await;
        assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR, "{endpoint}");
    }
    let r = env
        .call("accounting", &acct_body(&d.login, "Start", "e-1", &[]))
        .await;
    assert_eq!(r.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(
        env.state
            .metrics
            .render()
            .contains("ikepass_radius_authorize_total{result=\"error\"}")
    );
}

#[tokio::test]
async fn unknown_and_known_users_take_similar_time() {
    // Coarse guard only: both paths open one AES-GCM value after the same query.
    let env = setup().await;
    let d = env.seed.ready("mia", "k7mq", "mia-secret").await;
    let revoked = env
        .seed
        .device(DeviceSpec {
            status: "revoked",
            ..DeviceSpec::active("mia", "abcd", "x")
        })
        .await;
    let logins = [
        d.login.as_str(),
        revoked.login.as_str(),
        "nobody+zzzz@vpn.example.com",
    ];
    // Interleaved after a warm-up and compared by median, so a load spike or the first
    // connection does not land on one login only.
    for login in logins {
        env.call("authorize", &auth_body(login)).await;
    }
    let mut samples = vec![Vec::new(); logins.len()];
    for _ in 0..50 {
        for (i, login) in logins.iter().enumerate() {
            let started = std::time::Instant::now();
            env.call("authorize", &auth_body(login)).await;
            samples[i].push(started.elapsed());
        }
    }
    let medians: Vec<_> = samples
        .iter_mut()
        .map(|s| {
            s.sort_unstable();
            s[s.len() / 2]
        })
        .collect();
    let max = medians.iter().max().unwrap().as_secs_f64();
    let min = medians.iter().min().unwrap().as_secs_f64();
    assert!(max / min < 5.0, "{medians:?}");
}
