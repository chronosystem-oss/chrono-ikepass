/*
 * chrono-ikepass
 * cli_device.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! `ikepass admin device ...` / `ikepass admin approval revoke`: issue a test device on the
//! host, check it connects through the `rlm_rest` API exactly like a web-issued one, and the
//! audit rows name the operator as actor `cli`.

mod common;

use std::process::{Command, Output};

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine as _;
use common::{App, MockIdp, Options, RADIUS_TOKEN};
use ikepass::domain::nthash::NtHash;
use serde_json::{Value, json};
use tower::ServiceExt as _;

fn cli(app: &App, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_ikepass"))
        .arg("--config")
        .arg(app.config_path())
        .args(args)
        .env_remove("IKEPASS_RADIUS_TOKEN")
        .env("SUDO_USER", "op1")
        .output()
        .unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// `rlm_rest` authorize for `login`: the NT-Password on accept, the status on refusal.
async fn authorize(app: &App, login: &str) -> Result<String, StatusCode> {
    let attr = |v: &str| json!({ "type": "string", "value": [v] });
    let body = json!({
        "User-Name": attr(login),
        "NAS-Identifier": attr("gw1"),
        "NAS-IP-Address": { "type": "ipaddr", "value": ["127.0.0.1"] },
    });
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("freeradius:{RADIUS_TOKEN}"))
    );
    let resp = ikepass::http::internal_router(app.state.clone())
        .oneshot(
            Request::post("/internal/v1/radius/authorize")
                .header("content-type", "application/json")
                .header("authorization", auth)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
    if status != StatusCode::OK {
        return Err(status);
    }
    let v: Value = serde_json::from_slice(&bytes).unwrap();
    Ok(v["control:NT-Password"].as_str().unwrap().to_owned())
}

async fn audit_rows(app: &App, action: &str) -> Vec<(String, Option<String>, Value)> {
    let rows: Vec<(String, Option<String>, String)> =
        sqlx::query_as("SELECT actor_type, actor_id, details FROM audit_log WHERE action = ?1 ORDER BY seq")
            .bind(action)
            .fetch_all(&app.state.pool)
            .await
            .unwrap();
    rows.into_iter()
        .map(|(t, id, d)| (t, id, serde_json::from_str(&d).unwrap()))
        .collect()
}

#[tokio::test]
async fn issue_connect_and_revoke_from_the_command_line() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;

    let out = cli(
        &app,
        &[
            "admin",
            "device",
            "issue",
            "--user",
            "e2e-android",
            "--email",
            "e2e@example.com",
            "--groups",
            "other,staff",
            "--os",
            "android",
            "--approve-hours",
            "1",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let issued: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    let login = issued["login_name"].as_str().unwrap().to_owned();
    let secret = issued["secret"].as_str().unwrap().to_owned();
    let device_id = issued["device_id"].as_str().unwrap().to_owned();
    assert!(
        login.starts_with("e2e-android+") && login.ends_with("@vpn.example.com"),
        "{login}"
    );
    assert_eq!(secret.len(), 29, "{secret}");
    assert_eq!(issued["vpn_class"], "vg:staff");
    assert_eq!(issued["status"], "active");
    assert_eq!(issued["os"], "android");
    assert_eq!(issued["label"], "android (cli)");
    assert_eq!(issued["server_address"], "vpn.example.com");
    assert_eq!(issued["remote_identifier"], "vpn.example.com");
    assert!(issued["approval_until"].is_string());
    // The secret goes to stdout only.
    assert!(!stderr(&out).contains(&secret));

    // RADIUS accepts it with the NT hash of the printed secret.
    assert_eq!(
        authorize(&app, &login).await.unwrap(),
        NtHash::from_password(&secret).to_radius_hex().to_string()
    );

    // Audited as the operator, never with the secret; the chain and the cross-check pass.
    for action in ["device.issue", "approval.create"] {
        let rows = audit_rows(&app, action).await;
        assert_eq!(rows.len(), 1, "{action}");
        assert_eq!(rows[0].0, "cli", "{action}");
        assert_eq!(rows[0].1.as_deref(), Some("op1"), "{action}");
        assert!(!rows[0].2.to_string().contains(&secret));
    }
    let verify = cli(&app, &["audit", "verify"]);
    assert!(verify.status.success(), "{}", stdout(&verify));
    // The owner is notified as for a web issuance.
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE event = 'device_issued'")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(queued, 1);

    let list = cli(
        &app,
        &["admin", "device", "list", "--user", "e2e-android", "--json"],
    );
    assert!(list.status.success(), "{}", stderr(&list));
    let row: Value = serde_json::from_str(stdout(&list).lines().next().unwrap()).unwrap();
    assert_eq!(row["device_id"], device_id.as_str());
    assert!(row["approval_until"].is_string());
    assert!(!stdout(&list).contains(&secret));
    let table = cli(&app, &["admin", "device", "list", "--user", "e2e-android"]);
    assert!(stdout(&table).contains(&login));

    // Approval revoke: the device stays active but RADIUS refuses it.
    let r = cli(&app, &["admin", "approval", "revoke", &device_id]);
    assert!(r.status.success(), "{}", stderr(&r));
    assert!(stdout(&r).contains("ended 1 approval"), "{}", stdout(&r));
    assert_eq!(authorize(&app, &login).await, Err(StatusCode::UNAUTHORIZED));
    let rows = audit_rows(&app, "approval.revoke").await;
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_deref()), ("cli", Some("op1")));
    let again = cli(&app, &["admin", "approval", "revoke", &device_id]);
    assert!(stdout(&again).contains("no live approval"));

    // Device revoke.
    let r = cli(&app, &["admin", "device", "revoke", &device_id]);
    assert!(r.status.success(), "{}", stderr(&r));
    assert!(stdout(&r).contains("revoked"));
    let rows = audit_rows(&app, "device.revoke").await;
    assert_eq!(rows[0].0, "cli");
    assert_eq!(rows[0].2["actor"], "cli:op1");
    assert_eq!(rows[0].2["reason"], "cli");
    assert_eq!(authorize(&app, &login).await, Err(StatusCode::UNAUTHORIZED));
    let r = cli(&app, &["admin", "device", "revoke", &device_id]);
    assert!(r.status.success());
    assert!(stdout(&r).contains("was not active"));

    // A second issue reuses the user (no approval: RADIUS refuses until one is made).
    let out = cli(
        &app,
        &[
            "admin",
            "device",
            "issue",
            "--user",
            "e2e-android",
            "--groups",
            "staff",
            "--os",
            "ios",
            "--label",
            "spare",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let second: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(second["user_id"], issued["user_id"]);
    assert_eq!(second["label"], "spare");
    assert!(second["approval_until"].is_null());
    assert_eq!(
        authorize(&app, second["login_name"].as_str().unwrap()).await,
        Err(StatusCode::UNAUTHORIZED)
    );
}

#[tokio::test]
async fn command_line_refusals() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            max_devices: 1,
            ..Options::default()
        },
    )
    .await;
    let issue = |extra: &[&str]| {
        let mut a = vec!["admin", "device", "issue", "--user", "bob"];
        a.extend_from_slice(extra);
        cli(&app, &a)
    };
    for (args, msg) in [
        (
            &["--groups", "nobody", "--os", "android"][..],
            "no class_map rule",
        ),
        (
            &["--groups", "staff", "--os", "android", "--approve-hours", "9999"][..],
            "--approve-hours",
        ),
        (
            &["--groups", "staff", "--os", "beos"][..],
            "unknown operating system",
        ),
    ] {
        let out = issue(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(stderr(&out).contains(msg), "{args:?}: {}", stderr(&out));
        assert_eq!(stdout(&out), "");
    }
    assert!(issue(&["--groups", "staff", "--os", "android"]).status.success());
    // max_devices_per_user applies as on the web.
    let out = issue(&["--groups", "staff", "--os", "android"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("device limit"), "{}", stderr(&out));

    let nil = "00000000-0000-0000-0000-000000000000";
    assert_eq!(
        cli(&app, &["admin", "device", "revoke", nil]).status.code(),
        Some(2)
    );
    assert_eq!(
        cli(&app, &["admin", "approval", "revoke", nil]).status.code(),
        Some(2)
    );
    let out = cli(&app, &["admin", "device", "list", "--user", "nobody"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("no user"));

    // An IdP user is reused: the CLI does not take over the account.
    app.login_for_issue(&idp, "alice").await;
    let iss_before: String = sqlx::query_scalar("SELECT iss FROM users WHERE login_base = 'alice'")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let out = cli(
        &app,
        &[
            "admin", "device", "issue", "--user", "alice", "--groups", "staff", "--os", "macos",
        ],
    );
    assert!(out.status.success(), "{}", stderr(&out));
    let iss_after: (String, Option<String>) =
        sqlx::query_as("SELECT iss, email FROM users WHERE login_base = 'alice'")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(iss_after.0, iss_before);
    assert!(iss_after.1.is_some(), "the IdP email is kept");
}

#[tokio::test]
async fn pending_admin_policy_refuses_an_approval() {
    let idp = MockIdp::start().await;
    let app = App::start(
        &idp,
        Options {
            extra_policy: "require_admin_approval = true".into(),
            ..Options::default()
        },
    )
    .await;
    let base = [
        "admin", "device", "issue", "--user", "carol", "--groups", "staff", "--os", "windows",
    ];
    let mut with_hours = base.to_vec();
    with_hours.extend(["--approve-hours", "1"]);
    let out = cli(&app, &with_hours);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("require_admin_approval"));
    let out = cli(&app, &base);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: Value = serde_json::from_str(stdout(&out).trim()).unwrap();
    assert_eq!(v["status"], "pending_admin");
}
