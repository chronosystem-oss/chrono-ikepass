/*
 * chrono-ikepass
 * s7.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! S-7: who may sign in (`oidc.allowed_email_domains`, `allow_unverified_email`,
//! `required_claims`; threat-model R15), against the in-process mock `IdP`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{App, MockIdp, Options, html_code};
use serde_json::{Value, json};

async fn start(oidc_extra: &str) -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(
        &idp,
        Options {
            oidc_extra: oidc_extra.into(),
            default_class: "vg:staff".into(),
            ..Options::default()
        },
    )
    .await;
    (idp, app)
}

const EXAMPLE_COM: &str = "allowed_email_domains = [\"example.com\"]";

/// Signs in as `sub` with the claims changed by `edit`; returns the callback response.
async fn sign_in(app: &mut App, idp: &MockIdp, sub: &str, edit: impl FnOnce(&mut Value)) -> common::Resp {
    app.login_with(idp, "/login", sub, |c, _| edit(c)).await
}

fn assert_ok(r: &common::Resp) {
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.location(), "/devices");
}

fn assert_denied(r: &common::Resp) {
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.text());
    assert_eq!(html_code(r), "E_ACCOUNT_NOT_ALLOWED");
    assert!(
        !r.headers
            .get_all(header::SET_COOKIE)
            .iter()
            .any(|c| c.to_str().unwrap().starts_with("__Host-ikepass-session=")),
        "no session cookie on refusal"
    );
}

async fn denied_rows(app: &App) -> Vec<Value> {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT action, result, details FROM audit_log WHERE action = 'login.denied' ORDER BY seq",
    )
    .fetch_all(&app.state.pool)
    .await
    .unwrap();
    rows.into_iter()
        .map(|(_, result, d)| {
            assert_eq!(result, "fail");
            serde_json::from_str(&d).unwrap()
        })
        .collect()
}

async fn count(app: &App, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql).fetch_one(&app.state.pool).await.unwrap()
}

#[tokio::test]
async fn allowed_domain_signs_in_and_case_is_ignored() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    assert_ok(&sign_in(&mut app, &idp, "alice", |_| {}).await);
    let mut b = app.new_browser();
    let r = sign_in(&mut b, &idp, "bob", |c| c["email"] = json!("Bob@EXAMPLE.COM")).await;
    assert_ok(&r);
    assert_eq!(denied_rows(&app).await, [] as [serde_json::Value; 0]);
}

#[tokio::test]
async fn other_domain_is_refused_without_a_user_or_session() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    let r = sign_in(&mut app, &idp, "eve", |c| c["email"] = json!("eve@example.net")).await;
    assert_denied(&r);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM users").await, 0);
    assert_eq!(count(&app, "SELECT COUNT(*) FROM web_sessions").await, 0);
    let rows = denied_rows(&app).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["reason"], "email_domain");
    assert_eq!(rows[0]["cause"], "not_allowed");
    assert_eq!(rows[0]["domain"], "example.net");
    assert_eq!(rows[0]["sub"], "eve");
    assert!(
        !rows[0].to_string().contains("eve@"),
        "no full address in the audit row"
    );
    // Signing in did not happen, so the device pages still ask for it.
    let r = app.get("/devices").await;
    assert_ne!(r.status, StatusCode::OK);
    // A suffix that is not a subdomain, and a subdomain without a "." entry.
    let r = sign_in(&mut app, &idp, "m1", |c| c["email"] = json!("m@badexample.com")).await;
    assert_denied(&r);
    let r = sign_in(&mut app, &idp, "m2", |c| c["email"] = json!("m@eu.example.com")).await;
    assert_denied(&r);
}

#[tokio::test]
async fn subdomain_entries() {
    let (idp, mut app) = start("allowed_email_domains = [\".example.com\"]").await;
    assert_ok(&sign_in(&mut app, &idp, "a", |c| c["email"] = json!("a@eu.example.com")).await);
    let mut b = app.new_browser();
    assert_denied(&sign_in(&mut b, &idp, "b", |_| {}).await);
}

#[tokio::test]
async fn missing_email_is_refused() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    let r = sign_in(&mut app, &idp, "nomail", |c| {
        c.as_object_mut().unwrap().remove("email");
    })
    .await;
    assert_denied(&r);
    assert_eq!(denied_rows(&app).await[0]["cause"], "missing");
}

#[tokio::test]
async fn unverified_email_is_refused_by_default() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    let r = sign_in(&mut app, &idp, "u1", |c| c["email_verified"] = json!(false)).await;
    assert_denied(&r);
    let r = sign_in(&mut app, &idp, "u2", |c| {
        c.as_object_mut().unwrap().remove("email_verified");
    })
    .await;
    assert_denied(&r);
    let rows = denied_rows(&app).await;
    assert!(rows.iter().all(|r| r["cause"] == "unverified"), "{rows:?}");
}

#[tokio::test]
async fn trust_switch_accepts_unverified_email_in_allowed_domains_only() {
    let (idp, mut app) = start(&format!("{EXAMPLE_COM}\nallow_unverified_email = true")).await;
    let r = sign_in(&mut app, &idp, "entra", |c| {
        c.as_object_mut().unwrap().remove("email_verified");
    })
    .await;
    assert_ok(&r);
    let mut b = app.new_browser();
    let r = sign_in(&mut b, &idp, "x", |c| c["email_verified"] = json!(false)).await;
    assert_ok(&r);
    let mut c = app.new_browser();
    let r = sign_in(&mut c, &idp, "y", |c| {
        c["email"] = json!("y@example.net");
        c["email_verified"] = json!(false);
    })
    .await;
    assert_denied(&r);
}

#[tokio::test]
async fn email_falls_back_to_userinfo() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    idp.set_userinfo_extra(Some(json!({ "email": "ui@example.com", "email_verified": true })));
    let strip = |c: &mut Value| {
        let m = c.as_object_mut().unwrap();
        m.remove("email");
        m.remove("email_verified");
    };
    assert_ok(&sign_in(&mut app, &idp, "ui", strip).await);
    let stored: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE sub = 'ui'")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(stored.as_deref(), Some("ui@example.com"));

    // email_verified is read from the same source as the email.
    idp.set_userinfo_extra(Some(json!({ "email": "ui2@example.com" })));
    let mut b = app.new_browser();
    assert_denied(&sign_in(&mut b, &idp, "ui2", strip).await);

    idp.set_userinfo_extra(Some(
        json!({ "email": "ui3@example.net", "email_verified": true }),
    ));
    let mut c = app.new_browser();
    assert_denied(&sign_in(&mut c, &idp, "ui3", strip).await);

    // The ID token's email wins over UserInfo.
    idp.set_userinfo_extra(Some(json!({ "email": "x@example.net", "email_verified": true })));
    let mut d = app.new_browser();
    assert_ok(&sign_in(&mut d, &idp, "id", |_| {}).await);
}

#[tokio::test]
async fn required_claims_from_id_token_or_userinfo() {
    let (idp, mut app) = start("[oidc.required_claims]\nhd = \"example.com\"").await;
    assert_ok(&sign_in(&mut app, &idp, "g1", |c| c["hd"] = json!("example.com")).await);

    let mut b = app.new_browser();
    assert_denied(&sign_in(&mut b, &idp, "g2", |c| c["hd"] = json!("example.net")).await);
    let mut c = app.new_browser();
    assert_denied(&sign_in(&mut c, &idp, "g3", |_| {}).await);
    let rows = denied_rows(&app).await;
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter()
            .all(|r| r["reason"] == "required_claim" && r["claim"] == "hd")
    );
    assert!(rows.iter().all(|r| r.get("domain").is_none()));

    idp.set_userinfo_extra(Some(json!({ "hd": "example.com" })));
    let mut d = app.new_browser();
    assert_ok(&sign_in(&mut d, &idp, "g4", |_| {}).await);
}

#[tokio::test]
async fn refusal_page_is_localised_and_counted() {
    let (idp, mut app) = start(EXAMPLE_COM).await;
    let before = denied_metric();
    let r = app.get("/login").await;
    let cb = idp.authorize(&r.location(), "eve", |c, _| c["email"] = json!("eve@example.net"));
    let r = app
        .send(
            Request::get(&cb)
                .header(header::ACCEPT_LANGUAGE, "ja")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert!(r.text().contains("このアカウントは使えません"), "{}", r.text());
    assert!(denied_metric() > before);
    let r = sign_in(&mut app, &idp, "eve", |c| c["email"] = json!("eve@example.net")).await;
    assert!(r.text().contains("Account not allowed"), "{}", r.text());
}

/// `ikepass_login_denied_total{reason="email_domain"}` from this process's recorder.
fn denied_metric() -> u64 {
    let text = ikepass::telemetry::metrics_handle().render();
    text.lines()
        .find(|l| l.starts_with("ikepass_login_denied_total{reason=\"email_domain\"}"))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn approval_and_issuance_sign_ins_are_checked_too() {
    // RADIUS never looks at email: devices issued before the allowlist keep working until
    // their approval ends, and the next approval needs a sign-in, which is refused.
    let (idp, mut app) = start(EXAMPLE_COM).await;
    for path in ["/login?purpose=approve", "/login?purpose=issue"] {
        let r = app
            .login_with(&idp, path, "old", |c, _| c["email"] = json!("old@example.net"))
            .await;
        assert_denied(&r);
    }
    let rows = denied_rows(&app).await;
    assert_eq!(rows[0]["purpose"], "approve");
    assert_eq!(rows[1]["purpose"], "issue");
}
