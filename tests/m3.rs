/*
 * chrono-ikepass
 * m3.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M3: approvals (step-up, expiry clamp, re-approve, revoke), DAE queueing and sending
//! against a fake NAS on UDP, and the scheduler's periodic jobs.

mod common;
#[path = "support/seed.rs"]
mod seed;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use common::{App, MockIdp, Options, html_code, now_secs, reauth_link};
use ikepass::config::NasConfig;
use ikepass::dae::{self, Dae, packet};
use ikepass::scheduler;
use secrecy::SecretString;
use seed::{DAY_MS, DeviceSpec, HOUR_MS, Seeder, now_ms};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::net::UdpSocket;
use uuid::Uuid;

const DAE_SECRET: &str = "dae-secret-0123456789";

async fn setup() -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    (idp, app)
}

fn seeder(app: &App) -> Seeder {
    Seeder {
        pool: app.state.pool.clone(),
        keyring: app.state.keyring.clone(),
    }
}

async fn latest_device(pool: &SqlitePool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM devices ORDER BY created_at DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn approvals(pool: &SqlitePool, device: Uuid) -> Vec<(i64, i64, Option<i64>, Option<String>)> {
    sqlx::query_as(
        "SELECT created_at, expires_at, revoked_at, vpn_class FROM approvals WHERE device_id = ?1 ORDER BY created_at",
    )
    .bind(device)
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn scalar(pool: &SqlitePool, sql: &'static str, id: Uuid) -> i64 {
    sqlx::query_scalar(sql).bind(id).fetch_one(pool).await.unwrap()
}

async fn audit(pool: &SqlitePool, action: &str) -> Vec<Value> {
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT details, result FROM audit_log WHERE action = ?1 ORDER BY seq")
            .bind(action)
            .fetch_all(pool)
            .await
            .unwrap();
    rows.into_iter()
        .map(|(d, r)| {
            let mut v: Value = serde_json::from_str(&d).unwrap();
            v["_result"] = json!(r);
            v
        })
        .collect()
}

/// An open accounting session for `device` on gw1. Its last Interim-Update is set far in
/// the future so that time jumps in scheduler tests do not close it as silent.
async fn open_session(pool: &SqlitePool, device: Uuid, acct: &str, started_ago_ms: i64) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sessions (id, device_id, nas_id, acct_session_id, framed_ip, started_at, last_interim_at) \
         VALUES (?1, ?2, 'gw1', ?3, '10.64.10.5', ?4, ?5)",
    )
    .bind(id)
    .bind(device)
    .bind(acct)
    .bind(now_ms() - started_ago_ms)
    .bind(now_ms() + 365 * DAY_MS)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn dae_rows(pool: &SqlitePool) -> Vec<(String, String, Option<String>, i64, Option<i64>)> {
    sqlx::query_as(
        "SELECT acct_session_id, reason, result, attempts, error_cause FROM dae_requests ORDER BY created_at, acct_session_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Issues a device through the UI (step-up for issuance) and returns its id.
async fn issued(idp: &MockIdp, app: &mut App) -> Uuid {
    app.login_for_issue(idp, "alice").await;
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    latest_device(&app.state.pool).await
}

#[tokio::test]
async fn approve_needs_a_fresh_sign_in() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    // Default policy: the issuance step-up (prompt=login) also grants the first approval.
    assert_eq!(approvals(&pool, id).await.len(), 1);

    // Another browser with a plain sign-in is sent to re-authenticate for approval.
    let mut other = app.new_browser();
    other.login(&idp, "alice").await;
    let csrf = other.csrf().await;
    let path = format!("/devices/{id}/approve");
    // Not a redirect: CSP form-action would block the chain to the IdP after the POST. A page
    // links to the sign-in instead.
    let r = other.post(&path, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.location(), "");
    let link = reauth_link(&r);
    assert_eq!(
        link,
        format!("/login?purpose=approve&next=%2Fdevices%2F{id}%3Fnotice%3Dreauth-approve")
    );
    assert!(r.text().contains("Sign in again first"), "{}", r.text());
    assert_eq!(approvals(&pool, id).await.len(), 1);

    // The approval step-up asks for prompt=login and comes back to the device page, which
    // asks to press the button again.
    let r = other.get(&link).await;
    let loc = r.location();
    assert!(loc.contains("prompt=login") && !loc.contains("max_age"), "{loc}");
    let cb = idp.authorize(&loc, "alice", |_, _| {});
    let r = other.get(&cb).await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=reauth-approve"));
    let page = other.get(&r.location()).await.text();
    assert!(
        page.contains(r#"data-notice="reauth-approve""#) && page.contains("Approve&#34; once more"),
        "{page}"
    );
    assert_eq!(approvals(&pool, id).await.len(), 1, "returning does not approve");
    let csrf = other.csrf().await;
    let before = now_ms();
    let r = other.post(&path, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.location(), format!("/devices/{id}?notice=approved"));
    let page = other.get(&r.location()).await.text();
    assert!(page.contains("Approved. The device can connect now."), "{page}");
    let rows = approvals(&pool, id).await;
    assert_eq!(rows.len(), 2, "re-approving adds a row");
    let (created, expires, revoked, class) = rows[1].clone();
    assert!(created >= before && revoked.is_none());
    assert_eq!(expires - created, 9 * HOUR_MS);
    assert_eq!(class.as_deref(), Some("vg:staff"));
    let created_rows = audit(&pool, "approval.create").await;
    assert_eq!(created_rows.len(), 2);
    assert_eq!(created_rows[1]["acr"], "phr");
    assert_eq!(created_rows[1]["amr"], json!(["pwd", "otp"]));

    // The page shows the end and the time left, and offers approving again.
    let page = other.get(&format!("/devices/{id}")).await.text();
    assert!(
        page.contains("left: 8h 59m") || page.contains("left: 9h 00m"),
        "{page}"
    );
    assert!(page.contains("Approve again") && page.contains("/approval/revoke"));
    let list = other.get("/devices").await.text();
    assert!(list.contains(&format!("action=\"/devices/{id}/approve\"")));

    // An IdP that ignores prompt=login is caught (old auth_time).
    let mut third = app.new_browser();
    let r = third
        .login_with(
            &idp,
            &format!("/login?purpose=approve&next=/devices/{id}"),
            "alice",
            |c, _| c["auth_time"] = json!(now_secs() - 3600),
        )
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(html_code(&r), "E_FRESH_AUTH_REQUIRED");
}

/// Renewing the credentials from a session without a recent sign-in: the page links to the
/// sign-in, which comes back to the device; pressing again goes to the pickup page.
#[tokio::test]
async fn rotate_without_a_fresh_sign_in_goes_through_a_sign_in_page() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    let mut other = app.new_browser();
    other.login(&idp, "alice").await;
    let csrf = other.csrf().await;
    let path = format!("/devices/{id}/rotate");
    let form = [("csrf", csrf.as_str()), ("idempotency_key", "k-rotate-stale-1")];
    let r = other.post(&path, &form).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.location(), "");
    let link = reauth_link(&r);
    assert_eq!(
        link,
        format!("/login?purpose=issue&next=%2Fdevices%2F{id}%3Fnotice%3Dreauth-rotate")
    );
    assert!(
        r.text().contains(&format!(r#"href="/devices/{id}""#)),
        "back link"
    );
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM devices")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert_eq!(count().await, 1);

    // Someone else's device: 404 before any sign-in page.
    let mut bob = app.new_browser();
    bob.login(&idp, "bob").await;
    let bob_csrf = bob.csrf().await;
    let r = bob
        .post(
            &path,
            &[("csrf", bob_csrf.as_str()), ("idempotency_key", "k-rotate-bob-1")],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);

    let r = other.get(&link).await;
    let cb = idp.authorize(&r.location(), "alice", |_, _| {});
    let r = other.get(&cb).await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=reauth-rotate"));
    let page = other.get(&r.location()).await.text();
    assert!(page.contains("Renew credentials&#34; once more"), "{page}");
    assert_eq!(count().await, 1, "returning does not rotate");

    let csrf = other.csrf().await;
    let r = other
        .post(
            &path,
            &[("csrf", csrf.as_str()), ("idempotency_key", "k-rotate-stale-2")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(r.location().starts_with("/p/"), "{}", r.location());
    let page = other.get(&r.location()).await.text();
    assert!(page.contains(r#"data-notice="rotated""#), "{page}");
    assert_eq!(count().await, 2);
}

/// `?notice=` shows catalogue text for known codes only; nothing of the URL is echoed.
#[tokio::test]
async fn unknown_notices_are_ignored() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    for path in ["/devices", &format!("/devices/{id}"), "/devices/new"] {
        let url = format!("{path}?notice=%3Cb%3Eowned%3C%2Fb%3E,call-support-now,issued,rotated");
        let page = app.get(&url).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        let html = page.text();
        assert!(!html.contains("data-notice"), "{path}: {html}");
        assert!(
            !html.contains("owned") && !html.contains("call-support-now"),
            "{path}"
        );
    }
    let page = app
        .get(&format!("/devices/{id}?notice=approved,%3Cscript%3E"))
        .await
        .text();
    assert_eq!(page.matches("data-notice=").count(), 1, "{page}");
    // Japanese.
    let req = axum::http::Request::get("/devices?notice=approved")
        .header("accept-language", "ja")
        .body(axum::body::Body::empty())
        .unwrap();
    let page = app.send(req).await.text();
    assert!(page.contains("承認しました。"), "{page}");
}

#[tokio::test]
async fn approval_policy_max_age_and_acr() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            extra_policy: "approval_max_age_secs = 600\nacr_values = [\"phr\"]".into(),
            ..Options::default()
        },
    )
    .await;
    let id = issued(&idp, &mut app).await;
    let mut b = app.new_browser();
    b.login(&idp, "alice").await;
    let r = b.get(&format!("/login?purpose=approve&next=/devices/{id}")).await;
    let loc = r.location();
    assert!(
        loc.contains("max_age=600") && loc.contains("acr_values=phr") && !loc.contains("prompt=login"),
        "{loc}"
    );
    // acr below the requirement.
    let cb = idp.authorize(&loc, "alice", |c, _| c["acr"] = json!("pwd"));
    let r = b.get(&cb).await;
    assert_eq!(html_code(&r), "E_FRESH_AUTH_REQUIRED");
}

/// `reauth = "acr_values"`: the step-up asks only for the level (no prompt=login), and the ID
/// token must carry that level and an `auth_time` from after the request.
#[tokio::test]
async fn approval_step_up_by_acr_values() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            extra_policy: "reauth = \"acr_values\"\nacr_values = [\"mfa-fresh\"]".into(),
            ..Options::default()
        },
    )
    .await;
    // Issuance uses the same step-up.
    let r = app
        .login_with(&idp, "/login?purpose=issue", "alice", |c, _| {
            c["acr"] = json!("mfa-fresh");
        })
        .await;
    assert_eq!(r.location(), "/devices/new", "{}", r.text());
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let pool = app.state.pool.clone();
    let id = latest_device(&pool).await;
    let before = approvals(&pool, id).await.len();
    assert_eq!(before, 1, "the issuance step-up meets the approval policy");
    let mut b = app.new_browser();
    b.login(&idp, "alice").await;
    let link = format!("/login?purpose=approve&next=/devices/{id}");

    let loc = b.get(&link).await.location();
    assert!(
        loc.contains("acr_values=mfa-fresh") && !loc.contains("prompt=") && !loc.contains("max_age"),
        "{loc}"
    );
    // The IdP ignored acr_values and answered from its SSO session.
    let cb = idp.authorize(&loc, "alice", |c, _| {
        c["acr"] = json!("mfa");
        c["auth_time"] = json!(now_secs() - 3600);
    });
    assert_eq!(html_code(&b.get(&cb).await), "E_FRESH_AUTH_REQUIRED");
    // The right level, but the old sign-in (an IdP that keeps auth_time on a step-up).
    let loc = b.get(&link).await.location();
    let cb = idp.authorize(&loc, "alice", |c, _| {
        c["acr"] = json!("mfa-fresh");
        c["auth_time"] = json!(now_secs() - 3600);
    });
    assert_eq!(html_code(&b.get(&cb).await), "E_FRESH_AUTH_REQUIRED");
    // A new sign-in without the level (acr_values removed from the URL on the way).
    let loc = b.get(&link).await.location();
    let cb = idp.authorize(&loc, "alice", |c, _| c["acr"] = json!("mfa"));
    assert_eq!(html_code(&b.get(&cb).await), "E_FRESH_AUTH_REQUIRED");
    let loc = b.get(&link).await.location();
    let cb = idp.authorize(&loc, "alice", |c, _| {
        c.as_object_mut().unwrap().remove("acr");
    });
    assert_eq!(html_code(&b.get(&cb).await), "E_FRESH_AUTH_REQUIRED");
    assert_eq!(approvals(&pool, id).await.len(), before, "nothing approved");

    // The step-up: the level and a new auth_time.
    let loc = b.get(&link).await.location();
    let cb = idp.authorize(&loc, "alice", |c, _| c["acr"] = json!("mfa-fresh"));
    let r = b.get(&cb).await;
    assert_eq!(r.location(), format!("/devices/{id}"));
    let csrf = b.csrf().await;
    let r = b
        .post(&format!("/devices/{id}/approve"), &[("csrf", &csrf)])
        .await;
    assert!(r.status.is_redirection(), "{} {}", r.status, r.text());
    assert_eq!(approvals(&pool, id).await.len(), before + 1);
    let acr: Option<String> =
        sqlx::query_scalar("SELECT acr FROM approvals WHERE device_id = ?1 ORDER BY created_at DESC LIMIT 1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(acr.as_deref(), Some("mfa-fresh"));

    // A plain sign-in sends neither prompt nor acr_values.
    let loc = app.new_browser().get("/login").await.location();
    assert!(!loc.contains("prompt=") && !loc.contains("acr_values"), "{loc}");
}

#[tokio::test]
async fn issuance_grants_an_approval_only_under_an_equally_strict_policy() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            extra_policy: "issuance_max_age_secs = 900".into(),
            ..Options::default()
        },
    )
    .await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    assert!(
        approvals(&pool, id).await.is_empty(),
        "max_age 900 is looser than prompt=login"
    );
    // The issuance step-up does not count for approval either.
    let csrf = app.csrf().await;
    let r = app
        .post(&format!("/devices/{id}/approve"), &[("csrf", &csrf)])
        .await;
    assert!(
        reauth_link(&r).starts_with("/login?purpose=approve"),
        "{}",
        r.text()
    );
    let page = app.get(&format!("/devices/{id}")).await.text();
    assert!(
        page.contains("Not approved") && page.contains(">Approve<"),
        "{page}"
    );
}

#[tokio::test]
async fn approval_is_clamped_to_the_credential_and_refused_for_inactive_devices() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    let cred_end = now_ms() + 2 * HOUR_MS;
    sqlx::query("UPDATE devices SET expires_at = ?2 WHERE id = ?1")
        .bind(id)
        .bind(cred_end)
        .execute(&pool)
        .await
        .unwrap();
    let csrf = app.csrf().await;
    let path = format!("/devices/{id}/approve");
    let r = app.post(&path, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(approvals(&pool, id).await.last().unwrap().1, cred_end);

    // CSRF, someone else's device, unknown device, revoked device.
    let r = app.post(&path, &[("csrf", "wrong")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(html_code(&r), "E_CSRF");
    let s = seeder(&app);
    let bob = s.device(DeviceSpec::active("bob", "b0b0", "bob-secret")).await;
    let r = app
        .post(&format!("/devices/{}/approve", bob.device_id), &[("csrf", &csrf)])
        .await;
    assert_eq!(html_code(&r), "E_DEVICE_NOT_FOUND");
    let r = app
        .post(
            &format!("/devices/{}/approve", Uuid::now_v7()),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    let r = app
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let r = app.post(&path, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(html_code(&r), "E_DEVICE_NOT_ACTIVE");
}

#[tokio::test]
async fn approval_rate_limit_per_user() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let csrf = app.csrf().await;
    let path = format!("/devices/{id}/approve");
    for _ in 0..30 {
        let r = app.post(&path, &[("csrf", &csrf)]).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER);
    }
    let r = app.post(&path, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn approval_revoke_queues_dae_and_keeps_the_device() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    open_session(&pool, id, "acct-a", 60_000).await;
    let csrf = app.csrf().await;
    let r = app
        .post(&format!("/devices/{id}/approval/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(approvals(&pool, id).await.iter().all(|a| a.2.is_some()));
    let status: String = sqlx::query_scalar("SELECT status FROM devices WHERE id = ?1")
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status, "active");
    let rows = dae_rows(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.as_str()),
        ("acct-a", "approval_revoked")
    );
    assert_eq!(rows[0].2, None, "sent later by the worker");
    let a = audit(&pool, "approval.revoke").await;
    assert_eq!(a.len(), 1);
    assert_eq!(a[0]["dae_queued"], 1);

    // Idempotent: nothing left to end, nothing queued.
    let r = app
        .post(&format!("/devices/{id}/approval/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(dae_rows(&pool).await.len(), 1);
    assert_eq!(audit(&pool, "approval.revoke").await.len(), 1);
    // No CSRF token: refused.
    let r = app.post(&format!("/devices/{id}/approval/revoke"), &[]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // The device can be approved again.
    let r = app
        .post(&format!("/devices/{id}/approve"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(approvals(&pool, id).await.last().unwrap().2.is_none());
}

#[tokio::test]
async fn device_revoke_and_revoke_all_queue_dae() {
    let (idp, mut app) = setup().await;
    let first = issued(&idp, &mut app).await;
    let r = app.issue("laptop", "macos").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let second = latest_device(&app.state.pool).await;
    let pool = app.state.pool.clone();
    open_session(&pool, first, "acct-1", 1000).await;
    open_session(&pool, second, "acct-2", 1000).await;
    // A closed session is not disconnected.
    let closed = open_session(&pool, second, "acct-old", 1000).await;
    sqlx::query("UPDATE sessions SET stopped_at = ?2 WHERE id = ?1")
        .bind(closed)
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();

    let csrf = app.csrf().await;
    app.post(&format!("/devices/{first}/revoke"), &[("csrf", &csrf)])
        .await;
    let rows = dae_rows(&pool).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.as_str()),
        ("acct-1", "device_revoked")
    );
    app.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    let rows = dae_rows(&pool).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].0, "acct-2");
    let revoke = audit(&pool, "device.revoke").await;
    assert_eq!(revoke.len(), 2);
    assert_eq!(revoke[1]["dae_queued"], 1);
}

/// (`acct_session_id`, `next_attempt_at` - `created_at`) of the unfinished requests.
async fn dae_holds(pool: &SqlitePool) -> Vec<(String, i64)> {
    sqlx::query_as(
        "SELECT acct_session_id, next_attempt_at - created_at FROM dae_requests WHERE done_at IS NULL \
         ORDER BY acct_session_id",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

async fn finish_dae(pool: &SqlitePool) {
    sqlx::query("UPDATE dae_requests SET done_at = ?1, result = 'ack' WHERE done_at IS NULL")
        .bind(now_ms())
        .execute(pool)
        .await
        .unwrap();
}

const NOTE: &str = "The VPN will be disconnected in a few seconds.";

/// Design §2.8: a request that came through the tunnel it cuts delays that tunnel's
/// Disconnect-Request by `dae_in_tunnel_delay_secs`; other sessions are cut at once.
#[tokio::test]
async fn in_tunnel_requests_delay_their_own_disconnect() {
    let (idp, mut app) = setup().await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    open_session(&pool, id, "acct-in", 1000).await;
    let other = open_session(&pool, id, "acct-other", 1000).await;
    sqlx::query("UPDATE sessions SET framed_ip = '10.64.10.6' WHERE id = ?1")
        .bind(other)
        .execute(&pool)
        .await
        .unwrap();
    let csrf = app.csrf().await;
    let revoke = format!("/devices/{id}/approval/revoke");
    let approve = format!("/devices/{id}/approve");

    // From inside the tunnel of acct-in.
    app.ip = "10.64.10.5:50000".parse().unwrap();
    let r = app.post(&revoke, &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(
        r.location(),
        format!("/devices/{id}?notice=approval-revoked,disconnect-soon")
    );
    let holds = dae_holds(&pool).await;
    assert_eq!(holds[0].0, "acct-in");
    assert!((2900..=3100).contains(&holds[0].1), "{holds:?}");
    assert_eq!(holds[1], ("acct-other".to_owned(), 0));
    let page = app.get(&r.location()).await;
    assert!(page.text().contains(NOTE), "{}", page.text());
    assert!(!app.get(&format!("/devices/{id}")).await.text().contains(NOTE));

    // From outside: at once, no note.
    finish_dae(&pool).await;
    assert_eq!(
        app.post(&approve, &[("csrf", &csrf)]).await.status,
        StatusCode::SEE_OTHER
    );
    app.ip = "203.0.113.10:50000".parse().unwrap();
    let r = app.post(&revoke, &[("csrf", &csrf)]).await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=approval-revoked"));
    assert!(dae_holds(&pool).await.iter().all(|h| h.1 == 0));

    // X-Forwarded-For counts only from a trusted proxy (here 127.0.0.1).
    for (peer, held) in [("198.51.100.1:443", false), ("127.0.0.1:443", true)] {
        finish_dae(&pool).await;
        app.ip = "203.0.113.10:50000".parse().unwrap();
        assert_eq!(
            app.post(&approve, &[("csrf", &csrf)]).await.status,
            StatusCode::SEE_OTHER
        );
        app.ip = peer.parse().unwrap();
        let body = format!(
            "csrf={}",
            url::form_urlencoded::byte_serialize(csrf.as_bytes()).collect::<String>()
        );
        let req = axum::http::Request::post(revoke.as_str())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", app.origin.clone().unwrap())
            .header("x-forwarded-for", "10.64.10.5")
            .body(axum::body::Body::from(body))
            .unwrap();
        let r = app.send(req).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{peer}: {}", r.text());
        assert_eq!(r.location().contains("disconnect-soon"), held, "{peer}");
        let holds = dae_holds(&pool).await;
        assert_eq!(holds[0].1 > 0, held, "{peer}: {holds:?}");
        assert_eq!(holds[1].1, 0);
    }

    // Device revoke and revoke-all from inside the tunnel.
    finish_dae(&pool).await;
    app.ip = "10.64.10.5:50000".parse().unwrap();
    let r = app
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/devices?notice=revoked,disconnect-soon");
    assert!(app.get(&r.location()).await.text().contains(NOTE));
    let holds = dae_holds(&pool).await;
    assert!(holds[0].1 > 0 && holds[1].1 == 0, "{holds:?}");

    let r = app.issue("laptop", "macos").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let second = latest_device(&pool).await;
    open_session(&pool, second, "acct-2", 1000).await;
    finish_dae(&pool).await;
    let r = app.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    assert_eq!(r.location(), "/devices?notice=revoked-all,disconnect-soon");
    assert!(dae_holds(&pool).await[0].1 > 0);
}

#[tokio::test]
async fn in_tunnel_delay_zero_disconnects_at_once() {
    let idp = MockIdp::start().await;
    let opts = Options {
        // [policy] is followed by its own tables; a new table here is [radius].
        extra_policy: "\n[radius]\ndae_in_tunnel_delay_secs = 0\n".into(),
        ..Options::default()
    };
    let mut app = App::start(&idp, opts).await;
    let id = issued(&idp, &mut app).await;
    let pool = app.state.pool.clone();
    open_session(&pool, id, "acct-in", 1000).await;
    let csrf = app.csrf().await;
    app.ip = "10.64.10.5:50000".parse().unwrap();
    let r = app
        .post(&format!("/devices/{id}/approval/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=approval-revoked"));
    assert_eq!(dae_holds(&pool).await, [("acct-in".to_owned(), 0)]);
}

/// A held request is not sent early, survives a restart (a fresh worker reads the row) and
/// is sent when due without anything waking the worker.
#[tokio::test]
async fn held_requests_wait_and_survive_a_restart() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    let cfg = app.state.config.clone();
    let d = seeder(&app).ready("hugo", "h0h0", "hugo-secret").await;
    open_session(&pool, d.device_id, "acct-h", 1000).await;
    let since = now_ms();
    let mut tx = pool.begin().await.unwrap();
    dae::enqueue_device(&mut tx, d.device_id, dae::Cause::ApprovalRevoked)
        .await
        .unwrap();
    // Another address, a missing one and a zero delay hold nothing.
    for (ip, ms) in [(Some("10.64.10.9"), 700), (None, 700), (Some("10.64.10.5"), 0)] {
        assert_eq!(
            dae::hold_in_tunnel(&mut tx, ip, since, Duration::from_millis(ms))
                .await
                .unwrap(),
            0
        );
    }
    assert_eq!(
        dae::hold_in_tunnel(&mut tx, Some("10.64.10.5"), since, Duration::from_millis(700))
            .await
            .unwrap(),
        1
    );
    tx.commit().await.unwrap();

    let (addr, nas) = fake_nas(|req| {
        packet::build_reply(req, packet::DISCONNECT_ACK, None, false, DAE_SECRET.as_bytes()).ok()
    })
    .await;
    assert_eq!(dae::process_due(&dae_for(addr), &pool, &cfg).await.unwrap(), 0);
    let wait = dae::next_pass_in(&pool).await.unwrap();
    assert!(
        wait > Duration::from_millis(300) && wait <= Duration::from_millis(700),
        "{wait:?}"
    );

    // "Restart": a new Dae and worker, never woken.
    let started = std::time::Instant::now();
    let worker = tokio::spawn(dae::run_worker(dae_for(addr), pool.clone(), cfg.clone()));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(dae_rows(&pool).await[0].2, None, "not before next_attempt_at");
    let seen = nas.await.unwrap();
    assert_eq!(seen.len(), 1);
    worker.abort();
    assert!(started.elapsed() >= Duration::from_millis(500));
    assert_eq!(dae_rows(&pool).await[0].2.as_deref(), Some("ack"));
}

/// A NAS on a local UDP port that answers each request with what `answer` returns.
async fn fake_nas(
    answer: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(Ok((n, from))) =
            tokio::time::timeout(Duration::from_millis(1500), sock.recv_from(&mut buf)).await
        {
            let req = buf[..n].to_vec();
            if let Some(r) = answer(&req) {
                sock.send_to(&r, from).await.unwrap();
            }
            seen.push(req);
        }
        seen
    });
    (addr, task)
}

fn dae_for(addr: std::net::SocketAddr) -> Arc<Dae> {
    let nas = vec![NasConfig {
        name: "gw1".into(),
        nas_identifier: "gw1".into(),
        nas_ip_address: None,
        dae_address: addr,
        dae_secret_env: "IKEPASS_DAE_SECRET_GW1".into(),
    }];
    let secrets = BTreeMap::from([("gw1".to_owned(), SecretString::from(DAE_SECRET))]);
    Arc::new(Dae::new(&nas, &secrets).with_waits(vec![Duration::from_millis(100); 4]))
}

#[tokio::test]
async fn dae_worker_sends_and_records_ack_nak_and_timeout() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    let cfg = app.state.config.clone();
    let seeder = seeder(&app);

    // ACK.
    let d = seeder.ready("carol", "c4r0", "carol-secret").await;
    open_session(&pool, d.device_id, "acct-ack", 1000).await;
    let mut tx = pool.begin().await.unwrap();
    assert_eq!(
        dae::enqueue_device(&mut tx, d.device_id, dae::Cause::DeviceRevoked)
            .await
            .unwrap(),
        1
    );
    // Queuing again while one is pending adds nothing.
    assert_eq!(
        dae::enqueue_device(&mut tx, d.device_id, dae::Cause::DeviceRevoked)
            .await
            .unwrap(),
        0
    );
    tx.commit().await.unwrap();
    let (addr, nas) = fake_nas(|req| {
        packet::build_reply(req, packet::DISCONNECT_ACK, None, true, DAE_SECRET.as_bytes()).ok()
    })
    .await;
    let dae = dae_for(addr);
    assert_eq!(dae::process_due(&dae, &pool, &cfg).await.unwrap(), 1);
    let seen = nas.await.unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(packet::verify_request(&seen[0], DAE_SECRET.as_bytes()), Ok(true));
    let fields = packet::request_fields(&seen[0]).unwrap();
    assert_eq!(fields[0].1, d.login.as_bytes());
    assert_eq!(fields[1].1, b"acct-ack");
    let ts = u32::from_be_bytes(fields[2].1.clone().try_into().unwrap());
    assert!((i64::from(ts) - now_secs()).abs() < 5);
    let rows = dae_rows(&pool).await;
    assert_eq!(rows[0].2.as_deref(), Some("ack"));
    assert_eq!(rows[0].3, 1);
    let a = audit(&pool, "dae.send").await;
    assert_eq!(
        (a[0]["result"].as_str(), a[0]["_result"].as_str()),
        (Some("ack"), Some("ok"))
    );
    assert!(!a[0].to_string().contains(DAE_SECRET));

    // NAK Session-Context-Not-Found closes the session row.
    let e = seeder.ready("erin", "e1e1", "erin-secret").await;
    let sess = open_session(&pool, e.device_id, "acct-gone", 1000).await;
    let mut tx = pool.begin().await.unwrap();
    dae::enqueue_device(&mut tx, e.device_id, dae::Cause::ApprovalRevoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (addr, nas) = fake_nas(|req| {
        packet::build_reply(
            req,
            packet::DISCONNECT_NAK,
            Some(503),
            false,
            DAE_SECRET.as_bytes(),
        )
        .ok()
    })
    .await;
    dae::process_due(&dae_for(addr), &pool, &cfg).await.unwrap();
    assert_eq!(nas.await.unwrap().len(), 1);
    let (stopped, cause): (Option<i64>, Option<String>) =
        sqlx::query_as("SELECT stopped_at, terminate_cause FROM sessions WHERE id = ?1")
            .bind(sess)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(stopped.is_some());
    assert_eq!(cause.as_deref(), Some("NAS-Session-Not-Found"));

    // No answer: 4 packets, recorded as timeout, admin notified.
    let f = seeder.ready("frank", "f4f4", "frank-secret").await;
    open_session(&pool, f.device_id, "acct-silent", 1000).await;
    let mut tx = pool.begin().await.unwrap();
    dae::enqueue_device(&mut tx, f.device_id, dae::Cause::DeviceRevoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let (addr, nas) = fake_nas(|_| None).await;
    dae::process_due(&dae_for(addr), &pool, &cfg).await.unwrap();
    let seen = nas.await.unwrap();
    assert_eq!(seen.len(), 4);
    assert!(
        seen.iter().all(|p| *p == seen[0]),
        "retransmissions are identical"
    );
    let rows = dae_rows(&pool).await;
    let silent = rows.iter().find(|r| r.0 == "acct-silent").unwrap();
    assert_eq!((silent.2.as_deref(), silent.3), (Some("timeout"), 4));
    let a = audit(&pool, "dae.send").await;
    assert_eq!(a.last().unwrap()["_result"], "fail");
    // The test config notifies admins of nothing; the event itself is wired (see unit tests).
    let metrics = app.state.metrics.render();
    assert!(
        metrics.contains("ikepass_dae_total{result=\"timeout\"}"),
        "{metrics}"
    );
}

#[tokio::test]
async fn unfinished_requests_are_sent_after_a_restart() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    let s = seeder(&app);
    let d = s.ready("gina", "g1g1", "gina-secret").await;
    open_session(&pool, d.device_id, "acct-r", 1000).await;
    let mut tx = pool.begin().await.unwrap();
    dae::enqueue_device(&mut tx, d.device_id, dae::Cause::DeviceRevoked)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // A fresh Dae (as after a restart) finds the pending row.
    let (addr, nas) = fake_nas(|req| {
        packet::build_reply(req, packet::DISCONNECT_ACK, None, false, DAE_SECRET.as_bytes()).ok()
    })
    .await;
    assert_eq!(
        dae::process_due(&dae_for(addr), &pool, &app.state.config)
            .await
            .unwrap(),
        1
    );
    assert_eq!(nas.await.unwrap().len(), 1);
    assert_eq!(dae_rows(&pool).await[0].2.as_deref(), Some("ack"));
}

#[tokio::test]
async fn scheduler_expires_devices_and_retires_rotations() {
    let (idp, app) = setup().await;
    let _ = idp;
    let pool = app.state.pool.clone();
    let cfg = app.state.config.clone();
    let s = seeder(&app);
    let old = s.ready("hana", "old1", "old-secret").await;
    let new = s
        .device(DeviceSpec {
            replaces: Some(old.device_id),
            ..DeviceSpec::active("hana", "new1", "new-secret")
        })
        .await;
    let gone = s
        .device(DeviceSpec {
            expires_in_ms: 10 * 60_000,
            ..DeviceSpec::active("hana", "exp1", "exp-secret")
        })
        .await;
    open_session(&pool, old.device_id, "acct-old", 1000).await;

    // Nothing is due yet.
    let r = scheduler::run_once(&pool, &cfg, now_ms()).await.unwrap();
    assert_eq!((r.devices_expired, r.rotations_revoked), (0, 0));

    // 20 minutes later the credential ended: expired and NT hash destroyed.
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 20 * 60_000)
        .await
        .unwrap();
    assert_eq!(r.devices_expired, 1);
    let (status, ct): (String, Option<Vec<u8>>) =
        sqlx::query_as("SELECT status, nt_hash_ct FROM devices WHERE id = ?1")
            .bind(gone.device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), ct), ("expired", None));
    assert_eq!(audit(&pool, "device.expire").await.len(), 1);

    // 7 days after the rotation the old device is revoked and disconnected.
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 7 * DAY_MS)
        .await
        .unwrap();
    assert_eq!(r.rotations_revoked, 1);
    let (status, reason): (String, String) =
        sqlx::query_as("SELECT status, revoke_reason FROM devices WHERE id = ?1")
            .bind(old.device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((status.as_str(), reason.as_str()), ("revoked", "rotation_grace"));
    let rows = dae_rows(&pool).await;
    assert_eq!((rows[0].0.as_str(), rows[0].1.as_str()), ("acct-old", "rotated"));
    assert_eq!(
        scalar(
            &pool,
            "SELECT COUNT(*) FROM devices WHERE id = ?1 AND status = 'active'",
            new.device_id
        )
        .await,
        1
    );
    // Idempotent.
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 7 * DAY_MS)
        .await
        .unwrap();
    assert_eq!(r.rotations_revoked, 0);

    // An abandoned rotation (new device revoked) keeps the old device.
    let keep = s.ready("ivan", "kee1", "keep-secret").await;
    s.device(DeviceSpec {
        replaces: Some(keep.device_id),
        status: "revoked",
        ..DeviceSpec::active("ivan", "abn1", "abandoned")
    })
    .await;
    scheduler::run_once(&pool, &cfg, now_ms() + 30 * DAY_MS)
        .await
        .unwrap();
    assert_eq!(
        scalar(
            &pool,
            "SELECT COUNT(*) FROM devices WHERE id = ?1 AND status = 'active'",
            keep.device_id
        )
        .await,
        1
    );
}

#[tokio::test]
async fn scheduler_disconnects_expired_sessions_after_the_grace() {
    let (_idp, app) = setup().await;
    let pool = app.state.pool.clone();
    let cfg = app.state.config.clone();
    let s = seeder(&app);
    let d = s.device(DeviceSpec::active("judy", "j0j0", "judy-secret")).await;
    s.approval(d.device_id, 30 * 60_000, Some("vg:staff")).await;
    open_session(&pool, d.device_id, "acct-x", 60_000).await;
    // A connected device with a live approval is left alone.
    let ok = s.ready("kim", "k1k1", "kim-secret").await;
    open_session(&pool, ok.device_id, "acct-ok", 60_000).await;
    let end = now_ms() + 30 * 60_000;

    let r = scheduler::run_once(&pool, &cfg, end + 100_000).await.unwrap();
    assert_eq!(r.dae_queued, 0, "within the 120 s grace");
    let r = scheduler::run_once(&pool, &cfg, end + 130_000).await.unwrap();
    assert_eq!(r.dae_queued, 1);
    let rows = dae_rows(&pool).await;
    assert_eq!(
        (rows[0].0.as_str(), rows[0].1.as_str()),
        ("acct-x", "approval_expired")
    );
    // Pending: not queued twice.
    let r = scheduler::run_once(&pool, &cfg, end + 140_000).await.unwrap();
    assert_eq!(r.dae_queued, 0);

    // A failed attempt is retried 10 minutes later; an ACK is final.
    let failed_at = end + 140_000;
    sqlx::query("UPDATE dae_requests SET done_at = ?1, result = 'timeout'")
        .bind(failed_at)
        .execute(&pool)
        .await
        .unwrap();
    let r = scheduler::run_once(&pool, &cfg, failed_at + 5 * 60_000)
        .await
        .unwrap();
    assert_eq!(r.dae_queued, 0);
    let later = failed_at + 11 * 60_000;
    let r = scheduler::run_once(&pool, &cfg, later).await.unwrap();
    assert_eq!(r.dae_queued, 1);
    sqlx::query("UPDATE dae_requests SET done_at = ?1, result = 'ack' WHERE result IS NULL")
        .bind(later)
        .execute(&pool)
        .await
        .unwrap();
    let r = scheduler::run_once(&pool, &cfg, later + 11 * 60_000)
        .await
        .unwrap();
    assert_eq!(r.dae_queued, 0);

    // Revoking the approval: due after the grace counted from the revoke.
    let l = s.ready("lee", "l1l1", "lee-secret").await;
    open_session(&pool, l.device_id, "acct-rev", 1000).await;
    sqlx::query("UPDATE approvals SET revoked_at = ?2 WHERE device_id = ?1")
        .bind(l.device_id)
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 121_000)
        .await
        .unwrap();
    assert!(r.dae_queued >= 1);
    assert!(
        dae_rows(&pool)
            .await
            .iter()
            .any(|r| r.0 == "acct-rev" && r.1 == "approval_revoked")
    );
}

#[tokio::test]
async fn scheduler_closes_silent_sessions_and_applies_retention() {
    let (_idp, app) = setup().await;
    let pool = app.state.pool.clone();
    let cfg = app.state.config.clone();
    let s = seeder(&app);
    let d = s.ready("mia", "m1m1", "mia-secret").await;
    let quiet = open_session(&pool, d.device_id, "acct-quiet", 0).await;
    sqlx::query("UPDATE sessions SET last_interim_at = ?2 WHERE id = ?1")
        .bind(quiet)
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();
    // 300 s interval × 3 = 15 minutes.
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 14 * 60_000)
        .await
        .unwrap();
    assert_eq!(r.sessions_closed, 0);
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 16 * 60_000)
        .await
        .unwrap();
    assert_eq!(r.sessions_closed, 1);
    let cause: Option<String> = sqlx::query_scalar("SELECT terminate_cause FROM sessions WHERE id = ?1")
        .bind(quiet)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(cause.as_deref(), Some("Interim-Timeout"));
    assert_eq!(audit(&pool, "session.stop").await[0]["reason"], "interim_timeout");

    // Retention: a revoked device 401 days old goes with its children; rows referencing
    // it lose the link; recent rows stay.
    let old = s
        .device(DeviceSpec {
            status: "revoked",
            ..DeviceSpec::active("nia", "n1n1", "nia-secret")
        })
        .await;
    s.approval(old.device_id, HOUR_MS, Some("vg:staff")).await;
    let old_session = open_session(&pool, old.device_id, "acct-ancient", 0).await;
    sqlx::query("UPDATE sessions SET stopped_at = ?2 WHERE id = ?1")
        .bind(old_session)
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();
    let successor = s
        .device(DeviceSpec {
            replaces: Some(old.device_id),
            ..DeviceSpec::active("nia", "n2n2", "nia2-secret")
        })
        .await;
    let later = now_ms() + 401 * DAY_MS;
    let r = scheduler::run_once(&pool, &cfg, later).await.unwrap();
    assert_eq!(r.purged_devices, 1);
    assert!(
        r.purged_sessions >= 2 && r.purged_approvals >= 1 && r.purged_audit >= 1,
        "{r:?}"
    );
    assert_eq!(
        scalar(&pool, "SELECT COUNT(*) FROM devices WHERE id = ?1", old.device_id).await,
        0
    );
    let link: Option<Uuid> = sqlx::query_scalar("SELECT replaces_device_id FROM devices WHERE id = ?1")
        .bind(successor.device_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(link, None);
    // The chain still verifies from the oldest remaining row.
    ikepass::audit::verify(&pool).await.unwrap();
    let metrics = app.state.metrics.render();
    assert!(
        metrics.contains("ikepass_devices{status=\"active\"}"),
        "{metrics}"
    );
    assert!(metrics.contains("ikepass_scheduler_actions_total{action=\"session_closed\"}"));
}

#[tokio::test]
async fn reauthentication_loops_are_cut_at_post_auth() {
    use axum::body::Body;
    use base64::Engine as _;
    use tower::ServiceExt as _;

    let (_idp, app) = setup().await;
    let s = seeder(&app);
    let d = s.ready("olga", "o1o1", "olga-secret").await;
    let router = ikepass::http::internal_router(app.state.clone());
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("freeradius:{}", common::RADIUS_TOKEN))
    );
    let body = json!({
        "User-Name": { "type": "string", "value": [d.login] },
        "NAS-Identifier": { "type": "string", "value": ["gw1"] },
    })
    .to_string();
    let call = |path: &'static str| {
        let req = axum::http::Request::post(path)
            .header("content-type", "application/json")
            .header("authorization", auth.clone())
            .body(Body::from(body.clone()))
            .unwrap();
        router.clone().oneshot(req)
    };
    for _ in 0..ikepass::radius::memo::ACCEPT_BURST {
        assert_eq!(
            call("/internal/v1/radius/post-auth").await.unwrap().status(),
            StatusCode::OK
        );
    }
    assert_eq!(
        call("/internal/v1/radius/post-auth").await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        call("/internal/v1/radius/post-auth-reject")
            .await
            .unwrap()
            .status(),
        StatusCode::NO_CONTENT
    );
    let rejects = audit(&app.state.pool, "radius.reject").await;
    assert_eq!(rejects[0]["reason"], "reauth_loop");
}
