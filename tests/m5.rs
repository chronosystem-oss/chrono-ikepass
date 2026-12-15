/*
 * chrono-ikepass
 * m5.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M5: admin UI and API (authorization, actions, audit view and CSV, policy), notification
//! delivery (SMTP STARTTLS / SMTPS, signed webhooks, backoff, reminders, language), the audit
//! CLI, `GeoIP` flags from an `MMDB` file, the JSON Lines export and the metrics.

mod common;
#[path = "support/hook.rs"]
mod hook;
#[path = "support/mmdb.rs"]
mod mmdb;
#[path = "support/seed.rs"]
mod seed;
#[path = "support/smtp.rs"]
mod smtp;

use std::process::Command;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine as _;
use common::{App, DEFAULT_NOTIFY, MockIdp, Options, RADIUS_TOKEN, Resp, problem_code};
use ikepass::admin;
use ikepass::notify;
use ikepass::scheduler;
use secrecy::ExposeSecret as _;
use seed::{DAY_MS, HOUR_MS, Seeder, now_ms};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use std::fmt::Write as _;
use tower::ServiceExt as _;
use uuid::Uuid;

const SMTP_PASSWORD: &str = "smtp-password-for-tests";
const WEBHOOK_SECRET: &str = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw";

fn seeder(app: &App) -> Seeder {
    Seeder {
        pool: app.state.pool.clone(),
        keyring: app.state.keyring.clone(),
    }
}

async fn admin_login(idp: &MockIdp, app: &mut App) {
    let r = app
        .login_with(idp, "/login", "root", |c, _| c["groups"] = json!(["vpn-admins"]))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
}

async fn audit(pool: &SqlitePool, action: &str) -> Vec<(String, Option<String>, Value)> {
    let rows: Vec<(String, Option<String>, String)> =
        sqlx::query_as("SELECT actor_type, actor_id, details FROM audit_log WHERE action = ?1 ORDER BY seq")
            .bind(action)
            .fetch_all(pool)
            .await
            .unwrap();
    rows.into_iter()
        .map(|(t, id, d)| (t, id, serde_json::from_str(&d).unwrap()))
        .collect()
}

async fn status_of(pool: &SqlitePool, id: Uuid) -> String {
    sqlx::query_scalar("SELECT status FROM devices WHERE id = ?1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn latest_device(pool: &SqlitePool) -> Uuid {
    sqlx::query_scalar("SELECT id FROM devices ORDER BY created_at DESC LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap()
}

// --- admin UI ---------------------------------------------------------------------------

/// Every admin route: anonymous browsers are sent to sign in (GET) or get 401 (POST); a
/// signed-in user outside `admin_groups` gets 403 everywhere, even with a valid CSRF token.
#[tokio::test]
async fn admin_routes_are_for_admins_only() {
    let idp = MockIdp::start().await;
    let mut user = App::start(&idp, Options::default()).await;
    let seed = seeder(&user);
    let victim = seed.ready("bob", "b0b2", "bob-secret").await;
    let id = victim.device_id;
    let gets = [
        "/admin".to_owned(),
        "/admin/devices".into(),
        "/admin/sessions".into(),
        "/admin/audit".into(),
        "/admin/audit.csv".into(),
        "/admin/policy".into(),
    ];
    let posts = [
        format!("/admin/devices/{id}/allow"),
        format!("/admin/devices/{id}/reject"),
        format!("/admin/devices/{id}/revoke"),
        format!("/admin/sessions/{}/disconnect", Uuid::now_v7()),
    ];
    for p in &gets {
        let r = user.get(p).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{p}");
        assert!(r.location().starts_with("/login"), "{p}: {}", r.location());
    }
    for p in &posts {
        assert_eq!(user.post(p, &[]).await.status, StatusCode::UNAUTHORIZED, "{p}");
    }
    user.login(&idp, "alice").await;
    let csrf = user.csrf().await;
    // No link to the admin pages for a non-admin.
    assert!(!user.get("/devices").await.text().contains("/admin/devices"));
    for p in &gets {
        let r = user.get_json(p).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{p}");
        assert_eq!(problem_code(&r), "E_FORBIDDEN");
    }
    for p in &posts {
        let r = user.post(p, &[("csrf", &csrf)]).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{p}");
    }
    assert_eq!(status_of(&user.state.pool, id).await, "active");
    // IDOR on the user side stays closed: another user's device is not found.
    assert_eq!(
        user.get(&format!("/devices/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        user.get(&format!("/devices/{id}/review")).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        user.post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert!(audit(&user.state.pool, "device.revoke").await.is_empty());

    // An admin is let in; a sign-in that drops the group loses it.
    let mut adm = user.new_browser();
    admin_login(&idp, &mut adm).await;
    assert!(adm.get("/devices").await.text().contains("/admin/devices"));
    for p in &gets {
        let r = adm.get(p).await;
        assert!(
            r.status == StatusCode::OK || r.status == StatusCode::SEE_OTHER,
            "{p}: {}",
            r.status
        );
    }
    adm.login(&idp, "root").await;
    assert_eq!(adm.get("/admin/devices").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_allows_rejects_revokes_and_disconnects() {
    let idp = MockIdp::start().await;
    let opts = Options {
        extra_policy: "require_admin_approval = true".into(),
        notify: r#"[notify]
notify_user_on = ["device_issued", "device_revoked", "pending_admin", "device_allowed"]
notify_admin_on = ["pending_admin"]
admin_emails = ["vpn-admin@example.com"]

[notify.smtp]
host = "smtp.example.com"
from = "ikepass@example.com"
"#
        .into(),
        ..Options::default()
    };
    let mut user = App::start(&idp, opts).await;
    let pool = user.state.pool.clone();
    user.login_for_issue(&idp, "alice").await;
    assert_eq!(user.issue("laptop", "macos").await.status, StatusCode::SEE_OTHER);
    let first = latest_device(&pool).await;
    assert_eq!(user.issue("tablet", "ipados").await.status, StatusCode::SEE_OTHER);
    let second = latest_device(&pool).await;
    assert_eq!(status_of(&pool, first).await, "pending_admin");
    // pending_admin reaches the user and the admin addresses.
    let pend: Vec<String> =
        sqlx::query_scalar("SELECT recipient FROM outbox WHERE event = 'pending_admin' ORDER BY recipient")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        pend,
        [
            "alice@example.com",
            "alice@example.com",
            "vpn-admin@example.com",
            "vpn-admin@example.com"
        ]
    );

    let mut adm = user.new_browser();
    admin_login(&idp, &mut adm).await;
    let page = adm.get("/admin/devices?status=pending_admin").await;
    assert_eq!(page.status, StatusCode::OK);
    let html = page.text();
    assert!(html.contains("laptop") && html.contains("tablet"), "{html}");
    let csrf = page.input("csrf");

    // CSRF and Origin are checked as on the user pages.
    assert_eq!(
        adm.post(&format!("/admin/devices/{first}/allow"), &[("csrf", "wrong")])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    adm.origin = Some("https://evil.example.net".into());
    assert_eq!(
        adm.post(&format!("/admin/devices/{first}/allow"), &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    adm.origin = Some(common::PUBLIC_URL.into());
    assert_eq!(status_of(&pool, first).await, "pending_admin");

    // Allow (twice: idempotent), reject.
    for _ in 0..2 {
        let r = adm
            .post(&format!("/admin/devices/{first}/allow"), &[("csrf", &csrf)])
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        assert_eq!(r.location(), "/admin/devices?notice=admin-allowed");
    }
    assert!(
        adm.get("/admin/devices?notice=admin-allowed")
            .await
            .text()
            .contains("Device allowed.")
    );
    assert_eq!(status_of(&pool, first).await, "active");
    let allows = audit(&pool, "device.allow").await;
    assert_eq!(allows.len(), 1);
    assert_eq!(allows[0].0, "admin");
    assert_eq!(allows[0].2["device_id"], first.to_string());
    let allowed: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE event = 'device_allowed'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(allowed, 1);
    // Allow does not approve: the owner still has to.
    let approvals: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM approvals WHERE device_id = ?1")
        .bind(first)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(approvals, 0);
    // Reject is for pending devices only.
    assert_eq!(
        adm.post(&format!("/admin/devices/{first}/reject"), &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        adm.post(&format!("/admin/devices/{second}/reject"), &[("csrf", &csrf)])
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(status_of(&pool, second).await, "revoked");
    let (by, reason): (String, String) =
        sqlx::query_as("SELECT revoked_by, revoke_reason FROM devices WHERE id = ?1")
            .bind(second)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(by.starts_with("admin:"), "{by}");
    assert_eq!(reason, "admin_reject");

    // A connected device: the session list, disconnect (DAE queued), revoke.
    let session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sessions (id, device_id, nas_id, acct_session_id, framed_ip, calling_station, started_at) \
         VALUES (?1, ?2, 'gw1', 'acct-1', '10.64.10.5', '198.51.100.23', ?3)",
    )
    .bind(session)
    .bind(first)
    .bind(now_ms())
    .execute(&pool)
    .await
    .unwrap();
    let list = adm.get("/admin/sessions").await;
    assert!(list.text().contains("10.64.10.5"), "{}", list.text());
    let r = adm
        .post(
            &format!("/admin/sessions/{session}/disconnect"),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let dae: Vec<(String,)> = sqlx::query_as("SELECT reason FROM dae_requests WHERE session_id = ?1")
        .bind(session)
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(dae, [("admin_disconnect".to_owned(),)]);
    assert!(adm.get("/admin/sessions").await.text().contains("Disconnecting"));
    // A second click does not queue another request.
    adm.post(
        &format!("/admin/sessions/{session}/disconnect"),
        &[("csrf", &csrf)],
    )
    .await;
    assert_eq!(audit(&pool, "session.disconnect").await.len(), 2);
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dae_requests")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(queued, 1);
    assert_eq!(
        adm.post(
            &format!("/admin/sessions/{}/disconnect", Uuid::now_v7()),
            &[("csrf", &csrf)]
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    let r = adm
        .post(&format!("/admin/devices/{first}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(status_of(&pool, first).await, "revoked");
    let revokes = audit(&pool, "device.revoke").await;
    assert_eq!(revokes.last().unwrap().0, "admin");
    assert_eq!(revokes.last().unwrap().2["reason"], "admin");
    // The owner hears about it (threat-model §5: administrator actions are notified).
    let revoked_mail: Vec<String> = sqlx::query_scalar(
        "SELECT payload FROM outbox WHERE event = 'device_revoked' AND recipient = 'alice@example.com'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(revoked_mail.len(), 2);
    assert!(revoked_mail.iter().all(|p| p.contains("\"by\":\"admin\"")));
    assert_eq!(
        adm.post(
            &format!("/admin/devices/{}/revoke", Uuid::now_v7()),
            &[("csrf", &csrf)]
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );

    // Search and status filter.
    let found = adm.get("/admin/devices?q=LAPTOP").await.text();
    assert!(found.contains("laptop") && !found.contains("tablet"), "{found}");
    let found = adm.get("/admin/devices?q=%25").await.text();
    assert!(!found.contains("laptop"), "% is matched literally");
    let found = adm.get("/admin/devices?status=revoked").await.text();
    assert!(found.contains("laptop") && found.contains("tablet"));
    let found = adm.get("/admin/devices?status=active").await.text();
    assert!(!found.contains("laptop"));
    // An unknown status is ignored, as before.
    let found = adm.get("/admin/devices?status=nonsense").await.text();
    assert!(found.contains("laptop") && found.contains("tablet"));
}

#[tokio::test]
async fn audit_view_csv_and_policy() {
    let idp = MockIdp::start().await;
    let hook_secret = "plain-webhook-secret-value";
    let opts = Options {
        notify: format!(
            "{DEFAULT_NOTIFY}\n[[notify.webhook]]\nurl = \"https://hooks.example.com/services/T000/B000/XXXXsecretpath\"\nsecret_env = \"IKEPASS_WEBHOOK_SECRET\"\n"
        ),
        env: vec![("IKEPASS_WEBHOOK_SECRET".into(), hook_secret.into())],
        ..Options::default()
    };
    let mut adm = App::start(&idp, opts).await;
    let pool = adm.state.pool.clone();
    admin_login(&idp, &mut adm).await;
    // Rows whose text a spreadsheet would run.
    for (actor, target) in [
        ("=HYPERLINK(\"https://evil.example.net\",\"x\")", "+1"),
        ("@SUM(A1)", "-2"),
    ] {
        ikepass::audit::record(
            &pool,
            &ikepass::audit::Entry::new(
                ikepass::audit::Actor::System,
                "test.csv",
                ikepass::audit::AuditResult::Ok,
            )
            .actor(actor)
            .target(target),
        )
        .await
        .unwrap();
    }

    let page = adm.get("/admin/audit?action=login").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains("<code>login</code>") && !page.text().contains("test.csv"));
    let page = adm.get("/admin/audit?action=test.").await.text();
    assert!(page.contains("test.csv"));
    // HTML-escaped, not interpreted.
    assert!(
        page.contains("=HYPERLINK(&#34;") || page.contains("=HYPERLINK(&quot;"),
        "{page}"
    );

    let csv = adm.get("/admin/audit.csv?action=test.csv").await;
    assert_eq!(csv.status, StatusCode::OK);
    assert!(
        csv.headers[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    assert!(
        csv.headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment")
    );
    let text = csv.text();
    let lines: Vec<&str> = text.trim_start_matches('\u{feff}').lines().collect();
    assert_eq!(lines.len(), 3, "{text}");
    assert!(lines[0].starts_with("seq,ts,actor_type"));
    for l in &lines[1..] {
        // No cell starts with a formula character.
        assert!(
            !l.contains(",=") && !l.contains(",+") && !l.contains(",-") && !l.contains(",@"),
            "{l}"
        );
    }
    assert!(
        text.contains("\"'=HYPERLINK(\"\"https://evil.example.net\"\",\"\"x\"\")\""),
        "{text}"
    );
    assert!(
        text.contains(",'+1,") && text.contains(",'@SUM(A1),") && text.contains(",'-2,"),
        "{text}"
    );
    let exports = audit(&pool, "admin.audit_export").await;
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].0, "admin");
    assert_eq!(exports[0].2["rows"], 2);

    let policy = adm.get("/admin/policy").await.text();
    assert!(policy.contains("approval_hours = 9"), "{policy}");
    assert!(policy.contains("IKEPASS_WEBHOOK_SECRET"));
    assert!(policy.contains("https://hooks.example.com/…"), "{policy}");
    for leak in [
        hook_secret,
        "secretpath",
        RADIUS_TOKEN,
        common::CLIENT_SECRET,
        "dae-secret-0123456789",
    ] {
        assert!(!policy.contains(leak), "{leak} in policy page");
    }
}

// --- admin API --------------------------------------------------------------------------

async fn api(app: &mut App, method: &str, path: &str, token: Option<&str>, body: Option<Value>) -> Resp {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let req = match body {
        Some(v) => b
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(v.to_string()))
            .unwrap(),
        None => b.body(Body::empty()).unwrap(),
    };
    app.send(req).await
}

fn json_of(r: &Resp) -> Value {
    serde_json::from_slice(&r.body).unwrap_or_else(|_| panic!("not JSON: {}", r.text()))
}

/// Design §2.8: an admin connected through the VPN delays only their own tunnel's cut.
#[tokio::test]
async fn admin_actions_from_inside_the_tunnel_delay_its_disconnect() {
    let idp = MockIdp::start().await;
    let mut adm = App::start(&idp, Options::default()).await;
    let pool = adm.state.pool.clone();
    let s = seeder(&adm);
    let mine = s.ready("carl", "c0c0", "carl-secret").await;
    let theirs = s.ready("bob", "b0b0", "bob-secret").await;
    let session = |device: Uuid, ip: &'static str| {
        let pool = pool.clone();
        async move {
            let id = Uuid::now_v7();
            sqlx::query(
                "INSERT INTO sessions (id, device_id, nas_id, acct_session_id, framed_ip, started_at) \
                 VALUES (?1, ?2, 'gw1', ?3, ?4, ?5)",
            )
            .bind(id)
            .bind(device)
            .bind(id.to_string())
            .bind(ip)
            .bind(now_ms())
            .execute(&pool)
            .await
            .unwrap();
            id
        }
    };
    let own = session(mine.device_id, "10.64.10.7").await;
    let other = session(theirs.device_id, "10.64.10.8").await;
    admin_login(&idp, &mut adm).await;
    let csrf = adm.get("/admin/devices").await.input("csrf");
    adm.ip = "10.64.10.7:50000".parse().unwrap();
    let held = |id: Uuid| {
        let pool = pool.clone();
        async move {
            let d: i64 = sqlx::query_scalar(
                "SELECT next_attempt_at - created_at FROM dae_requests WHERE session_id = ?1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            d
        }
    };

    let r = adm
        .post(&format!("/admin/sessions/{other}/disconnect"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), "/admin/sessions?notice=admin-disconnected");
    assert_eq!(held(other).await, 0);

    let r = adm
        .post(&format!("/admin/sessions/{own}/disconnect"), &[("csrf", &csrf)])
        .await;
    assert_eq!(
        r.location(),
        "/admin/sessions?notice=admin-disconnected,disconnect-soon"
    );
    assert!((2900..=3100).contains(&held(own).await));
    let page = adm
        .send(
            Request::get(r.location().as_str())
                .header(header::ACCEPT_LANGUAGE, "ja")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(
        page.text().contains("数秒後に VPN を切断します。"),
        "{}",
        page.text()
    );

    sqlx::query("UPDATE dae_requests SET done_at = ?1, result = 'ack'")
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();
    let r = adm
        .post(
            &format!("/admin/devices/{}/revoke", mine.device_id),
            &[("csrf", &csrf)],
        )
        .await;
    assert_eq!(
        r.location(),
        "/admin/devices?notice=admin-revoked,disconnect-soon"
    );
    assert!(
        adm.get(&r.location())
            .await
            .text()
            .contains("disconnected in a few seconds")
    );
}

#[tokio::test]
async fn admin_api_tokens_scopes_and_idempotent_revoke() {
    let idp = MockIdp::start().await;
    let mut app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    let seed = seeder(&app);
    let d = seed.ready("carol", "c4r0", "carol-secret").await;
    let full = admin::create_token(&pool, "siem", &[], None).await.unwrap();
    let full = full.token.expose_secret().to_owned();
    assert!(full.starts_with("ikp_") && full.len() > 40);
    // Only the hash is stored.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_sha256 FROM admin_tokens WHERE name = 'siem'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, admin::token_hash(&full).to_vec());
    let dump: String = sqlx::query_scalar("SELECT group_concat(name || scopes) FROM admin_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(!dump.contains(&full));
    let read_only = admin::create_token(&pool, "dash", &["devices:read".into()], None)
        .await
        .unwrap()
        .token
        .expose_secret()
        .to_owned();
    assert!(matches!(
        admin::create_token(&pool, "siem", &[], None).await,
        Err(admin::TokenError::Exists(_))
    ));
    assert!(matches!(
        admin::create_token(&pool, "x", &["devices:write".into()], None).await,
        Err(admin::TokenError::BadScope(_))
    ));

    // No token, a wrong one, a cookie session: 401 problem+json with WWW-Authenticate.
    for t in [None, Some("ikp_wrong"), Some("not-a-token")] {
        let r = api(&mut app, "GET", "/api/v1/devices", t, None).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED);
        assert_eq!(r.headers[header::WWW_AUTHENTICATE], "Bearer");
        assert_eq!(problem_code(&r), "E_AUTH_REQUIRED");
    }
    app.login(&idp, "root").await;
    assert_eq!(
        api(&mut app, "GET", "/api/v1/devices", None, None).await.status,
        StatusCode::UNAUTHORIZED
    );

    let r = api(&mut app, "GET", "/api/v1/devices", Some(&full), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let v = json_of(&r);
    let list = v["devices"].as_array().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["login_name"], d.login);
    assert!(list[0].get("nt_hash_ct").is_none());
    let r = api(
        &mut app,
        "GET",
        "/api/v1/devices?status=revoked",
        Some(&full),
        None,
    )
    .await;
    assert!(json_of(&r)["devices"].as_array().unwrap().is_empty());
    // A name that is not a status matches nothing; an empty one filters nothing.
    for (query, want) in [("status=nonsense", 0), ("status=", 1)] {
        let r = api(
            &mut app,
            "GET",
            &format!("/api/v1/devices?{query}"),
            Some(&full),
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK);
        assert_eq!(json_of(&r)["devices"].as_array().unwrap().len(), want, "{query}");
    }

    // Scopes.
    let path = format!("/api/v1/devices/{}/revoke", d.device_id);
    let r = api(&mut app, "POST", &path, Some(&read_only), None).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(problem_code(&r), "E_FORBIDDEN");
    assert_eq!(
        api(&mut app, "GET", "/api/v1/audit", Some(&read_only), None)
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(status_of(&pool, d.device_id).await, "active");

    // Revoke: changed, then the same answer without a change.
    let r = api(
        &mut app,
        "POST",
        &path,
        Some(&full),
        Some(json!({"reason": "lost"})),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(json_of(&r)["changed"], true);
    assert_eq!(json_of(&r)["status"], "revoked");
    let r = api(&mut app, "POST", &path, Some(&full), None).await;
    assert_eq!(json_of(&r)["changed"], false);
    let revokes = audit(&pool, "device.revoke").await;
    assert_eq!(revokes.len(), 1);
    assert_eq!(revokes[0].0, "api");
    let token_id: String = sqlx::query_scalar("SELECT lower(hex(id)) FROM admin_tokens WHERE name = 'siem'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(revokes[0].1.as_ref().unwrap().replace('-', ""), token_id);
    let r = api(
        &mut app,
        "POST",
        &format!("/api/v1/devices/{}/revoke", Uuid::now_v7()),
        Some(&full),
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(problem_code(&r), "E_DEVICE_NOT_FOUND");

    // Audit paging with `since`.
    let r = api(
        &mut app,
        "GET",
        "/api/v1/audit?since=0&limit=2",
        Some(&full),
        None,
    )
    .await;
    let v = json_of(&r);
    let entries = v["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries[0]["seq"].as_i64() < entries[1]["seq"].as_i64());
    let next = v["next"].as_i64().unwrap();
    assert_eq!(next, entries[1]["seq"].as_i64().unwrap());
    let r = api(
        &mut app,
        "GET",
        &format!("/api/v1/audit?since={next}&limit=1000"),
        Some(&full),
        None,
    )
    .await;
    let rest = json_of(&r)["entries"].as_array().unwrap().clone();
    assert!(rest.iter().all(|e| e["seq"].as_i64().unwrap() > next));
    assert!(rest.iter().any(|e| e["action"] == "device.revoke"));
    assert_eq!(rest[0]["hash"].as_str().unwrap().len(), 64);

    // A revoked or expired token stops working.
    assert!(admin::revoke_token(&pool, "dash").await.unwrap());
    assert!(!admin::revoke_token(&pool, "dash").await.unwrap());
    assert_eq!(
        api(&mut app, "GET", "/api/v1/devices", Some(&read_only), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let short = admin::create_token(&pool, "short", &[], Some(1)).await.unwrap();
    sqlx::query("UPDATE admin_tokens SET expires_at = 1 WHERE name = 'short'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        api(
            &mut app,
            "GET",
            "/api/v1/devices",
            Some(short.token.expose_secret()),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let token_audit = audit(&pool, "admin.token_create").await;
    assert_eq!(token_audit.len(), 3);
    assert!(!token_audit.iter().any(|(_, _, d)| d.to_string().contains("ikp_")));
}

#[tokio::test]
async fn admin_api_rate_limit() {
    let idp = MockIdp::start().await;
    let mut app = App::start(&idp, Options::default()).await;
    let t = admin::create_token(&app.state.pool, "busy", &[], None)
        .await
        .unwrap();
    let t = t.token.expose_secret().to_owned();
    for _ in 0..120 {
        assert_eq!(
            api(&mut app, "GET", "/api/v1/devices", Some(&t), None)
                .await
                .status,
            StatusCode::OK
        );
    }
    let r = api(&mut app, "GET", "/api/v1/devices", Some(&t), None).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key(header::RETRY_AFTER));
    assert_eq!(problem_code(&r), "E_RATE_LIMITED");
}

// --- CLI --------------------------------------------------------------------------------

fn cli(app: &App, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_ikepass"))
        .arg("--config")
        .arg(app.config_path())
        .args(args)
        .env_remove("IKEPASS_RADIUS_TOKEN")
        .output()
        .unwrap()
}

#[tokio::test]
async fn cli_tokens_and_audit_verify() {
    let idp = MockIdp::start().await;
    let mut app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    // Secrets are not needed: the CLI only opens the database.
    let out = cli(
        &app,
        &[
            "admin",
            "token",
            "create",
            "--name",
            "siem",
            "--scope",
            "audit:read",
        ],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let token = String::from_utf8(out.stdout).unwrap().trim().to_owned();
    assert!(token.starts_with("ikp_"), "{token}");
    let list = cli(&app, &["admin", "token", "list"]);
    let list_text = String::from_utf8_lossy(&list.stdout).into_owned();
    assert!(list_text.contains("siem") && list_text.contains("audit:read") && list_text.contains("active"));
    assert!(!list_text.contains(&token));
    let r = api(&mut app, "GET", "/api/v1/audit", Some(&token), None).await;
    assert_eq!(r.status, StatusCode::OK);
    let bad = cli(
        &app,
        &["admin", "token", "create", "--name", "x", "--scope", "root"],
    );
    assert_eq!(bad.status.code(), Some(2));
    assert!(cli(&app, &["admin", "token", "revoke", "siem"]).status.success());
    assert!(String::from_utf8_lossy(&cli(&app, &["admin", "token", "list"]).stdout).contains("revoked"));
    assert_eq!(
        cli(&app, &["admin", "token", "revoke", "nope"]).status.code(),
        Some(2)
    );

    // A device and its approval issued through the UI: everything checks out.
    app.login_for_issue(&idp, "alice").await;
    assert_eq!(app.issue("phone", "ios").await.status, StatusCode::SEE_OTHER);
    let ok = cli(&app, &["audit", "verify"]);
    let ok_text = String::from_utf8_lossy(&ok.stdout).into_owned();
    assert!(ok.status.success(), "{ok_text}");
    assert!(ok_text.contains("audit chain: OK"), "{ok_text}");

    let export = cli(&app, &["audit", "export", "--since", "0"]);
    let lines: Vec<Value> = String::from_utf8_lossy(&export.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(lines.iter().any(|l| l["action"] == "device.issue"));
    assert!(
        lines
            .windows(2)
            .all(|w| w[0]["seq"].as_i64() < w[1]["seq"].as_i64())
    );

    // An approval written straight into the database has no approval.create row.
    let seed = seeder(&app);
    let device = latest_device(&pool).await;
    let forged = seed.approval(device, 9 * HOUR_MS, Some("vg:staff")).await;
    sqlx::query("UPDATE approvals SET created_at = ?2 WHERE id = ?1")
        .bind(forged)
        .bind(now_ms())
        .execute(&pool)
        .await
        .unwrap();
    let out = cli(&app, &["audit", "verify"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(
        text.contains(&format!("approval without approval.create audit row: {forged}")),
        "{text}"
    );
    sqlx::query("DELETE FROM approvals WHERE id = ?1")
        .bind(forged)
        .execute(&pool)
        .await
        .unwrap();
    assert!(cli(&app, &["audit", "verify"]).status.success());

    // A rewritten row breaks the chain; the first bad seq is named.
    let seq: i64 = sqlx::query_scalar("SELECT seq FROM audit_log WHERE action = 'device.issue'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TRIGGER audit_log_no_update")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE audit_log SET ip = '192.0.2.99' WHERE seq = ?1")
        .bind(seq)
        .execute(&pool)
        .await
        .unwrap();
    let out = cli(&app, &["audit", "verify"]);
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains(&format!("seq {seq}")), "{text}");
    assert!(text.contains("BROKEN"), "{text}");
}

// --- notifications ----------------------------------------------------------------------

fn notify_toml(smtp: &smtp::FakeSmtp, starttls: bool, hook: Option<&hook::Hook>) -> String {
    let mut s = format!(
        r#"[notify]
notify_user_on = ["device_issued", "device_revoked", "credential_expiring", "pending_admin"]
notify_admin_on = ["pending_admin", "flag_raised", "dae_failed"]
admin_emails = ["vpn-admin@example.com"]
ca_file = "{ca}"

[notify.smtp]
host = "localhost"
port = {port}
starttls = {starttls}
from = "ikepass@example.com"
username = "ikepass"
password_env = "IKEPASS_SMTP_PASSWORD"
timeout_secs = 5
"#,
        ca = smtp.ca_file.display(),
        port = smtp.port,
    );
    if let Some(h) = hook {
        write!(
            s,
            "\n[[notify.webhook]]\nurl = \"{}\"\nsecret_env = \"IKEPASS_WEBHOOK_SECRET\"\nevents = [\"device_issued\", \"device_revoked\"]\n",
            h.url
        )
        .unwrap();
    }
    s
}

fn notify_env() -> Vec<(String, String)> {
    vec![
        ("IKEPASS_SMTP_PASSWORD".into(), SMTP_PASSWORD.into()),
        ("IKEPASS_WEBHOOK_SECRET".into(), WEBHOOK_SECRET.into()),
    ]
}

/// Quoted-printable / base64 bodies decoded enough to search them.
fn mail_text(data: &str) -> String {
    let (head, body) = data.split_once("\r\n\r\n").unwrap_or((data, ""));
    if head
        .to_ascii_lowercase()
        .contains("content-transfer-encoding: base64")
    {
        let joined: String = body.lines().collect();
        return format!(
            "{head}\n\n{}",
            String::from_utf8_lossy(&base64::engine::general_purpose::STANDARD.decode(joined).unwrap())
        );
    }
    // Quoted-printable: soft breaks and =XX.
    let s = body.replace("=\r\n", "");
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let hex = bytes.get(i + 1..i + 3).and_then(|h| std::str::from_utf8(h).ok());
        if bytes[i] == b'='
            && let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(b);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    format!("{head}\n\n{}", String::from_utf8_lossy(&out))
}

/// Email over STARTTLS (and SMTPS) with AUTH, in the user's language, with the review link
/// and without the secret; signed webhooks; the outbox rows end as sent.
#[tokio::test]
async fn emails_and_webhooks_are_delivered() {
    for (mode, starttls) in [(smtp::Mode::StartTls, true), (smtp::Mode::Implicit, false)] {
        let server = smtp::FakeSmtp::start(mode, Some(("ikepass", SMTP_PASSWORD))).await;
        let hook = hook::Hook::start(Some((&server.ca_file, &server.key_file))).await;
        let idp = MockIdp::start().await;
        let opts = Options {
            notify: notify_toml(&server, starttls, Some(&hook)),
            env: notify_env(),
            ..Options::default()
        };
        let mut app = App::start(&idp, opts).await;
        let pool = app.state.pool.clone();
        // Signs in with a Japanese browser: notifications follow that language.
        let r = app.get("/login?purpose=issue").await;
        let cb = idp.authorize(&r.location(), "alice", |_, _| {});
        let mut req = Request::get(cb).body(Body::empty()).unwrap();
        req.headers_mut()
            .insert(header::ACCEPT_LANGUAGE, "ja".parse().unwrap());
        assert_eq!(app.send(req).await.status, StatusCode::SEE_OTHER);
        let locale: Option<String> =
            sqlx::query_scalar("SELECT locale FROM users WHERE login_base = 'alice'")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(locale.as_deref(), Some("ja"));
        let pickup = app.issue("電話", "ios").await;
        assert_eq!(pickup.status, StatusCode::SEE_OTHER);
        let page = app.get(&pickup.location()).await;
        let device = latest_device(&pool).await;

        let pass = app.state.notifier.process_due(&pool, now_ms()).await.unwrap();
        assert_eq!(
            pass,
            notify::Pass {
                sent: 2,
                retried: 0,
                dropped: 0
            },
            "{mode:?}"
        );
        let mails = server.received();
        assert_eq!(mails.len(), 1);
        let m = &mails[0];
        assert!(m.tls, "{mode:?}: delivered over TLS");
        assert_eq!(m.auth.as_deref(), Some(&*format!("ikepass:{SMTP_PASSWORD}")));
        assert_eq!(m.rcpt, ["<alice@example.com>"]);
        let text = mail_text(&m.data);
        assert!(text.contains(&format!("/devices/{device}/review")), "{text}");
        assert!(
            text.contains("あなたのアカウントに VPN の端末が追加されました"),
            "{text}"
        );
        assert!(
            text.to_ascii_lowercase()
                .contains("subject: [example vpn] =?utf-8?b?"),
            "{text}"
        );
        let secret_value: String = sqlx::query_scalar("SELECT login_name FROM devices WHERE id = ?1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert!(text.contains(&secret_value));

        let hits = hook.hits();
        assert_eq!(hits.len(), 1);
        let h = &hits[0];
        let id = h.headers["webhook-id"].to_str().unwrap();
        let ts: i64 = h.headers["webhook-timestamp"].to_str().unwrap().parse().unwrap();
        assert!((ts - now_ms() / 1000).abs() < 30);
        let key = notify::webhook::key_from_secret(WEBHOOK_SECRET).unwrap();
        assert_eq!(
            h.headers["webhook-signature"].to_str().unwrap(),
            notify::webhook::sign(&key, id, ts, &h.body)
        );
        assert_eq!(h.headers["content-type"], "application/json");
        let body: Value = serde_json::from_slice(&h.body).unwrap();
        assert_eq!(body["type"], "device_issued");
        assert_eq!(body["data"]["device_id"], device.to_string());

        // Nothing secret anywhere in the delivered texts.
        let pickup_secret = page.text();
        let shown = pickup_secret
            .split("<code class=\"secret\">")
            .nth(1)
            .and_then(|s| s.split('<').next())
            .unwrap()
            .to_owned();
        assert_eq!(shown.len(), 29, "{shown}");
        assert!(!m.data.contains(&shown) && !text.contains(&shown));
        assert!(!String::from_utf8_lossy(&h.body).contains(&shown));
        assert!(!m.data.contains(SMTP_PASSWORD));

        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM outbox WHERE sent_at IS NULL")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(left, 0);
        // A second pass has nothing to do.
        let pass = app.state.notifier.process_due(&pool, now_ms()).await.unwrap();
        assert_eq!(pass, notify::Pass::default());
    }
}

/// Failures retry with exponential backoff for 24 hours, then the row is given up with an
/// audit row; permanent failures give up at once.
#[tokio::test]
async fn failed_deliveries_back_off_then_give_up() {
    let server = smtp::FakeSmtp::start(smtp::Mode::StartTls, Some(("ikepass", SMTP_PASSWORD))).await;
    let hook = hook::Hook::start(Some((&server.ca_file, &server.key_file))).await;
    hook.set_status(500);
    server.set_fail(smtp::Fail::Transient);
    let idp = MockIdp::start().await;
    let opts = Options {
        notify: notify_toml(&server, true, Some(&hook)),
        env: notify_env(),
        ..Options::default()
    };
    let mut app = App::start(&idp, opts).await;
    let pool = app.state.pool.clone();
    app.login_for_issue(&idp, "alice").await;
    assert_eq!(app.issue("phone", "ios").await.status, StatusCode::SEE_OTHER);
    let created: i64 = sqlx::query_scalar("SELECT MIN(created_at) FROM outbox")
        .fetch_one(&pool)
        .await
        .unwrap();

    // Walk the schedule: at each due time both rows fail and move to the next slot.
    let expected = notify::schedule(24 * 3_600_000);
    let mut seen = Vec::new();
    let mut now = created;
    loop {
        let pass = app.state.notifier.process_due(&pool, now).await.unwrap();
        if pass == notify::Pass::default() {
            break;
        }
        seen.push(now - created);
        let next: Option<i64> = sqlx::query_scalar(
            "SELECT MIN(next_attempt_at) FROM outbox WHERE sent_at IS NULL AND dead_at IS NULL",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        match next {
            Some(n) => now = n,
            None => break,
        }
    }
    // Both rows were queued in the same millisecond or within a few; compare the gaps.
    assert_eq!(seen.len(), expected.len(), "{seen:?}");
    for (s, e) in seen.iter().zip(&expected) {
        assert!((s - e).abs() < 1_000, "{seen:?} vs {expected:?}");
    }
    let rows: Vec<(String, i64, Option<i64>, Option<String>)> =
        sqlx::query_as("SELECT channel, attempts, dead_at, last_error FROM outbox ORDER BY channel")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 2);
    for (channel, attempts, dead, err) in &rows {
        assert_eq!(*attempts as usize, expected.len(), "{channel}");
        assert!(dead.is_some(), "{channel}");
        assert!(err.as_deref().is_some_and(|e| !e.is_empty()), "{channel}");
    }
    assert_eq!(rows[1].3.as_deref(), Some("http_500"));
    let gave_up = audit(&pool, "notify.give_up").await;
    assert_eq!(gave_up.len(), 2);
    let hook_row = gave_up
        .iter()
        .find(|(_, _, d)| d["channel"] == "webhook")
        .unwrap();
    // The webhook URL (which may carry a token) is reduced to its host.
    assert_eq!(hook_row.2["recipient"], "localhost");
    assert!(!hook_row.2.to_string().contains("secretpath"));
    assert_eq!(hook.hits().len(), expected.len());

    // Permanent: 550 to the recipient gives up on the first attempt.
    server.set_fail(smtp::Fail::Permanent);
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let uid: Uuid = sqlx::query_scalar("SELECT id FROM users")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let user = ikepass::users::get(&mut tx, uid).await.unwrap().unwrap();
    ikepass::outbox::enqueue(
        &mut tx,
        &app.state.config,
        ikepass::config::NotifyEvent::DeviceRevoked,
        (&user).into(),
        &json!({"event": "device_revoked", "login_name": "x"}),
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    let pass = app.state.notifier.process_due(&pool, now_ms()).await.unwrap();
    assert_eq!(pass.dropped, 1, "{pass:?}");
    let gave_up = audit(&pool, "notify.give_up").await;
    assert_eq!(gave_up.last().unwrap().2["permanent"], true);
    // The webhook row of that event: the endpoint still answers 500, retried.
    assert_eq!(pass.retried, 1);

    let metrics = app.state.metrics.render();
    let dropped = metrics
        .lines()
        .find(|l| l.starts_with("ikepass_notify_dropped_total{channel=\"email\"}"))
        .unwrap();
    assert!(!dropped.ends_with(" 0"), "{dropped}");
}

fn reminder_options() -> Options {
    Options {
        notify: DEFAULT_NOTIFY.replace(
            "notify_user_on = [\"device_issued\", \"device_revoked\"]",
            "notify_user_on = [\"credential_expiring\"]",
        ),
        ..Options::default()
    }
}

/// Credentials expiring in 14 and 3 days: one reminder each, in order, not for devices that
/// a rotation replaces or whose credential was shorter than the threshold.
#[tokio::test]
async fn expiry_reminders_once_each() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, reminder_options()).await;
    let pool = app.state.pool.clone();
    let seed = seeder(&app);
    // `seed.device` creates the row an hour ago with a 180-day credential.
    let d = seed.ready("dave", "d4v3", "dave-secret").await;
    let short = seed
        .device(seed::DeviceSpec {
            expires_in_ms: 2 * DAY_MS,
            ..seed::DeviceSpec::active("dave", "s5rt", "short-secret")
        })
        .await;
    let replaced = seed.ready("dave", "r3pl", "old-secret").await;
    let mut new = seed::DeviceSpec::active("dave", "n3ww", "new-secret");
    new.replaces = Some(replaced.device_id);
    let new = seed.device(new).await;

    let reminders = || async {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT json_extract(payload, '$.device_id'), CAST(json_extract(payload, '$.days') AS TEXT) FROM outbox \
             WHERE event = 'credential_expiring' ORDER BY created_at",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        rows
    };
    let cfg = app.state.config.clone();
    // Far from expiry: nothing (the 2-day credential was never longer than 3 days... it was
    // issued 1 hour ago with 2 days, shorter than both thresholds).
    scheduler::run_once(&pool, &cfg, now_ms()).await.unwrap();
    assert!(reminders().await.is_empty());
    // 13 days before the 180-day credential ends.
    let t14 = now_ms() + 167 * DAY_MS;
    let r = scheduler::run_once(&pool, &cfg, t14).await.unwrap();
    assert_eq!(r.reminders_queued, 2, "{r:?}");
    scheduler::run_once(&pool, &cfg, t14 + HOUR_MS).await.unwrap();
    let mut got = reminders().await;
    got.sort();
    let mut want = vec![
        (d.device_id.to_string(), "14".to_owned()),
        (new.device_id.to_string(), "14".to_owned()),
    ];
    want.sort();
    assert_eq!(got, want);
    // 2 days before.
    let t3 = now_ms() + 178 * DAY_MS;
    scheduler::run_once(&pool, &cfg, t3).await.unwrap();
    scheduler::run_once(&pool, &cfg, t3 + HOUR_MS).await.unwrap();
    let got = reminders().await;
    assert_eq!(got.len(), 4, "{got:?}");
    assert!(got[2..].iter().all(|(_, days)| days == "3"), "{got:?}");
    assert!(
        !got.iter()
            .any(|(id, _)| *id == short.device_id.to_string() || *id == replaced.device_id.to_string())
    );
}

/// A device first seen 2 days before expiry gets only the 3-day reminder.
#[tokio::test]
async fn missed_14_day_window_sends_only_the_3_day_reminder() {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, reminder_options()).await;
    let pool = app.state.pool.clone();
    let d = seeder(&app).ready("erin", "e4r1", "erin-secret").await;
    let cfg = app.state.config.clone();
    let r = scheduler::run_once(&pool, &cfg, now_ms() + 178 * DAY_MS)
        .await
        .unwrap();
    assert_eq!(r.reminders_queued, 1);
    let days: Vec<String> = sqlx::query_scalar(
        "SELECT CAST(json_extract(payload, '$.days') AS TEXT) FROM outbox WHERE event = 'credential_expiring'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(days, ["3"]);
    let (r14, r3): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT remind14_at, remind3_at FROM devices WHERE id = ?1")
            .bind(d.device_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(r14.is_some() && r3.is_some());
}

// --- GeoIP ------------------------------------------------------------------------------

async fn internal(app: &App, path: &str, body: Value) -> StatusCode {
    let router = ikepass::http::internal_router(app.state.clone());
    let auth = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("freeradius:{RADIUS_TOKEN}"))
    );
    let req = Request::post(path)
        .header("content-type", "application/json")
        .header("authorization", auth)
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            1812,
        ))))
        .body(Body::from(body.to_string()))
        .unwrap();
    router.oneshot(req).await.unwrap().status()
}

fn acct(login: &str, session: &str, station: &str) -> Value {
    let a = |t: &str, v: Value| json!({ "type": t, "value": [v] });
    json!({
        "User-Name": a("string", json!(login)),
        "NAS-Identifier": a("string", json!("gw1")),
        "Acct-Status-Type": a("integer", json!("Start")),
        "Acct-Session-Id": a("string", json!(session)),
        "Calling-Station-Id": a("string", json!(station)),
    })
}

/// The approval records the browser's country / ASN from the MMDB file; a connection from
/// another country raises a flag (audit, metric, admin notification), the same country does not.
#[tokio::test]
async fn mmdb_geo_flags_country_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geo.mmdb");
    std::fs::write(&path, mmdb::sample()).unwrap();
    let idp = MockIdp::start().await;
    let opts = Options {
        notify: format!(
            "[notify]\nnotify_admin_on = [\"flag_raised\"]\nadmin_emails = [\"vpn-admin@example.com\"]\n\n[notify.smtp]\nhost = \"smtp.example.com\"\nfrom = \"ikepass@example.com\"\n\n[geo]\nenabled = true\ncountry_mmdb = \"{p}\"\nasn_mmdb = \"{p}\"\n",
            p = path.display()
        ),
        ..Options::default()
    };
    let mut app = App::start(&idp, opts).await;
    let pool = app.state.pool.clone();
    // The browser is 203.0.113.10: JP / AS64502 in the sample database.
    app.login_for_issue(&idp, "alice").await;
    assert_eq!(app.issue("phone", "android").await.status, StatusCode::SEE_OTHER);
    let device = latest_device(&pool).await;
    let (country, asn): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT country, asn FROM approvals WHERE device_id = ?1")
            .bind(device)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (country.as_deref(), asn.as_deref()),
        (Some("JP"), Some("AS64502"))
    );
    let issue = audit(&pool, "device.issue").await;
    assert_eq!(issue[0].2["country"], "JP");
    let login: String = sqlx::query_scalar("SELECT login_name FROM devices WHERE id = ?1")
        .bind(device)
        .fetch_one(&pool)
        .await
        .unwrap();

    let before = app.state.metrics.render();
    let count = |m: &str| -> f64 {
        m.lines()
            .find(|l| l.starts_with("ikepass_flags_total{kind=\"country_change\"}"))
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0)
    };
    // Same ASN range (JP / AS64502): no flag. 192.0.2.x is JP but AS64500: asn_change only.
    assert_eq!(
        internal(
            &app,
            "/internal/v1/radius/accounting",
            acct(&login, "a-1", "203.0.113.77")
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert!(audit(&pool, "flag.raise").await.is_empty());
    assert_eq!(
        internal(
            &app,
            "/internal/v1/radius/accounting",
            acct(&login, "a-2", "192.0.2.8[4500]")
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        internal(
            &app,
            "/internal/v1/radius/accounting",
            acct(&login, "a-3", "198.51.100.23")
        )
        .await,
        StatusCode::NO_CONTENT
    );
    let flags = audit(&pool, "flag.raise").await;
    assert_eq!(flags.len(), 2);
    assert_eq!(flags[0].2["kinds"], json!(["asn_change"]));
    assert_eq!(flags[1].2["kinds"], json!(["country_change", "asn_change"]));
    let after = app.state.metrics.render();
    assert!(count(&after) >= count(&before) + 1.0);
    let notes: Vec<String> = sqlx::query_scalar("SELECT recipient FROM outbox WHERE event = 'flag_raised'")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(notes, ["vpn-admin@example.com", "vpn-admin@example.com"]);
    // The admin email names the address and links to the admin list.
    let payload: String =
        sqlx::query_scalar("SELECT payload FROM outbox WHERE event = 'flag_raised' LIMIT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let (_, body) = notify::render::email(
        &app.state.config,
        ikepass::config::Locale::En,
        "flag_raised",
        &serde_json::from_str(&payload).unwrap(),
    );
    assert!(body.contains("/admin/devices?q="), "{body}");

    // SIGHUP rereads the database; a broken file keeps the previous one.
    std::fs::write(&path, b"not a database").unwrap();
    ikepass::server::reload(&app.state, &ikepass::server::TlsReloader::default()).await;
    let reload = audit(&pool, "system.reload").await;
    assert_eq!(reload.last().unwrap().2["errors"].as_array().unwrap().len(), 1);
    assert_eq!(
        internal(
            &app,
            "/internal/v1/radius/accounting",
            acct(&login, "a-4", "198.51.100.24")
        )
        .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(audit(&pool, "flag.raise").await.len(), 3);
}

// --- audit export and metrics -----------------------------------------------------------

struct VecSink(Vec<String>, bool);

impl ikepass::audit_export::Sink for VecSink {
    fn write_line(&mut self, line: &str) -> std::io::Result<()> {
        if self.1 {
            return Err(std::io::Error::other("down"));
        }
        self.0.push(line.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn audit_rows_are_exported_once_in_order() {
    let idp = MockIdp::start().await;
    let mut app = App::start(&idp, Options::default()).await;
    let pool = app.state.pool.clone();
    app.login(&idp, "alice").await;
    let mut sink = VecSink(Vec::new(), false);
    // The first pass only sets the cursor at the newest row.
    let e = ikepass::audit_export::export_pending(&pool, &mut sink)
        .await
        .unwrap();
    assert_eq!(e.written, 0);
    app.login(&idp, "bob").await;
    app.login(&idp, "carol").await;
    let e = ikepass::audit_export::export_pending(&pool, &mut sink)
        .await
        .unwrap();
    assert_eq!(e.written, 2);
    let rows: Vec<Value> = sink.0.iter().map(|l| serde_json::from_str(l).unwrap()).collect();
    assert_eq!(rows[0]["action"], "login");
    assert!(rows[0]["seq"].as_i64() < rows[1]["seq"].as_i64());
    assert!(rows[0]["ts"].as_str().unwrap().ends_with('Z'));
    // A failing sink keeps the cursor; the rows come later.
    app.login(&idp, "dave").await;
    let mut down = VecSink(Vec::new(), true);
    assert!(
        ikepass::audit_export::export_pending(&pool, &mut down)
            .await
            .unwrap()
            .failed
    );
    let e = ikepass::audit_export::export_pending(&pool, &mut sink)
        .await
        .unwrap();
    assert_eq!(e.written, 1);
    assert_eq!(sink.0.len(), 3);

    // The syslog sink writes the BSD format to a Unix datagram socket.
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("log");
        let server = std::os::unix::net::UnixDatagram::bind(&sock).unwrap();
        let mut s =
            ikepass::audit_export::Syslog::connect(&sock, ikepass::config::SyslogFacility::Local0).unwrap();
        app.login(&idp, "erin").await;
        ikepass::audit_export::export_pending(&pool, &mut s)
            .await
            .unwrap();
        let mut buf = [0u8; 4096];
        let n = server.recv(&mut buf).unwrap();
        let msg = String::from_utf8_lossy(&buf[..n]);
        assert!(msg.starts_with("<134>"), "{msg}");
        assert!(
            msg.contains("ikepass[") && msg.contains("\"action\":\"login\""),
            "{msg}"
        );
    }
}

/// Every metric of design §8.1 (and the added ones) is exposed, and no label value is a
/// login name, user or IP address.
#[tokio::test]
async fn metrics_are_complete_and_anonymous() {
    let idp = MockIdp::start().await;
    let mut app = App::start(&idp, Options::default()).await;
    app.login_for_issue(&idp, "alice").await;
    assert_eq!(app.issue("phone", "ios").await.status, StatusCode::SEE_OTHER);
    let pool = app.state.pool.clone();
    let login: String = sqlx::query_scalar("SELECT login_name FROM devices LIMIT 1")
        .fetch_one(&pool)
        .await
        .unwrap();
    let _ = internal(
        &app,
        "/internal/v1/radius/accounting",
        acct(&login, "m-1", "198.51.100.23"),
    )
    .await;
    scheduler::run_once(&pool, &app.state.config, now_ms())
        .await
        .unwrap();
    let router = ikepass::http::metrics_router(app.state.clone());
    let resp = router
        .oneshot(
            Request::get("/metrics")
                .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
                    [127, 0, 0, 1],
                    9,
                ))))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        axum::body::to_bytes(resp.into_body(), 1 << 22)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    for name in ikepass::telemetry::names::ALL {
        assert!(
            text.lines().any(|l| l.starts_with(name) && !l.starts_with('#')),
            "{name} missing"
        );
    }
    for needle in [
        "devices{status=\"active\"}",
        "sessions_active{nas=\"gw1\"}",
        "approvals_active",
    ] {
        assert!(text.contains(needle), "{needle}");
    }
    let ip = |s: &str| {
        s.split('.').count() == 4 && s.split('.').all(|p| p.parse::<u8>().is_ok()) || s.contains("::")
    };
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some(labels) = line
            .split_once('{')
            .and_then(|(_, r)| r.split_once('}'))
            .map(|(l, _)| l)
        else {
            continue;
        };
        for kv in labels.split("\",") {
            let v = kv.split_once("=\"").map_or("", |(_, v)| v.trim_end_matches('"'));
            assert!(!v.contains('@') && !v.contains("alice"), "{line}");
            assert!(!ip(v), "{line}");
        }
    }
}

/// A Disconnect-Request that fails reaches the administrators (design §8.6).
#[tokio::test]
async fn dae_failure_notifies_admins() {
    let idp = MockIdp::start().await;
    let opts = Options {
        notify: "[notify]\nnotify_user_on = []\nnotify_admin_on = [\"dae_failed\"]\nadmin_emails = [\"vpn-admin@example.com\"]\n\n[notify.smtp]\nhost = \"smtp.example.com\"\nfrom = \"ikepass@example.com\"\n".into(),
        ..Options::default()
    };
    let app = App::start(&idp, opts).await;
    let pool = app.state.pool.clone();
    let d = seeder(&app).ready("fred", "f4ed", "fred-secret").await;
    let session = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO sessions (id, device_id, nas_id, acct_session_id, started_at) VALUES (?1, ?2, 'gw9', 'acct-9', ?3)",
    )
    .bind(session)
    .bind(d.device_id)
    .bind(now_ms())
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    ikepass::dae::enqueue_session(&mut tx, session, ikepass::dae::Cause::AdminDisconnect)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    // gw9 is not configured: the request fails at once.
    ikepass::dae::process_due(&app.state.dae, &pool, &app.state.config)
        .await
        .unwrap();
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT recipient, payload FROM outbox WHERE event = 'dae_failed'")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, "vpn-admin@example.com");
    let p: Value = serde_json::from_str(&rows[0].1).unwrap();
    assert_eq!(p["result"], "error");
    assert_eq!(p["reason"], "admin_disconnect");
    let (subject, body) =
        notify::render::email(&app.state.config, ikepass::config::Locale::En, "dae_failed", &p);
    assert!(
        subject.contains(&d.login) && body.contains("gw9"),
        "{subject}\n{body}"
    );
}
