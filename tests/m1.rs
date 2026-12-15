/*
 * chrono-ikepass
 * m1.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M1: OIDC sign-in, sessions, CSRF, rate limits, device issuance, pickup and profiles,
//! against an in-process mock `IdP`.

mod common;

use std::sync::atomic::Ordering;

use axum::http::StatusCode;
use common::{App, MockIdp, Options, Sign, html_code, now_secs, problem_code, reauth_link};
use ikepass::crypto::Sealed;
use ikepass::domain::nthash::NtHash;
use ikepass::domain::secret::DeviceSecret;
use serde_json::json;
use uuid::Uuid;

async fn setup() -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    (idp, app)
}

fn secret_from_page(html: &str) -> String {
    let marker = "<code class=\"secret\">";
    let start = html.find(marker).expect("secret on page") + marker.len();
    let end = html[start..].find('<').unwrap();
    html[start..start + end].to_owned()
}

#[tokio::test]
async fn readyz_reports_oidc() {
    let (_idp, mut app) = setup().await;
    let r = app.get("/readyz").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["checks"]["oidc"], "ok");

    // An unreachable IdP at startup makes the service not ready (design §8.2).
    let idp = MockIdp::start().await;
    let mut down = App::start(
        &idp,
        Options {
            issuer_override: Some("https://localhost:1/realms/test".into()),
            ..Options::default()
        },
    )
    .await;
    let r = down.get("/readyz").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["checks"]["oidc"], "fail");
    assert!(!down.state.readiness.is_ready());
    let r = down.get("/login").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(html_code(&r), "E_UNAVAILABLE");
}

#[tokio::test]
async fn happy_path_login_issue_pickup_and_profile() {
    let (idp, mut app) = setup().await;

    // Landing page offers sign-in; /devices without a session goes to /login.
    let r = app.get("/").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("href=\"/login\""));
    let r = app.get("/devices").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login?next=%2Fdevices");

    // Plain login: no prompt=login.
    let r = app.get("/login").await;
    let loc = r.location();
    assert!(!loc.contains("prompt=login"), "{loc}");
    let flow_cookie = app.cookie("__Host-ikepass-flow").cloned().unwrap();
    assert!(
        r.headers["set-cookie"]
            .to_str()
            .unwrap()
            .contains("Secure; HttpOnly; SameSite=Lax")
    );
    let cb = idp.authorize(&loc, "alice", |_, _| {});
    assert!(cb.contains(&flow_cookie));
    let r = app.get(&cb).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.location(), "/devices");
    assert!(app.cookie("__Host-ikepass-session").is_some());
    assert!(app.cookie("__Host-ikepass-flow").is_none(), "flow cookie cleared");
    // The code is single use: replaying the callback fails.
    let r = app.get(&cb).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    let r = app.get("/").await;
    assert_eq!(r.location(), "/devices");
    let r = app.get("/devices").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("Add a device"));

    // Groups -> Class (first matching rule) and user provisioning.
    let (base, class, email): (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT login_base, vpn_class, email FROM users WHERE sub = 'alice'")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(base, "alice");
    assert_eq!(class.as_deref(), Some("vg:staff"));
    assert_eq!(email.as_deref(), Some("alice@example.com"));

    // Issuance needs a step-up with prompt=login.
    let r = app.get("/devices/new").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login?purpose=issue&next=/devices/new");
    let r = app.get(&r.location()).await;
    assert!(r.location().contains("prompt=login"), "{}", r.location());
    let cb = idp.authorize(&r.location(), "alice", |_, _| {});
    let r = app.get(&cb).await;
    assert_eq!(r.location(), "/devices/new");

    let r = app.issue("Alice's iPhone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let pickup = r.location();
    assert!(pickup.starts_with("/p/") && pickup.len() == 3 + 43, "{pickup}");

    // Pickup page: secret shown once, no-store.
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers["cache-control"], "no-store");
    let html = r.text();
    let secret = secret_from_page(&html);
    assert!(DeviceSecret::is_well_formed(&secret), "{secret}");
    assert!(html.contains("alice+"));
    assert!(html.contains(&format!("{pickup}/profile.mobileconfig")));
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::GONE);
    assert_eq!(html_code(&r), "E_TOKEN_USED");
    assert!(!r.text().contains(&secret));

    // Profile: once, with the same secret.
    let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers["content-type"], "application/x-apple-aspen-config");
    let disp = r.headers["content-disposition"].to_str().unwrap();
    assert!(disp.starts_with("attachment; filename=\"ikepass-alice-") && disp.ends_with(".mobileconfig\""));
    assert_eq!(r.headers["cache-control"], "no-store");
    let plist = plist::Value::from_reader_xml(r.body.as_slice()).unwrap();
    let vpn = &plist.as_dictionary().unwrap()["PayloadContent"]
        .as_array()
        .unwrap()[0];
    let ike = vpn.as_dictionary().unwrap()["IKEv2"].as_dictionary().unwrap();
    assert_eq!(ike["AuthPassword"].as_string(), Some(secret.as_str()));
    let login_name = ike["AuthName"].as_string().unwrap().to_owned();
    let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_eq!(r.status, StatusCode::GONE);
    assert_eq!(html_code(&r), "E_TOKEN_USED");

    // The stored NT hash matches the secret; no plaintext is left.
    let (id, ct, nonce, key_id, status): (Uuid, Vec<u8>, Vec<u8>, String, String) = sqlx::query_as(
        "SELECT id, nt_hash_ct, nt_hash_nonce, key_id, status FROM devices WHERE login_name = ?1",
    )
    .bind(&login_name)
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert_eq!(status, "active");
    let nt = app
        .state
        .keyring
        .open(
            id,
            &login_name,
            &Sealed {
                ciphertext: ct,
                nonce: nonce.try_into().unwrap(),
                key_id,
            },
        )
        .unwrap();
    assert_eq!(nt.as_slice(), NtHash::from_password(&secret).as_bytes());
    let payloads: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM download_tokens WHERE payload_ct IS NOT NULL")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(payloads, 0);

    // Approval (issue_grants_approval), Class recorded, outbox queued without the secret.
    let (class, amr): (String, String) =
        sqlx::query_as("SELECT vpn_class, amr FROM approvals WHERE device_id = ?1")
            .bind(id)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(class, "vg:staff");
    assert_eq!(amr, r#"["pwd","otp"]"#);
    let outbox: Vec<(String, String, String)> =
        sqlx::query_as("SELECT event, recipient, payload FROM outbox ORDER BY created_at")
            .fetch_all(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].0, "device_issued");
    assert_eq!(outbox[0].1, "alice@example.com");
    assert!(!outbox[0].2.contains(&secret));

    let actions = app.audit_actions().await;
    for want in ["login", "device.issue", "approval.create", "device.download"] {
        assert!(
            actions.iter().any(|(a, r)| a == want && r == "ok"),
            "{want}: {actions:?}"
        );
    }
    let details: Vec<String> = sqlx::query_scalar("SELECT details FROM audit_log")
        .fetch_all(&app.state.pool)
        .await
        .unwrap();
    assert!(details.iter().all(|d| !d.contains(&secret)));
    assert!(ikepass::audit::verify(&app.state.pool).await.unwrap() >= 5);

    // The device list shows it.
    let r = app.get("/devices").await;
    assert!(r.text().contains("Alice&#x27;s iPhone") || r.text().contains("Alice&#39;s iPhone"));

    // Logout needs CSRF and ends the session.
    let csrf = r.input("csrf");
    let r = app.post("/logout", &[("csrf", "wrong")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = app.post("/logout", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(app.cookie("__Host-ikepass-session").is_none());
    let r = app.get("/devices").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn callback_rejects_bad_state() {
    let (idp, mut app) = setup().await;
    let r = app.get("/login").await;
    let cb = idp.authorize(&r.location(), "alice", |_, _| {});
    let tampered = cb.replace("state=", "state=x");
    let r = app.get(&tampered).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(html_code(&r), "E_CSRF");
    // Without the flow cookie (another browser) the right state does not sign in: that browser
    // is sent to start its own sign-in, and the code is dropped.
    let mut other = app.new_browser();
    let r = other.get(&cb).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/login?next=%2Fdevices&restart=1");
    assert!(other.cookie("__Host-ikepass-session").is_none());
    // The flow is used up: the browser that started it cannot finish with it either.
    let r = app.get(&cb).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // The token endpoint was never called.
    assert_eq!(idp.token_hits.load(Ordering::SeqCst), 0);
    let actions = app.audit_actions().await;
    assert!(actions.iter().all(|(a, r)| a == "login" && r == "fail"));
}

/// An older sign-in tab resumed after another tab replaced the flow cookie (seen on an iPhone):
/// the sign-in restarts once with the same purpose instead of a 403, and never twice.
#[tokio::test]
async fn stale_sign_in_tab_restarts_once() {
    let (idp, mut app) = setup().await;
    let old_tab = app.get("/login?purpose=issue&next=/devices/new").await.location();
    let _new_tab = app.get("/login?purpose=issue&next=/devices/new").await.location();
    let cb = idp.authorize(&old_tab, "alice", |_, _| {});
    let r = app.get(&cb).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(
        r.location(),
        "/login?purpose=issue&next=%2Fdevices%2Fnew&restart=1"
    );
    assert_eq!(r.headers["cache-control"], "no-store");
    assert_eq!(idp.token_hits.load(Ordering::SeqCst), 0);
    // The restarted sign-in still asks the IdP to re-authenticate and finishes normally.
    let r = app.get(&r.location()).await;
    assert!(r.location().contains("prompt=login"), "{}", r.location());
    let r = app.get(&idp.authorize(&r.location(), "alice", |_, _| {})).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert_eq!(r.location(), "/devices/new");
    assert_eq!(app.get("/devices/new").await.status, StatusCode::OK);
    let (details,): (String,) = sqlx::query_as(
        "SELECT details FROM audit_log WHERE action = 'login' AND result = 'fail' ORDER BY seq LIMIT 1",
    )
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert!(
        details.contains("state_mismatch") && details.contains("\"restarted\":true"),
        "{details}"
    );

    // A restarted sign-in that loses its flow cookie again gets the error page (no loop).
    let mut b = app.new_browser();
    let loc = b.get("/login?purpose=issue&restart=1").await.location();
    let cb = idp.authorize(&loc, "bob", |_, _| {});
    b.clear_cookies();
    let r = b.get(&cb).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(html_code(&r), "E_CSRF");
    assert!(
        r.text().contains("/login?purpose=issue"),
        "the page offers a fresh sign-in"
    );
}

async fn rejected(edit: impl FnOnce(&mut serde_json::Value, &mut Sign)) -> (App, common::Resp) {
    let (idp, mut app) = setup().await;
    let r = app.login_with(&idp, "/login", "alice", edit).await;
    (app, r)
}

#[tokio::test]
async fn callback_rejects_bad_tokens() {
    type Edit = Box<dyn FnOnce(&mut serde_json::Value, &mut Sign)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("bad nonce", Box::new(|c, _| c["nonce"] = json!("other-nonce"))),
        ("wrong aud", Box::new(|c, _| c["aud"] = json!("someone-else"))),
        (
            "wrong iss",
            Box::new(|c, _| c["iss"] = json!("https://evil.example.net")),
        ),
        (
            "expired",
            Box::new(|c, _| {
                c["exp"] = json!(now_secs() - 3600);
                c["iat"] = json!(now_secs() - 7200);
            }),
        ),
        ("alg none", Box::new(|_, s| *s = Sign::None)),
        ("HS256 with client secret", Box::new(|_, s| *s = Sign::Hs256)),
        ("unknown kid", Box::new(|_, s| *s = Sign::Kid("nope".into()))),
    ];
    for (name, edit) in cases {
        let (app, r) = rejected(edit).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{name}: {}", r.text());
        assert_eq!(html_code(&r), "E_AUTH_REQUIRED", "{name}");
        assert!(app.cookie("__Host-ikepass-session").is_none(), "{name}");
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
        assert_eq!(users, 0, "{name}");
        let actions = app.audit_actions().await;
        assert_eq!(actions, vec![("login".into(), "fail".into())], "{name}");
    }
}

#[tokio::test]
async fn unknown_kid_refetches_jwks_once() {
    let (idp, mut app) = setup().await;
    let before = idp.jwks_hits.load(Ordering::SeqCst);
    assert!(before >= 1, "JWKS fetched at startup");
    idp.rotate_key("es-2");
    app.login(&idp, "alice").await;
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), before + 1);
    // The new key is cached now: no further fetch.
    let mut b = app.new_browser();
    b.login(&idp, "bob").await;
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), before + 1);

    // A kid that is nowhere: exactly one refetch, then rejection.
    let mut c = app.new_browser();
    let r = c
        .login_with(&idp, "/login", "carol", |_, s| *s = Sign::Kid("ghost".into()))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), before + 2);

    // Within the cooldown an unknown kid does not trigger a fetch.
    app.state
        .oidc
        .as_ref()
        .unwrap()
        .set_refetch_cooldown(std::time::Duration::from_secs(3600));
    let mut d = app.new_browser();
    let r = d
        .login_with(&idp, "/login", "dave", |_, s| *s = Sign::Kid("ghost".into()))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), before + 2);
}

#[tokio::test]
async fn ml_dsa_65_id_token_logs_in() {
    let (idp, mut app) = setup().await;
    idp.rotate_ml_dsa_key("pq-1");
    app.login(&idp, "alice").await;
    // An ML-DSA-65 header naming the RSA key's kid finds no key.
    let mut b = app.new_browser();
    let r = b
        .login_with(&idp, "/login", "bob", |_, s| *s = Sign::Kid("rsa-1".into()))
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn id_token_algs_pins_the_signature_algorithm() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            oidc_extra: "id_token_algs = [\"ML-DSA-65\"]".into(),
            ..Options::default()
        },
    )
    .await;
    // The mock signs with RS256 until it rotates: refused although the key is in the JWKS.
    let mut b = app.new_browser();
    let r = b.login_with(&idp, "/login", "erin", |_, _| {}).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // The refusal is the algorithm pin, not a bad signature or an unknown key.
    let (details,): (String,) = sqlx::query_as(
        "SELECT details FROM audit_log WHERE action = 'login' AND result = 'fail' ORDER BY seq DESC LIMIT 1",
    )
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert!(
        details.contains("id_token:algorithm \\\"RS256\\\" is not allowed"),
        "{details}"
    );
    idp.rotate_ml_dsa_key("pq-1");
    app.login(&idp, "alice").await;
}

#[tokio::test]
async fn groups_map_to_class() {
    let (idp, mut app) = setup().await;
    let class_of = |sub: &'static str, pool: sqlx::SqlitePool| async move {
        sqlx::query_scalar::<_, Option<String>>("SELECT vpn_class FROM users WHERE sub = ?1")
            .bind(sub)
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    // First rule in config order wins regardless of claim order; admin group sets is_admin.
    let r = app
        .login_with(&idp, "/login", "root", |c, _| {
            c["groups"] = json!(["staff", "vpn-admins"]);
        })
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(
        class_of("root", app.state.pool.clone()).await.as_deref(),
        Some("vg:admin")
    );
    let admin: bool = sqlx::query_scalar("SELECT is_admin FROM web_sessions")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert!(admin);

    let mut b = app.new_browser();
    b.login_with(&idp, "/login", "conny", |c, _| c["groups"] = json!("contractors"))
        .await;
    assert_eq!(
        class_of("conny", app.state.pool.clone()).await.as_deref(),
        Some("vg:contractor")
    );

    // Groups missing from the ID token are read from UserInfo.
    idp.set_userinfo_groups(Some(json!(["staff"])));
    let mut c = app.new_browser();
    c.login_with(&idp, "/login", "uma", |c, _| {
        c.as_object_mut().unwrap().remove("groups");
    })
    .await;
    assert_eq!(
        class_of("uma", app.state.pool.clone()).await.as_deref(),
        Some("vg:staff")
    );
    idp.set_userinfo_groups(None);

    // No match and no default_class: sign-in works, issuance is refused.
    let mut d = app.new_browser();
    d.login_with(&idp, "/login", "nogroup", |c, _| c["groups"] = json!(["other"]))
        .await;
    assert_eq!(class_of("nogroup", app.state.pool.clone()).await, None);
    let r = d.get("/devices").await;
    assert!(r.text().contains("not in a group that may use the VPN"));
    let r = d.get("/devices/new").await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(html_code(&r), "E_NO_VPN_CLASS");

    // With default_class the same user gets it.
    let idp2 = MockIdp::start().await;
    let mut app2 = App::start(
        &idp2,
        Options {
            default_class: "vg:default".into(),
            ..Options::default()
        },
    )
    .await;
    app2.login_with(&idp2, "/login", "nogroup", |c, _| c["groups"] = json!(["other"]))
        .await;
    assert_eq!(
        class_of("nogroup", app2.state.pool.clone()).await.as_deref(),
        Some("vg:default")
    );
}

#[tokio::test]
async fn csrf_is_enforced_on_state_changes() {
    let (idp, mut app) = setup().await;
    let form = app.login_for_issue(&idp, "alice").await;
    let csrf = form.input("csrf");
    let key = form.input("idempotency_key");
    let fields = |c: &'static str| vec![("csrf", c), ("label", "pc"), ("os", "macos")];

    // Missing / wrong token.
    let r = app.post("/devices", &fields("")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(html_code(&r), "E_CSRF");
    let r = app.post("/devices", &fields("forged")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Right token, foreign Origin.
    app.origin = Some("https://evil.example.net".into());
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", &key),
                ("label", "pc"),
                ("os", "macos"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // problem+json on request.
    let r = app.post_json_accept("/devices", &[("csrf", &csrf)]).await;
    assert_eq!(r.headers["content-type"], "application/problem+json");
    assert_eq!(problem_code(&r), "E_CSRF");
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["status"], 403);
    assert_eq!(v["type"], "https://vpn.example.com/errors/csrf");
    // No Origin header (older clients): the token alone is checked.
    app.origin = None;
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", &key),
                ("label", "pc"),
                ("os", "macos"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());

    let devices: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(devices, 1);
    // A CSRF token from another session does not work.
    let mut other = app.new_browser();
    other.origin = Some(common::PUBLIC_URL.into());
    other.login(&idp, "bob").await;
    let r = other.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn login_rate_limit_per_ip() {
    let (_idp, mut app) = setup().await;
    for i in 0..20 {
        let r = app.get("/login").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "request {i}");
    }
    let r = app.get_json("/login").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(problem_code(&r), "E_RATE_LIMITED");
    let retry: u64 = r.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry));
    // Another client address is unaffected.
    let mut other = app.new_browser();
    other.ip = "198.51.100.20:4000".parse().unwrap();
    assert_eq!(other.get("/login").await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn issuance_rate_limit_per_user() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            max_devices: 10,
            ..Options::default()
        },
    )
    .await;
    app.login_for_issue(&idp, "alice").await;
    for i in 0..5 {
        let r = app.issue(&format!("d{i}"), "android").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "issue {i}: {}", r.text());
    }
    let r = app.issue("d5", "android").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.headers.contains_key("retry-after"));
}

#[tokio::test]
async fn session_idle_and_absolute_expiry() {
    let (idp, mut app) = setup().await;
    app.login(&idp, "alice").await;
    assert_eq!(app.get("/devices").await.status, StatusCode::OK);
    let csrf = app.csrf().await;

    // Idle timeout.
    sqlx::query("UPDATE web_sessions SET last_seen_at = last_seen_at - ?1")
        .bind(i64::from(app.state.config.session.idle_secs) * 1000 + 1000)
        .execute(&app.state.pool)
        .await
        .unwrap();
    let r = app.get("/devices").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/login"));
    let r = app.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM web_sessions")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(rows, 0, "expired session row removed");

    // Absolute timeout.
    app.login(&idp, "alice").await;
    assert_eq!(app.get("/devices").await.status, StatusCode::OK);
    sqlx::query("UPDATE web_sessions SET expires_at = ?1")
        .bind(ikepass::storage::now_ms() - 1)
        .execute(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(app.get("/devices").await.status, StatusCode::SEE_OTHER);

    // The issuance step-up window also expires.
    app.login_for_issue(&idp, "alice").await;
    sqlx::query("UPDATE web_sessions SET fresh_until = ?1")
        .bind(ikepass::storage::now_ms() - 1)
        .execute(&app.state.pool)
        .await
        .unwrap();
    let r = app.get("/devices/new").await;
    assert_eq!(r.location(), "/login?purpose=issue&next=/devices/new");
}

#[tokio::test]
async fn issuance_requires_fresh_authentication() {
    let (idp, mut app) = setup().await;
    app.login(&idp, "alice").await;
    let csrf = app.csrf().await;
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", "k-0000000001"),
                ("label", "x"),
                ("os", "ios"),
            ],
        )
        .await;
    // A page with a link to the sign-in, not a redirect chain to the IdP (CSP form-action).
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(r.location(), "");
    assert_eq!(
        reauth_link(&r),
        "/login?purpose=issue&next=%2Fdevices%2Fnew%3Fnotice%3Dreauth-issue"
    );
    // "Back" goes to the list: the form itself would send a stale session to sign in.
    assert!(
        r.text()
            .contains(r#"<a class="btn btn-outline" href="/devices">"#),
        "{}",
        r.text()
    );
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
    // A program asking for JSON gets the problem document.
    let body = format!(
        "csrf={}&idempotency_key=k-0000000002&label=x&os=ios",
        url::form_urlencoded::byte_serialize(csrf.as_bytes()).collect::<String>()
    );
    let req = axum::http::Request::post("/devices")
        .header("content-type", "application/x-www-form-urlencoded")
        .header("accept", "application/json")
        .header("origin", app.origin.clone().unwrap())
        .body(axum::body::Body::from(body))
        .unwrap();
    let r = app.send(req).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(problem_code(&r), "E_FRESH_AUTH_REQUIRED");

    // The IdP ignored prompt=login and returned an old authentication.
    let r = app
        .login_with(&idp, "/login?purpose=issue", "alice", |c, _| {
            c["auth_time"] = json!(now_secs() - 3600);
        })
        .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(html_code(&r), "E_FRESH_AUTH_REQUIRED");
}

#[tokio::test]
async fn acr_values_are_requested_and_checked() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            extra_policy: "acr_values = [\"phr\"]\nissuance_max_age_secs = 300".into(),
            ..Options::default()
        },
    )
    .await;
    app.login(&idp, "alice").await;
    let r = app.get("/login?purpose=issue").await;
    let loc = r.location();
    assert!(loc.contains("acr_values=phr") && loc.contains("max_age=300") && !loc.contains("prompt=login"));
    let cb = idp.authorize(&loc, "alice", |c, _| c["acr"] = json!("pwd"));
    let r = app.get(&cb).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(html_code(&r), "E_FRESH_AUTH_REQUIRED");
    app.login_for_issue(&idp, "alice").await;
}

#[tokio::test]
async fn device_limit_is_enforced() {
    let idp = MockIdp::start().await;
    let mut app = App::start(
        &idp,
        Options {
            max_devices: 2,
            ..Options::default()
        },
    )
    .await;
    app.login_for_issue(&idp, "alice").await;
    assert_eq!(app.issue("a", "ios").await.status, StatusCode::SEE_OTHER);
    assert_eq!(app.issue("b", "macos").await.status, StatusCode::SEE_OTHER);
    let r = app.get("/devices/new").await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(html_code(&r), "E_DEVICE_LIMIT");
    let csrf = app.csrf().await;
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", "k-limit-0001"),
                ("label", "c"),
                ("os", "ios"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(html_code(&r), "E_DEVICE_LIMIT");
    assert!(
        app.get("/devices")
            .await
            .text()
            .contains("reached the device limit")
    );

    // Revoking one frees a slot.
    let id: Uuid = sqlx::query_scalar("SELECT id FROM devices LIMIT 1")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let r = app
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(app.issue("c", "ios").await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn pickup_token_expiry_session_binding_and_no_profile_os() {
    let (idp, mut app) = setup().await;
    app.login_for_issue(&idp, "alice").await;

    // Expired.
    let pickup = app.issue("old", "ios").await.location();
    sqlx::query("UPDATE download_tokens SET expires_at = ?1")
        .bind(ikepass::storage::now_ms() - 1)
        .execute(&app.state.pool)
        .await
        .unwrap();
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::GONE);
    assert_eq!(html_code(&r), "E_TOKEN_EXPIRED");
    let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_eq!(html_code(&r), "E_TOKEN_EXPIRED");
    ikepass::storage::purge_expired(&app.state.pool, 3600)
        .await
        .unwrap();
    let payloads: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM download_tokens WHERE payload_ct IS NOT NULL")
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(payloads, 0, "expired payloads are destroyed");

    // Bound to the issuing browser session.
    let pickup = app.issue("bound", "ios").await.location();
    let mut thief = app.new_browser();
    let r = thief.get(&pickup).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    thief.login(&idp, "alice").await;
    let r = thief.get(&pickup).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Still usable by the owner afterwards.
    assert_eq!(app.get(&pickup).await.status, StatusCode::OK);

    // Unknown tokens look expired.
    let r = app.get(&format!("/p/{}", "A".repeat(43))).await;
    assert_eq!(html_code(&r), "E_TOKEN_EXPIRED");

    // An OS without a profile (Android, M4): the page is the only (single) use.
    let pickup = app.issue("phone", "android").await.location();
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(!r.text().contains("profile.mobileconfig") && !r.text().contains("install.ps1"));
    let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_eq!(r.status, StatusCode::GONE);
    let left: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT t.payload_ct FROM download_tokens t JOIN devices d ON d.id = t.device_id WHERE d.label = 'phone'",
    )
    .fetch_one(&app.state.pool)
    .await
    .unwrap();
    assert!(left.is_none());
}

#[tokio::test]
async fn pickup_rate_limit_per_ip() {
    let (idp, mut app) = setup().await;
    app.login(&idp, "alice").await;
    for _ in 0..10 {
        let r = app.get(&format!("/p/{}", "B".repeat(43))).await;
        assert_eq!(r.status, StatusCode::GONE);
    }
    let r = app.get(&format!("/p/{}", "B".repeat(43))).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn idempotent_issuance() {
    let (idp, mut app) = setup().await;
    let form = app.login_for_issue(&idp, "alice").await;
    let csrf = form.input("csrf");
    let key = form.input("idempotency_key");
    let fields = [
        ("csrf", csrf.as_str()),
        ("idempotency_key", key.as_str()),
        ("label", "phone"),
        ("os", "ios"),
    ];
    let a = app.post("/devices", &fields).await;
    let b = app.post("/devices", &fields).await;
    assert_eq!(a.status, StatusCode::SEE_OTHER);
    assert_eq!(a.location(), b.location(), "same key, same pickup URL");
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(n, 1);
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", &key),
                ("label", "other"),
                ("os", "ios"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(html_code(&r), "E_IDEMPOTENCY_CONFLICT");
    // The Idempotency-Key header is accepted too; bad keys are rejected.
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", "bad"),
                ("label", "x"),
                ("os", "ios"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = app
        .post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", "k-0000000009"),
                ("label", "x"),
                ("os", "beos"),
            ],
        )
        .await;
    assert_eq!(html_code(&r), "E_BAD_REQUEST");
}

#[tokio::test]
async fn rename_revoke_rotate_and_ownership() {
    let (idp, mut app) = setup().await;
    app.login_for_issue(&idp, "alice").await;
    let pickup = app.issue("phone", "ios").await.location();
    let page = app.get(&pickup).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.text().contains(r#"data-notice="issued""#), "{}", page.text());
    let id: Uuid = sqlx::query_scalar("SELECT id FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let csrf = app.csrf().await;

    // Rename.
    let r = app
        .post(
            &format!("/devices/{id}/rename"),
            &[("csrf", &csrf), ("label", "work phone")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), format!("/devices/{id}?notice=renamed"));
    let r = app.get(&r.location()).await;
    assert!(r.text().contains("work phone"));
    assert!(
        r.text()
            .contains(r#"class="alert alert-success" role="status" data-notice="renamed">Renamed.<"#)
    );

    // Another user cannot see or touch it (IDOR).
    let mut bob = app.new_browser();
    bob.login(&idp, "bob").await;
    let bob_csrf = bob.csrf().await;
    assert_eq!(
        bob.get(&format!("/devices/{id}")).await.status,
        StatusCode::NOT_FOUND
    );
    let r = bob
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &bob_csrf)])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(html_code(&r), "E_DEVICE_NOT_FOUND");

    // Rotate (fresh session): a new device that replaces the old one.
    let r = app
        .post(
            &format!("/devices/{id}/rotate"),
            &[("csrf", &csrf), ("idempotency_key", "k-rotate-0001")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    assert!(r.location().starts_with("/p/"));
    let page = app.get(&r.location()).await.text();
    assert!(page.contains(r#"data-notice="rotated""#) && !page.contains(r#"data-notice="issued""#));
    let (new_id, replaces): (Uuid, Option<Uuid>) =
        sqlx::query_as("SELECT id, replaces_device_id FROM devices WHERE id != ?1")
            .bind(id)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(replaces, Some(id));

    // Revoke: state change, crypto-shred, approvals ended, audit and outbox.
    let r = app
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/devices?notice=revoked");
    assert!(app.get(&r.location()).await.text().contains("Device revoked."));
    let (status, ct, revoked_by): (String, Option<Vec<u8>>, Option<String>) =
        sqlx::query_as("SELECT status, nt_hash_ct, revoked_by FROM devices WHERE id = ?1")
            .bind(id)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(status, "revoked");
    assert!(ct.is_none());
    assert!(revoked_by.unwrap().starts_with("user:"));
    let live: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM approvals WHERE device_id = ?1 AND revoked_at IS NULL")
            .bind(id)
            .fetch_one(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(live, 0);
    // Idempotent.
    let r = app
        .post(&format!("/devices/{id}/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let revokes: Vec<String> =
        sqlx::query_scalar("SELECT details FROM audit_log WHERE action = 'device.revoke'")
            .fetch_all(&app.state.pool)
            .await
            .unwrap();
    assert_eq!(revokes.len(), 1);
    assert!(revokes[0].contains(&id.to_string()));
    let events: Vec<String> = sqlx::query_scalar("SELECT event FROM outbox ORDER BY created_at")
        .fetch_all(&app.state.pool)
        .await
        .unwrap();
    assert!(events.contains(&"device_revoked".to_owned()));

    // Rotating a revoked device is refused.
    let r = app
        .post(
            &format!("/devices/{id}/rotate"),
            &[("csrf", &csrf), ("idempotency_key", "k-rotate-0002")],
        )
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Revoke-all takes the rest.
    let r = app.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/devices?notice=revoked-all");
    // Nothing left to revoke: no notice.
    let again = app.post("/devices/revoke-all", &[("csrf", &csrf)]).await;
    assert_eq!(again.location(), "/devices");
    let status: String = sqlx::query_scalar("SELECT status FROM devices WHERE id = ?1")
        .bind(new_id)
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert_eq!(status, "revoked");

    // The chain still verifies after all of this.
    let n = ikepass::audit::verify(&app.state.pool).await.unwrap();
    assert!(n >= 8, "{n}");
}

#[tokio::test]
async fn login_name_collision_is_refused() {
    let (idp, mut app) = setup().await;
    app.login(&idp, "alice").await;
    // A different IdP subject whose username normalises to the same base.
    let mut other = app.new_browser();
    let r = other
        .login_with(&idp, "/login", "alice-2", |c, _| {
            c["preferred_username"] = json!("Alice");
        })
        .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert_eq!(html_code(&r), "E_LOGIN_NAME_UNAVAILABLE");
}

#[tokio::test]
async fn static_assets_and_headers() {
    let (_idp, mut app) = setup().await;
    let r = app.get("/static/app.js").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(
        r.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/javascript")
    );
    let r = app.get("/").await;
    let csp = r.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("default-src 'self'") && csp.contains("object-src 'none'"));
    assert!(!r.text().contains("<script>"), "no inline scripts");
}

#[tokio::test]
async fn unknown_paths_get_a_page() {
    let (_idp, mut app) = setup().await;
    let r = app.get("/no-such-page").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(html_code(&r), "E_NOT_FOUND");
    assert!(r.text().contains("Page not found"), "{}", r.text());
}
