/*
 * chrono-ikepass
 * m6.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M6: shorter admin sessions (S-6), security headers on every public response and the
//! cookie attributes.

mod common;

use axum::http::{StatusCode, header};
use common::{App, DEFAULT_NOTIFY, MockIdp, Options, Resp};
use serde_json::json;

async fn setup_with(session: &str) -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(
        &idp,
        Options {
            notify: format!("{DEFAULT_NOTIFY}\n{session}"),
            ..Options::default()
        },
    )
    .await;
    (idp, app)
}

async fn admin_login(idp: &MockIdp, app: &mut App) -> Resp {
    let r = app
        .login_with(idp, "/login", "root", |c, _| c["groups"] = json!(["vpn-admins"]))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    r
}

fn session_max_age(r: &Resp) -> i64 {
    let sc = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("__Host-ikepass-session="))
        .expect("session cookie");
    sc.split(';')
        .find_map(|a| a.trim().strip_prefix("Max-Age="))
        .unwrap()
        .parse()
        .unwrap()
}

async fn lifetime_ms(app: &App) -> i64 {
    sqlx::query_scalar("SELECT expires_at - created_at FROM web_sessions ORDER BY created_at DESC LIMIT 1")
        .fetch_one(&app.state.pool)
        .await
        .unwrap()
}

/// S-6: admin sessions end after one hour (absolute) so that removal from the admin group
/// takes effect within the hour; other sessions keep eight hours.
#[tokio::test]
async fn admin_sessions_have_a_shorter_absolute_lifetime() {
    let (idp, mut app) = setup_with("").await;

    let r = app.login(&idp, "alice").await;
    assert_eq!(session_max_age(&r), 8 * 3600);
    assert_eq!(lifetime_ms(&app).await, 8 * 3600 * 1000);

    let mut admin = app.new_browser();
    let r = admin_login(&idp, &mut admin).await;
    assert_eq!(session_max_age(&r), 3600);
    assert_eq!(lifetime_ms(&admin).await, 3600 * 1000);
    assert_eq!(admin.get("/admin/devices").await.status, StatusCode::OK);

    // One hour later the admin must sign in again; the IdP decides the groups afresh.
    sqlx::query("UPDATE web_sessions SET expires_at = created_at + 3600000 - 3600001")
        .execute(&admin.state.pool)
        .await
        .unwrap();
    let r = admin.get("/admin/devices").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert!(r.location().starts_with("/login"), "{}", r.location());

    // Signed in again without the group: no longer an admin.
    let r = admin.login(&idp, "root").await;
    assert_eq!(session_max_age(&r), 8 * 3600);
    assert_eq!(admin.get("/admin/devices").await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_session_lifetime_is_configurable() {
    let (idp, mut app) =
        setup_with("[session]\nadmin_absolute_secs = 900\nabsolute_secs = 7200\nidle_secs = 600\n").await;
    let r = admin_login(&idp, &mut app).await;
    assert_eq!(session_max_age(&r), 900);
    assert_eq!(lifetime_ms(&app).await, 900 * 1000);
    let mut user = app.new_browser();
    let r = user.login(&idp, "alice").await;
    assert_eq!(session_max_age(&r), 7200);

    // Idle timeout follows [session] idle_secs.
    sqlx::query("UPDATE web_sessions SET last_seen_at = last_seen_at - 601000")
        .execute(&user.state.pool)
        .await
        .unwrap();
    assert_eq!(user.get("/devices").await.status, StatusCode::SEE_OTHER);
}

fn assert_security_headers(path: &str, r: &Resp) {
    let h = |name: &str| {
        r.headers
            .get(name)
            .unwrap_or_else(|| panic!("{path} ({}): no {name}", r.status))
            .to_str()
            .unwrap()
            .to_owned()
    };
    let csp = h("content-security-policy");
    for d in [
        "default-src 'self'",
        "object-src 'none'",
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    ] {
        assert!(csp.contains(d), "{path}: CSP {csp} lacks {d}");
    }
    assert!(
        !csp.contains("unsafe-inline") && !csp.contains("unsafe-eval"),
        "{path}: {csp}"
    );
    assert!(
        h("strict-transport-security").starts_with("max-age=31536000"),
        "{path}"
    );
    assert_eq!(h("x-content-type-options"), "nosniff", "{path}");
    assert_eq!(h("referrer-policy"), "same-origin", "{path}");
    assert_eq!(h("x-frame-options"), "DENY", "{path}");
    // A <meta name="referrer"> would override the header for the page (HTML, "meta referrer").
    assert!(
        !r.text().contains("name=\"referrer\""),
        "{path}: page sets its own referrer policy"
    );
}

/// Every public response carries the headers of design §6.4: pages, errors, redirects,
/// static files, the health checks, the pickup page and the admin API.
#[tokio::test]
async fn security_headers_on_every_public_response() {
    let (idp, mut app) = setup_with("").await;
    let mut anon = app.new_browser();
    for path in [
        "/",
        "/healthz",
        "/readyz",
        "/login",
        "/devices",
        "/admin",
        "/static/app.css",
        "/static/app.js",
        "/p/not-a-token",
        "/no-such-page",
        "/oidc/callback?code=x&state=y",
        "/api/v1/devices",
    ] {
        let r = anon.get(path).await;
        assert_security_headers(path, &r);
    }
    let r = anon.post("/logout", &[("csrf", "x")]).await;
    assert_security_headers("POST /logout", &r);

    app.login_for_issue(&idp, "alice").await;
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let pickup = r.location();
    for path in [
        pickup.clone(),
        format!("{pickup}/profile.mobileconfig"),
        "/devices".into(),
    ] {
        let r = app.get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}: {}", r.text());
        assert_security_headers(&path, &r);
        // Pages with secrets or personal data are never cached (design §6.4).
        assert_eq!(r.headers["cache-control"], "no-store", "{path}");
    }
    let r = app.get(&pickup).await;
    assert_security_headers("used pickup", &r);
}

/// Every cookie is `__Host-`, Secure, `HttpOnly`, SameSite=Lax, Path=/ and has no Domain.
#[tokio::test]
async fn cookie_attributes() {
    let (idp, mut app) = setup_with("").await;
    let mut seen = Vec::new();
    let mut check = |r: &Resp| {
        for sc in r.headers.get_all(header::SET_COOKIE) {
            let sc = sc.to_str().unwrap().to_owned();
            assert!(sc.starts_with("__Host-ikepass-"), "{sc}");
            for attr in ["Path=/", "Secure", "HttpOnly", "SameSite=Lax", "Max-Age="] {
                assert!(sc.split(';').any(|a| a.trim().starts_with(attr)), "{sc}: {attr}");
            }
            assert!(!sc.to_ascii_lowercase().contains("domain="), "{sc}");
            seen.push(sc.split('=').next().unwrap().to_owned());
        }
    };
    let r = app.get("/login").await;
    check(&r);
    let cb = idp.authorize(&r.location(), "alice", |_, _| {});
    check(&app.get(&cb).await);
    let csrf = app.csrf().await;
    check(
        &app.post("/lang", &[("csrf", &csrf), ("lang", "ja"), ("next", "/devices")])
            .await,
    );
    check(&app.post("/logout", &[("csrf", &csrf)]).await);
    for name in [
        "__Host-ikepass-flow",
        "__Host-ikepass-session",
        "__Host-ikepass-lang",
    ] {
        assert!(seen.iter().any(|s| s == name), "{name} not set: {seen:?}");
    }
}

fn cli(app: &App, args: &[&str]) -> std::process::Output {
    std::process::Command::new(env!("CARGO_BIN_EXE_ikepass"))
        .arg("--config")
        .arg(app.config_path())
        .args(args)
        .env_remove("IKEPASS_RADIUS_TOKEN")
        .output()
        .unwrap()
}

/// Key rotation: add k2, make it primary, `keys rotate` re-seals every device secret under
/// k2 (one audit row), after which k1 can be removed. Without k1 the rotation fails and
/// changes nothing.
#[tokio::test]
async fn keys_rotate_reseals_device_secrets() {
    use ikepass::crypto::{Keyring, Sealed, encode_key, nonce_from_slice};
    use std::os::unix::fs::PermissionsExt as _;

    let (idp, mut app) = setup_with("").await;
    app.login_for_issue(&idp, "alice").await;
    for label in ["phone", "laptop"] {
        assert_eq!(app.issue(label, "ios").await.status, StatusCode::SEE_OTHER);
    }
    let pool = app.state.pool.clone();
    let k1 = encode_key(&[9u8; 32]);
    let k2 = encode_key(&[8u8; 32]);
    let dir = app.config_path().parent().unwrap().to_owned();
    let write_keys = |body: String| {
        let p = dir.join("keys.toml");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o400)).unwrap();
    };
    let cfg = std::fs::read_to_string(app.config_path()).unwrap();
    std::fs::write(
        app.config_path(),
        cfg.replace("primary = \"k1\"", "primary = \"k2\""),
    )
    .unwrap();

    // k2 only: the k1 values cannot be opened, nothing changes.
    write_keys(format!("k2 = \"{k2}\"\n"));
    let out = cli(&app, &["keys", "rotate"]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM devices WHERE key_id = 'k1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 2);

    write_keys(format!("k1 = \"{k1}\"\nk2 = \"{k2}\"\n"));
    let out = cli(&app, &["keys", "rotate"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("re-sealed 2 device secret(s) under k2"));
    let out = cli(&app, &["keys", "status"]);
    let status = String::from_utf8_lossy(&out.stdout);
    assert!(
        status
            .lines()
            .any(|l| l.split_whitespace().collect::<Vec<_>>() == ["devices", "k2", "2"]),
        "{status}"
    );
    assert!(
        !status
            .lines()
            .any(|l| l.starts_with("devices") && l.contains("k1")),
        "{status}"
    );

    // Opens with k2 alone.
    let only_k2 = Keyring::from_encoded("k2", [("k2", k2.as_str())]).unwrap();
    #[allow(clippy::type_complexity, reason = "a one-off row tuple for a single query")]
    let rows: Vec<(uuid::Uuid, String, Vec<u8>, Vec<u8>, String)> =
        sqlx::query_as("SELECT id, login_name, nt_hash_ct, nt_hash_nonce, key_id FROM devices")
            .fetch_all(&pool)
            .await
            .unwrap();
    for (id, login, ct, nonce, key_id) in rows {
        let sealed = Sealed {
            ciphertext: ct,
            nonce: nonce_from_slice(&nonce).unwrap(),
            key_id,
        };
        assert_eq!(only_k2.open(id, &login, &sealed).unwrap().len(), 16);
    }

    // Idempotent, one audit row, chain intact.
    let out = cli(&app, &["keys", "rotate"]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("re-sealed 0"));
    let audits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_log WHERE action = 'keys.reseal'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(audits, 1);
    let out = cli(&app, &["audit", "verify"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
}

/// The referrer policy a browser applies to a page: a `<meta name="referrer">` in it wins over
/// the header (HTML, "meta referrer").
fn effective_referrer_policy(r: &Resp) -> String {
    let t = r.text();
    let needle = "<meta name=\"referrer\" content=\"";
    if let Some(i) = t.find(needle) {
        let rest = &t[i + needle.len()..];
        return rest[..rest.find('"').unwrap()].to_owned();
    }
    r.headers["referrer-policy"].to_str().unwrap().to_owned()
}

/// A real browser derives the Origin of a form POST from the page's referrer policy: with
/// `no-referrer` it sends `Origin: null` even to the same site (Fetch, "serializing a request
/// origin"). iOS Safari hit this twice: first through the header, then through the
/// `<meta name="referrer">` left in the page template (tests/e2e-browser).
#[tokio::test]
async fn form_posts_work_with_the_origin_a_browser_sends() {
    let (idp, mut app) = setup_with("").await;
    let form = app.login_for_issue(&idp, "alice").await;
    let policy = effective_referrer_policy(&form);
    assert_eq!(policy, "same-origin");
    app.origin = Some(match policy.as_str() {
        "no-referrer" => "null".to_owned(),
        _ => common::PUBLIC_URL.to_owned(),
    });
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "policy {policy}: {}", r.text());
}

/// What `WebKit` and Chromium sent from a `no-referrer` page (tests/e2e-browser): `Origin: null`
/// with `Sec-Fetch-Site: same-origin`. Accepted with the token; null without Fetch Metadata or
/// from another site is still refused.
#[tokio::test]
async fn null_origin_is_accepted_only_from_the_same_origin() {
    let (idp, mut app) = setup_with("").await;
    app.login_for_issue(&idp, "alice").await;
    app.origin = Some("null".into());
    for site in [None, Some("cross-site"), Some("same-site")] {
        app.fetch_site = site.map(str::to_owned);
        let r = app.issue("phone", "ios").await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{site:?}");
        assert_eq!(common::html_code(&r), "E_CSRF");
    }
    app.fetch_site = Some("same-origin".into());
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
}
