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
    assert_eq!(h("referrer-policy"), "no-referrer", "{path}");
    assert_eq!(h("x-frame-options"), "DENY", "{path}");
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
    }
    let r = app.get(&pickup).await;
    assert_security_headers("used pickup", &r);
}

/// Every cookie is `__Host-`, Secure, HttpOnly, SameSite=Lax, Path=/ and has no Domain.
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
