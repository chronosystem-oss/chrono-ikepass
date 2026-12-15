/*
 * chrono-ikepass
 * m4.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! M4: Windows script and Android copy screen on the pickup page, language negotiation and
//! switching, and the profile identity carried across rotations.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{App, MockIdp, Options, html_code, problem_code};
use uuid::Uuid;

async fn setup() -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(&idp, Options::default()).await;
    (idp, app)
}

fn between<'a>(s: &'a str, start: &str, end: &str) -> &'a str {
    let i = s.find(start).unwrap_or_else(|| panic!("{start:?} not in page")) + start.len();
    let j = s[i..].find(end).unwrap() + i;
    &s[i..j]
}

fn secret_from_page(html: &str) -> String {
    between(html, "<code class=\"secret\">", "<").to_owned()
}

#[tokio::test]
async fn windows_pickup_page_and_script() {
    let (idp, mut app) = setup().await;
    app.login_for_issue(&idp, "alice").await;
    let pickup = app.issue("laptop", "windows").await.location();
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    let html = r.text();
    let login: String = sqlx::query_scalar("SELECT login_name FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let file = format!(
        "ikepass-{}.ps1",
        login.split('@').next().unwrap().replace('+', "-")
    );
    assert!(html.contains(&format!("href=\"{pickup}/install.ps1\"")), "{html}");
    assert!(html.contains("Download install script"));
    assert!(html.contains(&format!(
        "powershell -ExecutionPolicy Bypass -File &#34;$HOME\\Downloads\\{file}&#34;"
    )));
    assert!(html.contains(&format!("The file is saved as {file}.")));
    assert!(html.contains("connection “Example VPN”"));
    assert!(html.contains("Remember my sign-in info"));
    let secret = secret_from_page(&html);
    assert_eq!(secret.len(), 29);

    let r = app.get(&format!("{pickup}/install.ps1")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.text());
    assert_eq!(r.headers[header::CONTENT_TYPE], "application/octet-stream");
    assert_eq!(
        r.headers[header::CONTENT_DISPOSITION].to_str().unwrap(),
        format!("attachment; filename=\"{file}\"")
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert!(r.body.starts_with(b"\xef\xbb\xbf"), "UTF-8 BOM");
    let script = r.text();
    assert!(script.contains(&format!("$user   = '{login}'\r\n")));
    assert!(script.contains(&format!("$secret = '{secret}'\r\n")));
    assert!(script.contains("TunnelType           = 'Ikev2'"));
    assert!(script.contains("SplitTunneling       = $split"));
    assert!(script.contains("$splitRoutes = @()"));
    assert!(!script.contains("AllUserConnection"));
    // Single use: the payload is gone after the download.
    let r = app.get(&format!("{pickup}/install.ps1")).await;
    assert_eq!(r.status, StatusCode::GONE);
    assert_eq!(html_code(&r), "E_TOKEN_USED");
    let formats: Vec<String> = sqlx::query_scalar(
        "SELECT json_extract(details, '$.format') FROM audit_log WHERE action = 'device.download' ORDER BY seq",
    )
    .fetch_all(&app.state.pool)
    .await
    .unwrap();
    assert_eq!(formats, ["page", "profile"]);
}

#[tokio::test]
async fn android_copy_screen() {
    let (idp, mut app) = setup().await;
    app.login_for_issue(&idp, "alice").await;
    let pickup = app.issue("pixel", "android").await.location();
    let r = app.get(&pickup).await;
    assert_eq!(r.status, StatusCode::OK);
    let html = r.text();
    assert!(!html.contains("install.ps1") && !html.contains(".mobileconfig"));
    // Android's labels in dialog order.
    let mut at = 0;
    for label in [
        "<p class=\"label\">Name</p>",
        "<p class=\"label\">Type</p>",
        "<p class=\"label\">Server address</p>",
        "<p class=\"label\">IPSec identifier</p>",
        "<p class=\"label\">IPSec CA certificate</p>",
        "<p class=\"label\">IPSec server certificate</p>",
        "<p class=\"label\">Username</p>",
        "<p class=\"label\">Password</p>",
    ] {
        let i = html[at..]
            .find(label)
            .unwrap_or_else(|| panic!("{label} after {at}"));
        at += i + label.len();
    }
    assert!(html.contains("IKEv2/IPSec MSCHAPv2"));
    assert!(html.contains("(don’t verify server)"));
    // The password is behind "Show" but copyable.
    let secret = secret_from_page(&html);
    assert!(html.contains("<details class=\"secret\"><summary>Show</summary>"));
    assert!(html.contains(&format!("data-copy=\"{secret}\"")));
    // No download for Android: the page was the only use and the payload is destroyed.
    let left: Option<Vec<u8>> = sqlx::query_scalar("SELECT payload_ct FROM download_tokens")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    assert!(left.is_none());
    assert_eq!(app.get(&pickup).await.status, StatusCode::GONE);
}

#[tokio::test]
async fn issuance_form_offers_each_os() {
    let (idp, mut app) = setup().await;
    let form = app.login_for_issue(&idp, "alice").await.text();
    for os in ["ios", "ipados", "macos", "windows", "android", "other"] {
        assert!(form.contains(&format!("name=\"os\" value=\"{os}\"")), "{os}");
    }
    // Suggested from the User-Agent.
    let r = app
        .send(
            Request::get("/devices/new")
                .header(header::USER_AGENT, "Mozilla/5.0 (Linux; Android 15; Pixel 9)")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert!(r.text().contains("value=\"android\" required checked"));
}

#[tokio::test]
async fn language_negotiation_and_switch() {
    let (idp, mut app) = setup().await;
    let ja = |path: &str| {
        Request::get(path)
            .header(header::ACCEPT_LANGUAGE, "ja,en;q=0.5")
            .body(Body::empty())
            .unwrap()
    };
    // Accept-Language.
    let r = app.send(ja("/")).await;
    assert_eq!(r.headers[header::CONTENT_LANGUAGE], "ja");
    assert!(r.text().contains("<html lang=\"ja\">"));
    assert!(r.text().contains("ログイン"));
    let r = app.get("/").await;
    assert_eq!(r.headers[header::CONTENT_LANGUAGE], "en");
    assert!(r.text().contains("Sign in"));

    // Error pages follow the request's language; problem+json titles stay English.
    let bad = format!("/p/{}", "A".repeat(43));
    app.login(&idp, "alice").await;
    let r = app.send(ja(&bad)).await;
    assert_eq!(html_code(&r), "E_TOKEN_EXPIRED");
    assert!(r.text().contains("リンクの期限切れ"), "{}", r.text());
    assert_eq!(r.headers[header::CONTENT_LANGUAGE], "ja");
    let r = app
        .send(
            Request::get(&bad)
                .header(header::ACCEPT_LANGUAGE, "ja")
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(problem_code(&r), "E_TOKEN_EXPIRED");
    let v: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["title"], "Link expired");

    // The switch sets a cookie that wins over Accept-Language.
    let r = app.post("/lang", &[("lang", "ja"), ("next", "/devices")]).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/devices");
    let sc = r.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(
        sc.starts_with("__Host-ikepass-lang=ja; Path=/; Secure; HttpOnly; SameSite=Lax"),
        "{sc}"
    );
    let r = app.get("/devices").await;
    assert!(r.text().contains("あなたの端末"), "{}", r.text());
    assert!(r.text().contains("value=\"en\""), "offers English");
    // Open redirects and unknown languages are refused.
    let r = app
        .post("/lang", &[("lang", "en"), ("next", "https://evil.example/")])
        .await;
    assert_eq!(r.location(), "/");
    let r = app
        .post("/lang", &[("lang", "en"), ("next", "//evil.example/")])
        .await;
    assert_eq!(r.location(), "/");
    let r = app.post("/lang", &[("lang", "xx"), ("next", "/")]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Cross-site posts are refused.
    let mut other = app.new_browser();
    other.origin = Some("https://evil.example".into());
    let r = other.post("/lang", &[("lang", "ja"), ("next", "/")]).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);

    // Japanese pickup and Windows script.
    app.post("/lang", &[("lang", "ja"), ("next", "/")]).await;
    app.login_for_issue(&idp, "alice").await;
    let pickup = app.issue("pc", "windows").await.location();
    let html = app.get(&pickup).await.text();
    assert!(html.contains("VPN の資格情報"));
    assert!(html.contains("設定スクリプトをダウンロード"));
    assert!(
        !html.contains("action=\"/lang\""),
        "no switch on the single-use page"
    );
    let script = app.get(&format!("{pickup}/install.ps1")).await.text();
    assert!(script.contains("$msgDone       = '完了しました。"), "{script}");
}

#[tokio::test]
async fn rotation_carries_the_profile_identifier() {
    let (idp, mut app) = setup().await;
    app.login_for_issue(&idp, "alice").await;
    let pickup = app.issue("phone", "ios").await.location();
    app.get(&pickup).await;
    let first = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_eq!(first.status, StatusCode::OK);
    let first_id: Uuid = sqlx::query_scalar("SELECT id FROM devices")
        .fetch_one(&app.state.pool)
        .await
        .unwrap();
    let ident = |body: &[u8]| -> (String, String) {
        let v = plist::Value::from_reader_xml(body).unwrap();
        let d = v.as_dictionary().unwrap();
        (
            d["PayloadIdentifier"].as_string().unwrap().to_owned(),
            d["PayloadUUID"].as_string().unwrap().to_owned(),
        )
    };
    let (id1, uuid1) = ident(&first.body);
    assert_eq!(id1, format!("com.example.vpn.{}", first_id.simple()));

    // Rotate twice: every generation keeps the first device's identifier.
    let mut prev = first_id;
    let mut payload_uuids = vec![uuid1];
    for n in 0..2 {
        let csrf = app.csrf().await;
        let key = format!("k-rotate-m4-{n:04}");
        let r = app
            .post(
                &format!("/devices/{prev}/rotate"),
                &[("csrf", &csrf), ("idempotency_key", &key)],
            )
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        let pickup = r.location();
        let (new_id, profile_id): (Uuid, Option<Uuid>) =
            sqlx::query_as("SELECT id, profile_id FROM devices WHERE replaces_device_id = ?1")
                .bind(prev)
                .fetch_one(&app.state.pool)
                .await
                .unwrap();
        assert_eq!(profile_id, Some(first_id));
        app.get(&pickup).await;
        let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
        let (id, uuid) = ident(&r.body);
        assert_eq!(id, id1, "generation {n}");
        assert!(!payload_uuids.contains(&uuid));
        payload_uuids.push(uuid);
        prev = new_id;
    }
    // A device issued fresh has its own identity.
    let pickup = app.issue("tablet", "ipados").await.location();
    app.get(&pickup).await;
    let r = app.get(&format!("{pickup}/profile.mobileconfig")).await;
    assert_ne!(ident(&r.body).0, id1);
}
