/*
 * chrono-ikepass
 * theme.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! `[ui]`: the theme directory under `/theme/`, the product name, and `config check`.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use common::{App, DEFAULT_NOTIFY, MockIdp, Options, Resp};

const SVG: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><style>.a{fill:red}</style><script>alert(1)</script><rect class="a" width="10" height="10"/></svg>"#;

fn theme_dir() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(
        d.path().join("theme.css"),
        ":root { --primary: oklch(0.5 0.2 260); }",
    )
    .unwrap();
    std::fs::write(d.path().join("logo.svg"), SVG).unwrap();
    std::fs::write(d.path().join("logo-dark.png"), b"\x89PNG\r\n\x1a\n").unwrap();
    std::fs::write(d.path().join("favicon.ico"), [0u8, 0, 1, 0]).unwrap();
    std::fs::write(d.path().join("font.woff2"), b"wOF2").unwrap();
    std::fs::write(d.path().join("notes.txt"), "not served").unwrap();
    std::fs::write(d.path().join("page.html"), "<script>alert(1)</script>").unwrap();
    std::fs::create_dir(d.path().join("sub")).unwrap();
    std::fs::write(d.path().join("sub/inner.css"), "body{}").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(d.path().join("theme.css"), d.path().join("link.css")).unwrap();
    d
}

async fn setup(ui: &str) -> (MockIdp, App) {
    let idp = MockIdp::start().await;
    let app = App::start(
        &idp,
        Options {
            notify: format!("{DEFAULT_NOTIFY}\n{ui}"),
            ..Options::default()
        },
    )
    .await;
    (idp, app)
}

fn common_headers(path: &str, r: &Resp) {
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "same-origin"),
    ] {
        assert_eq!(r.headers[name], value, "{path}");
    }
    assert!(r.headers.contains_key("strict-transport-security"), "{path}");
}

#[tokio::test]
async fn serves_only_the_listed_files_with_their_types() {
    let dir = theme_dir();
    let ui = format!(
        "[ui]\ntheme_dir = \"{}\"\nproduct_name = \"Example Corp VPN\"\nlogo_alt = \"Example Corp\"\n",
        dir.path().display()
    );
    let (_idp, mut app) = setup(&ui).await;
    for (name, ty) in [
        ("theme.css", "text/css; charset=utf-8"),
        ("logo.svg", "image/svg+xml"),
        ("logo-dark.png", "image/png"),
        ("favicon.ico", "image/x-icon"),
        ("font.woff2", "font/woff2"),
    ] {
        let path = format!("/theme/{name}");
        let r = app.get(&path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.headers[header::CONTENT_TYPE], ty, "{path}");
        assert_eq!(
            r.headers[header::CACHE_CONTROL],
            "public, max-age=86400",
            "{path}"
        );
        assert_eq!(r.headers["cross-origin-resource-policy"], "same-origin", "{path}");
        common_headers(&path, &r);
        let csp = r.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        if std::path::Path::new(&name)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("svg"))
        {
            // Scripts never run in the SVG; its own <style> applies.
            assert!(
                csp.starts_with("default-src 'none'") && csp.contains("sandbox"),
                "{csp}"
            );
            assert!(!csp.contains("script-src"), "{csp}");
        } else {
            assert!(
                csp.contains("default-src 'self'") && !csp.contains("unsafe"),
                "{path}: {csp}"
            );
        }
    }
    assert_eq!(app.get("/theme/logo.svg").await.text(), SVG);

    // Unknown names, other extensions, subdirectories, symlinks and traversal: 404.
    for path in [
        "/theme/missing.css",
        "/theme/notes.txt",
        "/theme/page.html",
        "/theme/sub",
        "/theme/sub/inner.css",
        "/theme/link.css",
        "/theme/..%2Fconfig.toml",
        "/theme/%2e%2e%2f%2e%2e%2fetc%2fpasswd",
        "/theme/..",
        "/theme/.",
        "/theme/",
        "/theme",
        "/theme/theme.css%00.png",
    ] {
        let r = app.get(path).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        common_headers(path, &r);
    }

    // ETag and a conditional request.
    let r = app.get("/theme/theme.css").await;
    let etag = r.headers[header::ETAG].to_str().unwrap().to_owned();
    assert!(etag.starts_with('"') && etag.len() == 18, "{etag}");
    let r = app
        .send(
            Request::get("/theme/theme.css")
                .header(header::IF_NONE_MATCH, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_MODIFIED);
    assert_eq!(r.body, [] as [u8; 0]);

    // The pages link the theme after app.css, with the logo, its dark variant and the icon.
    let html = app.get("/").await.text();
    let app_css = html.find("/static/app.css?v=").expect("app.css");
    let theme_css = html.find("href=\"/theme/theme.css?v=").expect("theme.css");
    assert!(app_css < theme_css, "{html}");
    assert!(html.contains("<title>Example Corp VPN</title>"), "{html}");
    assert!(
        html.contains("<span class=\"brand-name\">Example Corp VPN</span>"),
        "{html}"
    );
    assert!(
        html.contains("<img class=\"logo\" src=\"/theme/logo.svg?v="),
        "{html}"
    );
    assert!(html.contains("alt=\"Example Corp\""), "{html}");
    assert!(
        html.contains("<source srcset=\"/theme/logo-dark.png?v="),
        "{html}"
    );
    assert!(
        html.contains("rel=\"icon\" href=\"/theme/favicon.ico?v=") && html.contains("type=\"image/x-icon\"")
    );
    // Error pages carry the theme too.
    let html = app.get("/p/not-a-token").await.text();
    assert!(
        html.contains("/theme/theme.css?v=") && html.contains("- Example Corp VPN</title>"),
        "{html}"
    );
}

#[tokio::test]
async fn without_a_theme_nothing_is_served_and_the_name_is_localised() {
    let (_idp, mut app) = setup("").await;
    assert_eq!(app.get("/theme/theme.css").await.status, StatusCode::NOT_FOUND);
    let html = app.get("/").await.text();
    assert!(
        !html.contains("/theme/") && !html.contains("rel=\"icon\""),
        "{html}"
    );
    assert!(html.contains("<title>VPN device approval</title>"), "{html}");
    let r = app.get("/static/app.css").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.text().contains("--primary"));
}

fn check(config: &str) -> std::process::Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(&path, config).unwrap();
    std::process::Command::new(env!("CARGO_BIN_EXE_ikepass"))
        .args(["--config", path.to_str().unwrap(), "config", "check"])
        .env_clear()
        .env("IKEPASS_KEYS", format!("k1=base64:{}", "A".repeat(43) + "="))
        .env("IKEPASS_RADIUS_TOKEN", "0123456789abcdef0123456789abcdef-test")
        .env("IKEPASS_DAE_SECRET_GW1", "0123456789abcdef-dae")
        .current_dir(dir.path())
        .output()
        .unwrap()
}

const MINIMAL: &str = r#"
[server]
public_url = "https://vpn.example.com"
[storage]
url = "sqlite:ikepass-check.db"
[crypto]
primary = "k1"
keys_env = "IKEPASS_KEYS"
[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"
[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]
[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
"#;

#[test]
fn config_check_validates_the_theme_directory() {
    let base = check(MINIMAL);
    assert!(
        base.status.success(),
        "{}",
        String::from_utf8_lossy(&base.stderr) + String::from_utf8_lossy(&base.stdout)
    );

    let dir = theme_dir();
    let ok = check(&format!(
        "{MINIMAL}[ui]\ntheme_dir = \"{}\"\n",
        dir.path().display()
    ));
    let out = String::from_utf8_lossy(&ok.stdout) + String::from_utf8_lossy(&ok.stderr);
    assert!(ok.status.success(), "{out}");
    assert!(
        out.contains("page.html skipped") && out.contains("sub skipped"),
        "{out}"
    );

    for (ui, want) in [
        (
            "theme_dir = \"/nonexistent/ikepass-theme\"",
            "not a readable directory",
        ),
        ("theme_dir = \"relative/theme\"", "absolute path"),
        ("product_name = \"   \"", "ui.product_name"),
        ("logo_alt = \"a\\u0007b\"", "ui.logo_alt"),
        ("colour = \"red\"", "unknown field"),
        ("time_zone = \"Asia/Tokio\"", "unknown time zone"),
        ("time_zone = \"+09:00\"", "unknown time zone"),
    ] {
        let r = check(&format!("{MINIMAL}[ui]\n{ui}\n"));
        let out = String::from_utf8_lossy(&r.stdout) + String::from_utf8_lossy(&r.stderr);
        assert!(!r.status.success(), "{ui}: {out}");
        assert!(out.contains(want), "{ui}: {out}");
    }

    let tz = check(&format!("{MINIMAL}[ui]\ntime_zone = \"Asia/Tokyo\"\n"));
    assert!(tz.status.success(), "{}", String::from_utf8_lossy(&tz.stderr));

    let big = tempfile::tempdir().unwrap();
    std::fs::write(big.path().join("logo.png"), vec![0u8; 1024 * 1024 + 1]).unwrap();
    let r = check(&format!(
        "{MINIMAL}[ui]\ntheme_dir = \"{}\"\n",
        big.path().display()
    ));
    let out = String::from_utf8_lossy(&r.stdout) + String::from_utf8_lossy(&r.stderr);
    assert!(
        !r.status.success() && out.contains("logo.png is 1048577 bytes"),
        "{out}"
    );
}

/// The device list shows the approval and its time left, and approving or cancelling from
/// the list returns to the list. Without `next` the device page is the target as before.
#[tokio::test]
async fn approval_from_the_device_list() {
    let (idp, mut app) = setup("").await;
    app.login_for_issue(&idp, "alice").await;
    let r = app.issue("phone", "ios").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
    let list = app.get("/devices").await;
    let html = list.text();
    // issue_grants_approval: approved right away.
    assert!(
        html.contains("<span class=\"badge badge-ok\">Approved</span> <strong class=\"left\">left: "),
        "{html}"
    );
    assert!(html.contains("Cancel approval and disconnect"), "{html}");
    let id = html
        .split("action=\"/devices/")
        .nth(1)
        .and_then(|s| s.split('/').next())
        .unwrap()
        .to_owned();
    let csrf = list.input("csrf");
    let r = app
        .post(
            &format!("/devices/{id}/approval/revoke"),
            &[("csrf", &csrf), ("next", "/devices")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location(), "/devices?notice=approval-revoked");
    let html = app.get("/devices").await.text();
    assert!(
        html.contains("<span class=\"badge badge-off\">Not approved</span>"),
        "{html}"
    );
    assert!(!html.contains("Cancel approval and disconnect"), "{html}");

    let r = app
        .post(
            &format!("/devices/{id}/approve"),
            &[("csrf", &csrf), ("next", "/devices")],
        )
        .await;
    assert_eq!(r.location(), "/devices?notice=approved");
    // Any other next falls back to the device page.
    let r = app
        .post(
            &format!("/devices/{id}/approve"),
            &[("csrf", &csrf), ("next", "https://evil.example/")],
        )
        .await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=approved"));
    let r = app
        .post(&format!("/devices/{id}/approval/revoke"), &[("csrf", &csrf)])
        .await;
    assert_eq!(r.location(), format!("/devices/{id}?notice=approval-revoked"));
    let detail = app.get(&format!("/devices/{id}")).await.text();
    assert!(detail.contains("Revoke this device"), "{detail}");
}

/// `[ui] time_zone`: the device pages and the admin tables show times in that zone; the
/// audit CSV stays UTC.
#[tokio::test]
async fn times_in_the_display_zone() {
    for (ui, suffix) in [("", " UTC"), ("[ui]\ntime_zone = \"Asia/Tokyo\"\n", " JST")] {
        let (idp, mut app) = setup(ui).await;
        app.login_for_issue(&idp, "alice").await;
        let r = app.issue("phone", "ios").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        let html = app.get("/devices").await.text();
        assert!(html.contains(suffix), "{ui}: {html}");
        let other = if suffix == " UTC" { " JST" } else { " UTC" };
        assert!(!html.contains(other), "{ui}: {html}");
    }
}
