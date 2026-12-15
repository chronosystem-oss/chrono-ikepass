/*
 * chrono-ikepass
 * render.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Email texts (plain text, the recipient's language) and the webhook body.
//!
//! Only fields listed here reach a message; the payloads never hold secrets, and a test
//! renders every event to make sure no value outside the payload appears.

use serde_json::{Value, json};
use url::Url;

use crate::config::{Config, Locale};
use crate::i18n;
use crate::timezone::DisplayZone;

/// `2026-11-19 00:40 JST` in the `[ui] time_zone`; `-` for none.
pub fn fmt_ms(zone: &DisplayZone, ms: Option<i64>) -> String {
    ms.map_or_else(|| "-".into(), |ms| zone.format_ms(ms))
}

/// RFC 3339 in UTC with milliseconds.
pub fn rfc3339_ms(ms: i64) -> String {
    let t = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

/// Drops line breaks and other control characters from a value that goes into a subject
/// or a single line of the body.
fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

fn text(p: &Value, key: &str) -> String {
    match p.get(key) {
        Some(Value::String(s)) => one_line(s),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str())
            .map(one_line)
            .collect::<Vec<_>>()
            .join(", "),
        _ => String::new(),
    }
}

fn link(public_url: &Url, path: &str) -> String {
    public_url.join(path).map_or_default(|u| u.to_string())
}

/// Subject and body of the email for `event` in `locale`.
pub fn email(cfg: &Config, locale: Locale, event: &str, p: &Value) -> (String, String) {
    let t = i18n::ui(locale);
    let base = &cfg.server.public_url;
    let device = p.get("device_id").and_then(Value::as_str).unwrap_or_default();
    let login = text(p, "login_name");
    // Users get their own pages; administrators the admin list filtered to the device.
    let link = match event {
        "device_issued" => link(base, &format!("/devices/{device}/review")),
        "device_revoked" | "approval_created" | "device_allowed" | "credential_expiring" => {
            link(base, &format!("/devices/{device}"))
        }
        _ => {
            let q: String = url::form_urlencoded::byte_serialize(login.as_bytes()).collect();
            link(base, &format!("/admin/devices?q={q}"))
        }
    };
    let zone = &cfg.ui.time_zone;
    let at = fmt_ms(zone, p.get("at").and_then(Value::as_i64));
    let until = fmt_ms(zone, p.get("expires_at").and_then(Value::as_i64));
    let label = text(p, "label");
    let user = text(p, "user");
    let reason = text(p, "reason");
    let nas = text(p, "nas");
    let result = text(p, "result");
    let kinds = text(p, "kinds");
    let days = text(p, "days");
    let station = text(p, "calling_station");
    let name = one_line(&cfg.vpn.display_name);
    let args: [(&str, &str); 14] = [
        ("name", &name),
        ("login", &login),
        ("label", &label),
        ("user", &user),
        ("at", &at),
        ("until", &until),
        ("reason", &reason),
        ("nas", &nas),
        ("result", &result),
        ("kinds", &kinds),
        ("days", &days),
        ("station", &station),
        ("link", &link),
        ("url", base.as_str()),
    ];
    let subject = one_line(&t.fmt(&format!("mail-{event}-subject"), &args));
    let mut body = t.fmt(&format!("mail-{event}-body"), &args);
    body.push_str("\n\n-- \n");
    body.push_str(&t.fmt("mail-footer", &args));
    body.push('\n');
    (subject, body)
}

/// The webhook body (Standard Webhooks payload structure: type, timestamp, data).
pub fn webhook_body(event: &str, created_at: i64, payload: &Value) -> Vec<u8> {
    json!({
        "type": event,
        "timestamp": rfc3339_ms(created_at),
        "data": payload,
    })
    .to_string()
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let utc = DisplayZone::utc();
        assert_eq!(fmt_ms(&utc, Some(0)), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_ms(&utc, None), "-");
        assert_eq!(rfc3339_ms(1_614_265_330_123), "2021-02-25T15:02:10.123Z");
    }

    pub(crate) fn config() -> Config {
        toml::from_str(
            r#"
[server]
public_url = "https://vpn.example.com"
[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]
[storage]
url = "sqlite::memory:"
[crypto]
primary = "k1"
keys_env = "K"
[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"
"#,
        )
        .unwrap()
    }

    /// Every event renders in every language, with its values and without anything that is
    /// not a listed field (a secret slipped into a payload would not be shown).
    #[test]
    fn every_event_renders_without_extra_fields() {
        let cfg = config();
        let payload = json!({
            "device_id": "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "login_name": "alice+k7mq@vpn.example.com",
            "label": "Alice's phone",
            "user": "alice",
            "at": 1_800_000_000_000i64,
            "expires_at": 1_800_086_400_000i64,
            "reason": "user",
            "nas": "gw1",
            "result": "timeout",
            "kinds": ["country_change"],
            "days": 14,
            "calling_station": "198.51.100.23",
            "secret": "k7mq-x3ta-SECRET",
            "token": "PICKUP-TOKEN",
        });
        for locale in crate::i18n::LOCALES {
            for e in crate::outbox::ALL_EVENTS {
                let name = crate::outbox::event_name(e);
                let (subject, body) = email(&cfg, locale, name, &payload);
                for text in [&subject, &body] {
                    assert!(!text.contains("mail-"), "{name}: {text}");
                    assert!(
                        !text.contains("SECRET") && !text.contains("PICKUP"),
                        "{name}: {text}"
                    );
                    assert!(!text.contains("{$"), "{name}: {text}");
                }
                assert!(subject.contains("Example VPN"), "{subject}");
                assert!(!subject.contains('\n'));
                assert!(body.contains("https://vpn.example.com/"), "{name}: {body}");
            }
        }
        let (_, body) = email(&cfg, crate::config::Locale::En, "device_issued", &payload);
        assert!(
            body.contains("/devices/0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b/review"),
            "{body}"
        );
        assert!(
            body.contains("2027-01-15 08:00 UTC") && body.contains("Alice's phone"),
            "{body}"
        );
        let (s, _) = email(&cfg, crate::config::Locale::Ja, "credential_expiring", &payload);
        assert!(s.contains("14"), "{s}");

        let mut tokyo = cfg.clone();
        tokyo.ui.time_zone = DisplayZone::parse("Asia/Tokyo").unwrap();
        let (_, body) = email(&tokyo, crate::config::Locale::Ja, "device_issued", &payload);
        assert!(body.contains("2027-01-15 17:00 JST"), "{body}");
    }

    #[test]
    fn control_characters_never_reach_a_header() {
        assert_eq!(one_line("a\r\nBcc: x@example.com"), "a  Bcc: x@example.com");
    }
}
