/*
 * chrono-ikepass
 * attrs.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Request attributes as `rlm_rest` `body = 'json'` sends them (design §4.2).
//!
//! `FreeRADIUS` 3.2 sends `{"<Attr>": {"type": "...", "value": [...]}}`. Enumerated integers
//! arrive as their names (`"Start"`), other integers as JSON numbers, dates as text and
//! octets as raw bytes, so the body is not always valid UTF-8. Bare scalars and arrays are
//! accepted too. Attribute names are matched case-insensitively.

use std::collections::HashMap;
use std::net::IpAddr;

use serde_json::Value;

/// Longest value kept for a string attribute (RADIUS attributes carry at most 253 bytes).
const MAX_VALUE_LEN: usize = 253;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AttrError {
    #[error("body is not JSON")]
    NotJson,
    #[error("body is not a JSON object")]
    NotObject,
}

#[derive(Debug, Default, Clone)]
pub struct Attrs(HashMap<String, Vec<Value>>);

impl Attrs {
    pub fn parse(body: &[u8]) -> Result<Self, AttrError> {
        // Octet attributes (EAP-Message, Message-Authenticator) may be raw binary.
        let text = String::from_utf8_lossy(body);
        let root: Value = serde_json::from_str(&text).map_err(|_| AttrError::NotJson)?;
        let Value::Object(map) = root else {
            return Err(AttrError::NotObject);
        };
        let mut out = HashMap::with_capacity(map.len());
        for (name, v) in map {
            let values = match v {
                Value::Object(mut o) => match o.remove("value") {
                    Some(Value::Array(a)) => a,
                    Some(other) => vec![other],
                    None => Vec::new(),
                },
                Value::Array(a) => a,
                other => vec![other],
            };
            out.insert(name.to_ascii_lowercase(), values);
        }
        Ok(Self(out))
    }

    /// First value as text. Numbers are formatted; empty strings count as absent.
    pub fn str(&self, name: &str) -> Option<String> {
        let v = self.0.get(&name.to_ascii_lowercase())?.first()?;
        let s = match v {
            Value::String(s) => s.trim().to_owned(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            _ => return None,
        };
        if s.is_empty() {
            return None;
        }
        Some(truncate(s))
    }

    /// First value as an integer (a JSON number or a decimal string).
    pub fn int(&self, name: &str) -> Option<i64> {
        let v = self.0.get(&name.to_ascii_lowercase())?.first()?;
        match v {
            Value::Number(n) => n.as_i64(),
            Value::String(s) => s.trim().parse().ok(),
            _ => None,
        }
    }

    pub fn ip(&self, name: &str) -> Option<IpAddr> {
        self.str(name)?.parse().ok()
    }

    pub fn user_name(&self) -> Option<String> {
        self.str("User-Name")
    }
}

fn truncate(mut s: String) -> String {
    if s.len() > MAX_VALUE_LEN {
        let mut end = MAX_VALUE_LEN;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
    }
    s
}

/// strongSwan sends `Calling-Station-Id` as `198.51.100.23[4500]` (`station_id_with_port`).
pub fn station_ip(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    let host = match s.find('[') {
        Some(i) if s.ends_with(']') && i > 0 => &s[..i],
        _ => s,
    };
    host.trim_start_matches('[').trim_end_matches(']').parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Captured from `FreeRADIUS` 3.2.10 `rlm_rest` (accounting, `body = 'json'`).
    const CAPTURED: &str = r#"{"User-Name":{"type":"string","value":["alice+k7mq@vpn.example.com"]},"NAS-IP-Address":{"type":"ipaddr","value":["192.0.2.10"]},"Framed-IP-Address":{"type":"ipaddr","value":["10.64.10.5"]},"Class":{"type":"octets","value":["vg:staff"]},"NAS-Identifier":{"type":"string","value":["gw1"]},"NAS-Port-Type":{"type":"integer","value":["Virtual"]},"Acct-Status-Type":{"type":"integer","value":["Start"]},"Acct-Input-Octets":{"type":"integer","value":[705032704]},"Acct-Session-Id":{"type":"string","value":["5f2a-1"]},"Acct-Session-Time":{"type":"integer","value":[120]},"Event-Timestamp":{"type":"date","value":["Nov 18 2026 11:06:40 UTC"]}}"#;

    #[test]
    fn parses_the_rlm_rest_shape() {
        let a = Attrs::parse(CAPTURED.as_bytes()).unwrap();
        assert_eq!(a.user_name().as_deref(), Some("alice+k7mq@vpn.example.com"));
        assert_eq!(a.str("acct-status-type").as_deref(), Some("Start"));
        assert_eq!(a.int("Acct-Session-Time"), Some(120));
        assert_eq!(a.ip("NAS-IP-Address"), Some("192.0.2.10".parse().unwrap()));
        assert_eq!(a.str("Class").as_deref(), Some("vg:staff"));
        assert_eq!(a.str("Missing"), None);
    }

    #[test]
    fn tolerates_binary_octets_and_bare_values() {
        let mut body =
            br#"{"User-Name":"bob+abcd@vpn.example.com","EAP-Message":{"type":"octets","value":[""#.to_vec();
        // FreeRADIUS escapes control characters but sends bytes >= 0x80 raw.
        body.extend_from_slice(br"\u0002");
        body.extend_from_slice(&[0xff, 0xfe, 0x80]);
        body.extend_from_slice(br#""]},"Acct-Session-Time":["7"]}"#);
        let a = Attrs::parse(&body).unwrap();
        assert_eq!(a.user_name().as_deref(), Some("bob+abcd@vpn.example.com"));
        assert_eq!(a.int("Acct-Session-Time"), Some(7));
    }

    #[test]
    fn rejects_non_objects() {
        assert_eq!(Attrs::parse(b"not json").unwrap_err(), AttrError::NotJson);
        assert_eq!(Attrs::parse(b"[1,2]").unwrap_err(), AttrError::NotObject);
        assert_eq!(Attrs::parse(b"").unwrap_err(), AttrError::NotJson);
    }

    #[test]
    fn empty_and_long_values() {
        let a = Attrs::parse(br#"{"User-Name":{"value":["  "]},"X":{"value":[]}}"#).unwrap();
        assert_eq!(a.user_name(), None);
        assert_eq!(a.str("X"), None);
        let long = format!(r#"{{"User-Name":"{}"}}"#, "é".repeat(200));
        let a = Attrs::parse(long.as_bytes()).unwrap();
        assert!(a.user_name().unwrap().len() <= MAX_VALUE_LEN);
    }

    #[test]
    fn station_ids() {
        assert_eq!(
            station_ip("198.51.100.23[4500]"),
            Some("198.51.100.23".parse().unwrap())
        );
        assert_eq!(
            station_ip("198.51.100.23"),
            Some("198.51.100.23".parse().unwrap())
        );
        assert_eq!(
            station_ip("2001:db8::1[500]"),
            Some("2001:db8::1".parse().unwrap())
        );
        assert_eq!(station_ip("02-00-00-00-00-01"), None);
    }
}
