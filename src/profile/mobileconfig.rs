/*
 * chrono-ikepass
 * mobileconfig.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Apple configuration profile with a `com.apple.vpn.managed` `IKEv2` payload (design §7.2).
//!
//! Unsigned in v0.1 (N-10). The server is authenticated by `RemoteIdentifier` against the
//! public-CA certificate; no issuer CN is pinned (N-11).
//!
//! `PayloadIdentifier` comes from the rotation chain's first device (`lineage_id`): installing
//! a renewed profile replaces the old one, as Apple replaces an installed profile that has the
//! same identifier. The `PayloadUUID`s come from the device itself, so a renewed profile is a
//! new version of the same profile rather than the same bytes.

use plist::{Dictionary, Value};
use zeroize::Zeroizing;

use super::{Input, ProfileError, Rendered, file_stem, proposals as p, reverse_dns, stable_uuid};

pub const CONTENT_TYPE: &str = "application/x-apple-aspen-config";

fn dict(entries: Vec<(&str, Value)>) -> Value {
    let mut d = Dictionary::new();
    for (k, v) in entries {
        d.insert(k.to_owned(), v);
    }
    Value::Dictionary(d)
}

fn s(v: &str) -> Value {
    Value::String(v.to_owned())
}

fn i(v: i64) -> Value {
    Value::Integer(v.into())
}

fn sa_params(enc: &str, integ: &str, dh: i64, minutes: i64) -> Value {
    dict(vec![
        ("EncryptionAlgorithm", s(enc)),
        ("IntegrityAlgorithm", s(integ)),
        ("DiffieHellmanGroup", i(dh)),
        (
            "PostQuantumKeyExchangeMethods",
            Value::Array(p::APPLE_PQ_KE_METHODS.iter().map(|&m| i(m)).collect()),
        ),
        ("LifeTimeInMinutes", i(minutes)),
    ])
}

pub(super) fn render(input: &Input<'_>) -> Result<Rendered, ProfileError> {
    let vpn = input.vpn;
    let id = format!("{}.{}", reverse_dns(&vpn.domain), input.lineage_id.simple());
    let local = input.login_name.split('@').next().unwrap_or(input.login_name);

    let mut ikev2 = vec![
        ("RemoteAddress", s(&vpn.server_address)),
        ("RemoteIdentifier", s(&vpn.remote_identifier)),
        ("LocalIdentifier", s(input.login_name)),
        ("AuthenticationMethod", s("None")),
        ("ExtendedAuthEnabled", i(1)),
        ("AuthName", s(input.login_name)),
        ("AuthPassword", s(input.secret)),
        ("EnablePFS", i(1)),
        ("DeadPeerDetectionRate", s("Medium")),
        ("DisableMOBIKE", i(0)),
        ("EnableCertificateRevocationCheck", i(0)),
        (
            "AllowPostQuantumKeyExchangeFallback",
            i(p::APPLE_ALLOW_PQ_FALLBACK),
        ),
        (
            "IKESecurityAssociationParameters",
            sa_params(
                p::IKE_ENCRYPTION,
                p::IKE_INTEGRITY,
                p::IKE_DH_GROUP,
                p::IKE_LIFETIME_MINUTES,
            ),
        ),
        (
            "ChildSecurityAssociationParameters",
            sa_params(
                p::CHILD_ENCRYPTION,
                p::CHILD_INTEGRITY,
                p::CHILD_DH_GROUP,
                p::CHILD_LIFETIME_MINUTES,
            ),
        ),
    ];
    if vpn.on_demand {
        ikev2.push(("OnDemandEnabled", i(1)));
        ikev2.push((
            "OnDemandRules",
            Value::Array(vec![dict(vec![("Action", s("Connect"))])]),
        ));
    }
    if vpn.include_all_networks {
        ikev2.push(("IncludeAllNetworks", i(1)));
    }

    let vpn_payload = dict(vec![
        ("PayloadType", s("com.apple.vpn.managed")),
        ("PayloadVersion", i(1)),
        ("PayloadIdentifier", s(&format!("{id}.vpn"))),
        (
            "PayloadUUID",
            s(&stable_uuid(input.device_id, "vpn")
                .hyphenated()
                .to_string()
                .to_uppercase()),
        ),
        ("PayloadDisplayName", s(&vpn.display_name)),
        ("UserDefinedName", s(&vpn.display_name)),
        ("VPNType", s("IKEv2")),
        ("IKEv2", dict(ikev2)),
        ("IPv4", dict(vec![("OverridePrimary", i(0))])),
    ]);
    let root = dict(vec![
        ("PayloadType", s("Configuration")),
        ("PayloadVersion", i(1)),
        ("PayloadIdentifier", s(&id)),
        (
            "PayloadUUID",
            s(&stable_uuid(input.device_id, "root")
                .hyphenated()
                .to_string()
                .to_uppercase()),
        ),
        (
            "PayloadDisplayName",
            s(&format!("{} ({local})", vpn.display_name)),
        ),
        (
            "PayloadDescription",
            s(&input.t.fmt("profile-description", &[("login", input.login_name)])),
        ),
        ("PayloadRemovalDisallowed", Value::Boolean(false)),
        ("PayloadContent", Value::Array(vec![vpn_payload])),
    ]);

    let mut body = Zeroizing::new(Vec::with_capacity(4096));
    root.to_writer_xml_with_options(&mut *body, &plist::XmlWriteOptions::default().indent(b' ', 2))
        .map_err(|e| ProfileError(e.to_string()))?;
    body.push(b'\n');
    Ok(Rendered {
        content_type: CONTENT_TYPE,
        filename: format!("{}.mobileconfig", file_stem(input.login_name)),
        body,
    })
}

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;
    use crate::config::{Locale, VpnConfig};
    use crate::i18n::ui;

    fn vpn() -> VpnConfig {
        VpnConfig {
            domain: "vpn.example.com".into(),
            server_address: "vpn.example.com".into(),
            remote_identifier: "vpn.example.com".into(),
            display_name: "Example VPN".into(),
            on_demand: false,
            include_all_networks: false,
            windows_split_routes: Vec::new(),
            windows_embed_secret: true,
        }
    }

    const DEVICE: &str = "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";

    fn input<'a>(vpn: &'a VpnConfig, secret: &'a str) -> Input<'a> {
        let id = Uuid::parse_str(DEVICE).unwrap();
        Input {
            device_id: id,
            lineage_id: id,
            login_name: "alice+k7mq@vpn.example.com",
            secret,
            vpn,
            t: ui(Locale::En),
        }
    }

    const SECRET: &str = "abcd-efgh-jkmn-pqrs-tuvw-xyz2";

    #[test]
    fn snapshot_default() {
        let v = vpn();
        let r = render(&input(&v, SECRET)).unwrap();
        assert_eq!(r.content_type, "application/x-apple-aspen-config");
        assert_eq!(r.filename, "ikepass-alice-k7mq.mobileconfig");
        insta::assert_snapshot!(String::from_utf8(r.body.to_vec()).unwrap());
    }

    #[test]
    fn snapshot_on_demand_full_tunnel() {
        let mut v = vpn();
        v.on_demand = true;
        v.include_all_networks = true;
        let r = render(&input(&v, SECRET)).unwrap();
        insta::assert_snapshot!(String::from_utf8(r.body.to_vec()).unwrap());
    }

    #[test]
    fn parses_as_plist_with_expected_values() {
        let v = vpn();
        let r = render(&input(&v, SECRET)).unwrap();
        let parsed = plist::Value::from_reader_xml(r.body.as_slice()).unwrap();
        let root = parsed.as_dictionary().unwrap();
        assert_eq!(root["PayloadType"].as_string(), Some("Configuration"));
        assert_eq!(
            root["PayloadIdentifier"].as_string(),
            Some("com.example.vpn.0190a1b2c3d47e5f8a9b0c1d2e3f4a5b")
        );
        let content = root["PayloadContent"].as_array().unwrap();
        assert_eq!(content.len(), 1);
        let vpn = content[0].as_dictionary().unwrap();
        assert_eq!(vpn["VPNType"].as_string(), Some("IKEv2"));
        let ike = vpn["IKEv2"].as_dictionary().unwrap();
        assert_eq!(ike["AuthPassword"].as_string(), Some(SECRET));
        assert_eq!(ike["AuthName"].as_string(), Some("alice+k7mq@vpn.example.com"));
        assert_eq!(ike["RemoteIdentifier"].as_string(), Some("vpn.example.com"));
        assert_eq!(ike["AuthenticationMethod"].as_string(), Some("None"));
        assert!(!ike.contains_key("ServerCertificateIssuerCommonName"));
        assert!(!ike.contains_key("OnDemandEnabled"));
        let sa = ike["IKESecurityAssociationParameters"].as_dictionary().unwrap();
        assert_eq!(sa["EncryptionAlgorithm"].as_string(), Some("AES-256-GCM"));
        assert_eq!(sa["DiffieHellmanGroup"].as_signed_integer(), Some(20));
        // UUIDs are stable per device and distinct per payload.
        let again = render(&input(&v, SECRET)).unwrap();
        assert_eq!(again.body.as_slice(), r.body.as_slice());
        assert_ne!(root["PayloadUUID"], vpn["PayloadUUID"]);
    }

    #[test]
    fn escapes_markup_in_names() {
        let mut v = vpn();
        v.display_name = "A & B <VPN>".into();
        let r = render(&input(&v, SECRET)).unwrap();
        let text = String::from_utf8(r.body.to_vec()).unwrap();
        assert!(text.contains("A &amp; B &lt;VPN&gt;"));
        let parsed = plist::Value::from_reader_xml(r.body.as_slice()).unwrap();
        assert_eq!(
            parsed.as_dictionary().unwrap()["PayloadDisplayName"].as_string(),
            Some("A & B <VPN> (alice+k7mq)")
        );
    }

    /// A renewed device keeps the first device's `PayloadIdentifier` (so iOS / macOS replace
    /// the installed profile) but gets new `PayloadUUIDs` and the new credentials.
    #[test]
    fn rotation_keeps_identifier() {
        let v = vpn();
        let old = input(&v, SECRET);
        let old_r = render(&old).unwrap();
        let new_id = Uuid::parse_str("0190a1b3-0000-7000-8000-000000000001").unwrap();
        let new = Input {
            device_id: new_id,
            login_name: "alice+p2wd@vpn.example.com",
            ..input(&v, "zzzz-zzzz-zzzz-zzzz-zzzz-zzzz")
        };
        let new_r = render(&new).unwrap();
        let read = |b: &[u8]| {
            plist::Value::from_reader_xml(b)
                .unwrap()
                .into_dictionary()
                .unwrap()
        };
        let (a, b) = (read(&old_r.body), read(&new_r.body));
        assert_eq!(a["PayloadIdentifier"], b["PayloadIdentifier"]);
        assert_ne!(a["PayloadUUID"], b["PayloadUUID"]);
        let pa = a["PayloadContent"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap();
        let pb = b["PayloadContent"].as_array().unwrap()[0]
            .as_dictionary()
            .unwrap();
        assert_eq!(pa["PayloadIdentifier"], pb["PayloadIdentifier"]);
        assert_ne!(pa["PayloadUUID"], pb["PayloadUUID"]);
        let ib = pb["IKEv2"].as_dictionary().unwrap();
        assert_eq!(ib["AuthName"].as_string(), Some("alice+p2wd@vpn.example.com"));
        insta::assert_snapshot!(String::from_utf8(new_r.body.to_vec()).unwrap());
    }

    #[test]
    fn description_is_localised() {
        let v = vpn();
        let ja = Input {
            t: ui(Locale::Ja),
            ..input(&v, SECRET)
        };
        let parsed = plist::Value::from_reader_xml(render(&ja).unwrap().body.as_slice()).unwrap();
        let d = parsed.as_dictionary().unwrap()["PayloadDescription"]
            .as_string()
            .unwrap()
            .to_owned();
        assert!(d.starts_with("alice+k7mq@vpn.example.com の VPN の設定"), "{d}");
    }
}
