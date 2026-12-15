/*
 * chrono-ikepass
 * properties.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Property tests for the two parsers that read bytes from the network: the `rlm_rest` JSON
//! body (internal API) and the RFC 5176 DAE replies.

use ikepass::dae::packet::{self, DISCONNECT_ACK, DISCONNECT_NAK, Disconnect, PacketError, Reply};
use ikepass::radius::attrs::{Attrs, station_ip};
use proptest::prelude::*;
use serde_json::{Value, json};

const SECRET: &[u8] = b"dae-secret-0123456789";

fn json_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        any::<f64>()
            .prop_filter("finite", |f| f.is_finite())
            .prop_map(|f| json!(f)),
        ".{0,400}".prop_map(Value::String),
    ];
    leaf.prop_recursive(3, 32, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::hash_map(".{0,12}", inner, 0..6)
                .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Arbitrary bytes never panic the rlm_rest parser.
    #[test]
    fn attrs_parse_never_panics(body in prop::collection::vec(any::<u8>(), 0..2048)) {
        if let Ok(a) = Attrs::parse(&body) {
            let _ = (a.user_name(), a.int("Acct-Status-Type"), a.ip("Framed-IP-Address"));
        }
    }

    /// Any JSON object parses; text values never exceed a RADIUS attribute (253 bytes) and
    /// names match case-insensitively.
    #[test]
    fn attrs_values_are_bounded(
        name in "[A-Za-z][A-Za-z-]{0,20}",
        v in json_value(),
        others in prop::collection::hash_map("[A-Za-z-]{1,12}", json_value(), 0..4),
    ) {
        let mut obj: serde_json::Map<String, Value> = others.into_iter().collect();
        obj.insert(name.clone(), json!({"type": "string", "value": [v]}));
        let body = serde_json::to_vec(&Value::Object(obj)).unwrap();
        let a = Attrs::parse(&body).unwrap();
        for n in [name.clone(), name.to_ascii_uppercase(), name.to_ascii_lowercase()] {
            if let Some(s) = a.str(&n) {
                prop_assert!(s.len() <= 253);
                prop_assert!(!s.is_empty());
            }
        }
    }

    /// Non-objects are refused, never accepted as empty attributes.
    #[test]
    fn attrs_non_objects_are_refused(v in json_value().prop_filter("not an object", |v| !v.is_object())) {
        prop_assert!(Attrs::parse(&serde_json::to_vec(&v).unwrap()).is_err());
    }

    #[test]
    fn station_ip_never_panics(s in ".{0,64}") {
        let _ = station_ip(&s);
    }

    /// Arbitrary bytes as a reply never panic and are never accepted.
    #[test]
    fn dae_reply_garbage_is_refused(
        resp in prop::collection::vec(any::<u8>(), 0..600),
        id in any::<u8>(),
    ) {
        let req = packet::build_disconnect(&request(id, "alice@vpn.example.com", None), SECRET).unwrap();
        prop_assert!(packet::parse_reply(&resp, &req, SECRET).is_err());
        let _ = packet::request_fields(&resp);
        let _ = packet::verify_request(&resp, SECRET);
    }

    /// Requests built from any user name and session id verify, and their attributes decode
    /// back to the input.
    #[test]
    fn dae_request_round_trip(
        id in any::<u8>(),
        user in "[ -~]{1,253}",
        session in proptest::option::of("[ -~]{1,253}"),
        ts in any::<u32>(),
    ) {
        let d = Disconnect { identifier: id, user_name: &user, acct_session_id: session.as_deref(), event_timestamp: ts };
        let p = packet::build_disconnect(&d, SECRET).unwrap();
        prop_assert_eq!(packet::verify_request(&p, SECRET), Ok(true));
        prop_assert_eq!(packet::verify_request(&p, b"another-secret"), Err(PacketError::BadAuthenticator));
        let f = packet::request_fields(&p).unwrap();
        prop_assert_eq!(&f[0], &(packet::ATTR_USER_NAME, user.as_bytes().to_vec()));
        if let Some(s) = &session {
            prop_assert_eq!(&f[1], &(packet::ATTR_ACCT_SESSION_ID, s.as_bytes().to_vec()));
        }
    }

    /// Over-long values are refused instead of producing a corrupt packet.
    #[test]
    fn dae_long_values_are_refused(user in "[a-z]{254,300}") {
        prop_assert_eq!(
            packet::build_disconnect(&request(1, &user, None), SECRET),
            Err(PacketError::ValueTooLong)
        );
    }

    /// A signed reply decodes; flipping any single bit makes it fail.
    #[test]
    fn dae_reply_tamper_is_detected(
        id in any::<u8>(),
        nak in any::<bool>(),
        cause in proptest::option::of(any::<u32>()),
        with_ma in any::<bool>(),
        bit in any::<prop::sample::Index>(),
    ) {
        let req = packet::build_disconnect(&request(id, "alice@vpn.example.com", Some("s-1")), SECRET).unwrap();
        let code = if nak { DISCONNECT_NAK } else { DISCONNECT_ACK };
        let cause = if nak { cause } else { None };
        let reply = packet::build_reply(&req, code, cause, with_ma, SECRET).unwrap();
        let want = if nak { Reply::Nak { error_cause: cause } } else { Reply::Ack };
        prop_assert_eq!(packet::parse_reply(&reply, &req, SECRET), Ok(want));
        prop_assert!(packet::parse_reply(&reply, &req, b"another-secret").is_err());

        let mut bad = reply.clone();
        let i = bit.index(bad.len() * 8);
        bad[i / 8] ^= 1 << (i % 8);
        prop_assert!(packet::parse_reply(&bad, &req, SECRET).is_err(), "bit {i} flipped and still accepted");
    }
}

fn request<'a>(id: u8, user: &'a str, session: Option<&'a str>) -> Disconnect<'a> {
    Disconnect {
        identifier: id,
        user_name: user,
        acct_session_id: session,
        event_timestamp: 1_795_000_000,
    }
}
