/*
 * chrono-ikepass
 * packet.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! RFC 5176 Disconnect-Request / ACK / NAK encoding (design §2.8, §9).
//!
//! Only what ikepass sends and reads back:
//! - request: User-Name, Acct-Session-Id, Event-Timestamp, Message-Authenticator
//! - reply: Disconnect-ACK / Disconnect-NAK and its Error-Cause
//!
//! Request Authenticator (RFC 5176 §3.5, as for Accounting-Request in RFC 2866):
//! `MD5(Code | Identifier | Length | 16 zero octets | Attributes | Secret)`.
//! Message-Authenticator (RFC 3579 §3.2, RFC 5176 §3.2): HMAC-MD5 keyed with the secret
//! over the packet with the authenticator field zeroed and the attribute value zeroed,
//! computed before the Request Authenticator (as `FreeRADIUS` and strongSwan do).

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use subtle::ConstantTimeEq;

pub const DISCONNECT_REQUEST: u8 = 40;
pub const DISCONNECT_ACK: u8 = 41;
pub const DISCONNECT_NAK: u8 = 42;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_ACCT_SESSION_ID: u8 = 44;
pub const ATTR_EVENT_TIMESTAMP: u8 = 55;
pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;
pub const ATTR_ERROR_CAUSE: u8 = 101;

/// RFC 5176 §3.5 Error-Cause "Session-Context-Not-Found".
pub const ERROR_SESSION_CONTEXT_NOT_FOUND: u32 = 503;

const HEADER_LEN: usize = 20;
const AUTH_RANGE: std::ops::Range<usize> = 4..20;
const MAX_PACKET: usize = 4096;
const MAX_VALUE: usize = 253;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    #[error("attribute value longer than 253 octets")]
    ValueTooLong,
    #[error("packet is malformed")]
    Malformed,
    #[error("unexpected code {0}")]
    UnexpectedCode(u8),
    #[error("identifier does not match the request")]
    WrongIdentifier,
    #[error("authenticator does not verify")]
    BadAuthenticator,
    #[error("Message-Authenticator does not verify")]
    BadMessageAuthenticator,
}

/// What goes into one Disconnect-Request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disconnect<'a> {
    pub identifier: u8,
    pub user_name: &'a str,
    pub acct_session_id: Option<&'a str>,
    /// Seconds since the Unix epoch (RFC 5176 §3.5 replay protection).
    pub event_timestamp: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply {
    Ack,
    Nak { error_cause: Option<u32> },
}

fn push_attr(out: &mut Vec<u8>, kind: u8, value: &[u8]) -> Result<(), PacketError> {
    if value.len() > MAX_VALUE {
        return Err(PacketError::ValueTooLong);
    }
    out.push(kind);
    out.push(u8::try_from(value.len() + 2).map_err(|_| PacketError::ValueTooLong)?);
    out.extend_from_slice(value);
    Ok(())
}

#[expect(clippy::expect_used, reason = "HMAC accepts a key of any length")]
fn hmac_md5(secret: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn md5_with_secret(data: &[u8], secret: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.update(secret);
    h.finalize().into()
}

/// Builds a signed Disconnect-Request. Deterministic for the same input.
pub fn build_disconnect(req: &Disconnect<'_>, secret: &[u8]) -> Result<Vec<u8>, PacketError> {
    let mut p = vec![DISCONNECT_REQUEST, req.identifier, 0, 0];
    p.extend_from_slice(&[0u8; 16]);
    push_attr(&mut p, ATTR_USER_NAME, req.user_name.as_bytes())?;
    if let Some(id) = req.acct_session_id {
        push_attr(&mut p, ATTR_ACCT_SESSION_ID, id.as_bytes())?;
    }
    push_attr(&mut p, ATTR_EVENT_TIMESTAMP, &req.event_timestamp.to_be_bytes())?;
    let ma_at = p.len() + 2;
    push_attr(&mut p, ATTR_MESSAGE_AUTHENTICATOR, &[0u8; 16])?;
    let len = u16::try_from(p.len()).map_err(|_| PacketError::ValueTooLong)?;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    let ma = hmac_md5(secret, &p);
    p[ma_at..ma_at + 16].copy_from_slice(&ma);
    let auth = md5_with_secret(&p, secret);
    p[AUTH_RANGE].copy_from_slice(&auth);
    Ok(p)
}

/// Splits a packet into its attributes after checking the header length.
fn attributes(p: &[u8]) -> Result<Vec<(u8, std::ops::Range<usize>)>, PacketError> {
    if p.len() < HEADER_LEN || p.len() > MAX_PACKET {
        return Err(PacketError::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if len != p.len() {
        return Err(PacketError::Malformed);
    }
    let mut out = Vec::new();
    let mut i = HEADER_LEN;
    while i < len {
        if i + 2 > len {
            return Err(PacketError::Malformed);
        }
        let alen = usize::from(p[i + 1]);
        if alen < 2 || i + alen > len {
            return Err(PacketError::Malformed);
        }
        out.push((p[i], i + 2..i + alen));
        i += alen;
    }
    Ok(out)
}

/// Checks a Message-Authenticator if present: HMAC-MD5 over `p` with the authenticator
/// field replaced by `auth_field` and the attribute value zeroed.
fn check_message_authenticator(
    p: &[u8],
    attrs: &[(u8, std::ops::Range<usize>)],
    auth_field: &[u8; 16],
    secret: &[u8],
) -> Result<bool, PacketError> {
    let Some((_, r)) = attrs.iter().find(|(k, _)| *k == ATTR_MESSAGE_AUTHENTICATOR) else {
        return Ok(false);
    };
    if r.len() != 16 {
        return Err(PacketError::Malformed);
    }
    let mut copy = p.to_vec();
    copy[AUTH_RANGE].copy_from_slice(auth_field);
    copy[r.clone()].fill(0);
    let want = hmac_md5(secret, &copy);
    if bool::from(want.ct_eq(&p[r.clone()])) {
        Ok(true)
    } else {
        Err(PacketError::BadMessageAuthenticator)
    }
}

/// Verifies a Disconnect-/CoA-Request as a NAS would (used to cross-check other
/// implementations' packets in tests). Returns whether a Message-Authenticator was present.
pub fn verify_request(p: &[u8], secret: &[u8]) -> Result<bool, PacketError> {
    let attrs = attributes(p)?;
    let mut zeroed = p.to_vec();
    zeroed[AUTH_RANGE].fill(0);
    let want = md5_with_secret(&zeroed, secret);
    if !bool::from(want.ct_eq(&p[AUTH_RANGE])) {
        return Err(PacketError::BadAuthenticator);
    }
    check_message_authenticator(p, &attrs, &[0u8; 16], secret)
}

/// Verifies and decodes the NAS's answer to `request`.
pub fn parse_reply(resp: &[u8], request: &[u8], secret: &[u8]) -> Result<Reply, PacketError> {
    if request.len() < HEADER_LEN {
        return Err(PacketError::Malformed);
    }
    let attrs = attributes(resp)?;
    let code = resp[0];
    if code != DISCONNECT_ACK && code != DISCONNECT_NAK {
        return Err(PacketError::UnexpectedCode(code));
    }
    if resp[1] != request[1] {
        return Err(PacketError::WrongIdentifier);
    }
    let req_auth: [u8; 16] = request[AUTH_RANGE]
        .try_into()
        .map_err(|_| PacketError::Malformed)?;
    // Response Authenticator = MD5(Code | Identifier | Length | Request Authenticator | Attributes | Secret).
    let mut with_req = resp.to_vec();
    with_req[AUTH_RANGE].copy_from_slice(&req_auth);
    let want = md5_with_secret(&with_req, secret);
    if !bool::from(want.ct_eq(&resp[AUTH_RANGE])) {
        return Err(PacketError::BadAuthenticator);
    }
    check_message_authenticator(resp, &attrs, &req_auth, secret)?;
    if code == DISCONNECT_ACK {
        return Ok(Reply::Ack);
    }
    let error_cause = attrs
        .iter()
        .find(|(k, r)| *k == ATTR_ERROR_CAUSE && r.len() == 4)
        .map(|(_, r)| {
            u32::from_be_bytes([
                resp[r.start],
                resp[r.start + 1],
                resp[r.start + 2],
                resp[r.start + 3],
            ])
        });
    Ok(Reply::Nak { error_cause })
}

/// Builds a signed reply (the NAS side). Used by tests and the fake NAS.
pub fn build_reply(
    request: &[u8],
    code: u8,
    error_cause: Option<u32>,
    message_authenticator: bool,
    secret: &[u8],
) -> Result<Vec<u8>, PacketError> {
    if request.len() < HEADER_LEN {
        return Err(PacketError::Malformed);
    }
    let req_auth: [u8; 16] = request[AUTH_RANGE]
        .try_into()
        .map_err(|_| PacketError::Malformed)?;
    let mut p = vec![code, request[1], 0, 0];
    p.extend_from_slice(&req_auth);
    if let Some(c) = error_cause {
        push_attr(&mut p, ATTR_ERROR_CAUSE, &c.to_be_bytes())?;
    }
    let ma_at = p.len() + 2;
    if message_authenticator {
        push_attr(&mut p, ATTR_MESSAGE_AUTHENTICATOR, &[0u8; 16])?;
    }
    let len = u16::try_from(p.len()).map_err(|_| PacketError::ValueTooLong)?;
    p[2..4].copy_from_slice(&len.to_be_bytes());
    if message_authenticator {
        let ma = hmac_md5(secret, &p);
        p[ma_at..ma_at + 16].copy_from_slice(&ma);
    }
    let auth = md5_with_secret(&p, secret);
    p[AUTH_RANGE].copy_from_slice(&auth);
    Ok(p)
}

/// Decoded attributes of a request (tests and diagnostics).
pub fn request_fields(p: &[u8]) -> Result<Vec<(u8, Vec<u8>)>, PacketError> {
    Ok(attributes(p)?
        .into_iter()
        .map(|(k, r)| (k, p[r].to_vec()))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"dae-secret-0123456789";

    fn sample() -> Disconnect<'static> {
        Disconnect {
            identifier: 0x2a,
            user_name: "alice+k7mq@vpn.example.com",
            acct_session_id: Some("5f3a0b7c-00000001"),
            event_timestamp: 1_795_000_000,
        }
    }

    /// `sample()` computed independently with Python's hashlib / hmac.
    const SAMPLE_HEX: &str = concat!(
        "282a005b",
        "ffd525ce22a353798ed5b42dc28261bc",
        "011c616c6963652b6b376d714076706e2e6578616d706c652e636f6d",
        "2c1335663361306237632d3030303030303031",
        "37066afd86c0",
        "50128f7db4b44848560e31a917e80636a769",
    );

    /// The same request sent by `FreeRADIUS` 3.2.10 `radclient -i 42 ... disconnect` with the
    /// secret `it-dae-secret-0123456789` (captured in the M3 IKE integration test).
    const RADCLIENT_HEX: &str = concat!(
        "282a005b",
        "e9c0ff8ddd53df7f648df62a595c172a",
        "011c616c6963652b6b376d714076706e2e6578616d706c652e636f6d",
        "2c1335663361306237632d3030303030303031",
        "37066afd86c0",
        "5012103c96cc3aa281fc142aec9075ef341f",
    );

    #[test]
    fn matches_radclient() {
        let theirs = unhex(RADCLIENT_HEX);
        let secret = b"it-dae-secret-0123456789";
        assert_eq!(verify_request(&theirs, secret), Ok(true));
        assert_eq!(build_disconnect(&sample(), secret).unwrap(), theirs);
    }

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s.replace(' ', "")).unwrap()
    }

    #[test]
    fn layout_and_lengths() {
        let p = build_disconnect(&sample(), SECRET).unwrap();
        assert_eq!(p[0], DISCONNECT_REQUEST);
        assert_eq!(p[1], 0x2a);
        assert_eq!(usize::from(u16::from_be_bytes([p[2], p[3]])), p.len());
        let f = request_fields(&p).unwrap();
        let kinds: Vec<u8> = f.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            kinds,
            [
                ATTR_USER_NAME,
                ATTR_ACCT_SESSION_ID,
                ATTR_EVENT_TIMESTAMP,
                ATTR_MESSAGE_AUTHENTICATOR
            ]
        );
        assert_eq!(f[0].1, b"alice+k7mq@vpn.example.com");
        assert_eq!(f[2].1, 1_795_000_000u32.to_be_bytes());
        assert_eq!(verify_request(&p, SECRET), Ok(true));
        assert_eq!(verify_request(&p, b"other"), Err(PacketError::BadAuthenticator));
        // Deterministic: a retransmission is byte-identical.
        assert_eq!(p, build_disconnect(&sample(), SECRET).unwrap());
    }

    #[test]
    fn fixed_vector() {
        let p = build_disconnect(&sample(), SECRET).unwrap();
        assert_eq!(hex::encode(&p), hex::encode(unhex(SAMPLE_HEX)));
    }

    #[test]
    fn tampering_is_detected() {
        let p = build_disconnect(&sample(), SECRET).unwrap();
        let mut t = p.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert_eq!(verify_request(&t, SECRET), Err(PacketError::BadAuthenticator));
        // Re-sign the authenticator only: the Message-Authenticator still catches it.
        let mut t = p.clone();
        t[24] ^= 1; // inside User-Name
        t[AUTH_RANGE].fill(0);
        let auth = md5_with_secret(&t, SECRET);
        t[AUTH_RANGE].copy_from_slice(&auth);
        assert_eq!(
            verify_request(&t, SECRET),
            Err(PacketError::BadMessageAuthenticator)
        );
    }

    #[test]
    fn replies_round_trip() {
        let req = build_disconnect(&sample(), SECRET).unwrap();
        for ma in [false, true] {
            let ack = build_reply(&req, DISCONNECT_ACK, None, ma, SECRET).unwrap();
            assert_eq!(parse_reply(&ack, &req, SECRET), Ok(Reply::Ack));
            let nak = build_reply(&req, DISCONNECT_NAK, Some(503), ma, SECRET).unwrap();
            assert_eq!(
                parse_reply(&nak, &req, SECRET),
                Ok(Reply::Nak {
                    error_cause: Some(503)
                })
            );
        }
        let nak = build_reply(&req, DISCONNECT_NAK, None, false, SECRET).unwrap();
        assert_eq!(
            parse_reply(&nak, &req, SECRET),
            Ok(Reply::Nak { error_cause: None })
        );
    }

    #[test]
    fn bad_replies() {
        let req = build_disconnect(&sample(), SECRET).unwrap();
        let ack = build_reply(&req, DISCONNECT_ACK, None, true, SECRET).unwrap();
        assert_eq!(
            parse_reply(&ack, &req, b"wrong-secret"),
            Err(PacketError::BadAuthenticator)
        );
        let mut other = sample();
        other.identifier = 7;
        let other_req = build_disconnect(&other, SECRET).unwrap();
        assert_eq!(
            parse_reply(&ack, &other_req, SECRET),
            Err(PacketError::WrongIdentifier)
        );
        let coa_ack = build_reply(&req, 44, None, false, SECRET).unwrap();
        assert_eq!(
            parse_reply(&coa_ack, &req, SECRET),
            Err(PacketError::UnexpectedCode(44))
        );
        let mut short = ack.clone();
        short.truncate(19);
        assert_eq!(parse_reply(&short, &req, SECRET), Err(PacketError::Malformed));
        let mut bad_len = ack.clone();
        bad_len[3] = bad_len[3].wrapping_add(1);
        assert_eq!(parse_reply(&bad_len, &req, SECRET), Err(PacketError::Malformed));
        // Message-Authenticator forged with a wrong key but a valid Response Authenticator.
        let mut forged = ack.clone();
        let n = forged.len();
        forged[n - 16..].fill(0x55);
        forged[AUTH_RANGE].copy_from_slice(&req[AUTH_RANGE]);
        let auth = md5_with_secret(&forged, SECRET);
        forged[AUTH_RANGE].copy_from_slice(&auth);
        assert_eq!(
            parse_reply(&forged, &req, SECRET),
            Err(PacketError::BadMessageAuthenticator)
        );
    }

    #[test]
    fn long_values_are_refused() {
        let name = "x".repeat(254);
        let r = Disconnect {
            user_name: &name,
            ..sample()
        };
        assert_eq!(build_disconnect(&r, SECRET), Err(PacketError::ValueTooLong));
    }
}
