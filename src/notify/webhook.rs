/*
 * chrono-ikepass
 * webhook.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Webhook delivery with Standard Webhooks signatures (design §8.6).
//!
//! `webhook-signature = v1,<base64(HMAC-SHA256(key, "{id}.{timestamp}.{body}"))>`. A secret
//! written as `whsec_<base64>` is decoded to the key bytes as the specification describes;
//! any other string is used as the key bytes as is.
//! <https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md>

use std::fmt;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use url::Url;
use zeroize::Zeroizing;

pub const SECRET_PREFIX: &str = "whsec_";

/// Key bytes from the configured secret.
pub fn key_from_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    match secret.strip_prefix(SECRET_PREFIX) {
        Some(b64) => {
            // Padding optional, as the reference libraries accept.
            const LENIENT: GeneralPurpose = GeneralPurpose::new(
                &alphabet::STANDARD,
                GeneralPurposeConfig::new()
                    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                    .with_decode_allow_trailing_bits(true),
            );
            let key = LENIENT
                .decode(b64)
                .map_err(|_| "a secret starting with whsec_ must continue in base64".to_owned())?;
            if key.len() < 16 {
                return Err("the whsec_ secret must decode to at least 16 bytes".into());
            }
            Ok(Zeroizing::new(key))
        }
        None => Ok(Zeroizing::new(secret.as_bytes().to_vec())),
    }
}

/// `v1,<base64 signature>` over `{msg_id}.{timestamp}.{body}`.
#[expect(clippy::expect_used, reason = "HMAC accepts a key of any length")]
pub fn sign(key: &[u8], msg_id: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(msg_id.as_bytes());
    mac.update(b".");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("v1,{}", STANDARD.encode(mac.finalize().into_bytes()))
}

/// One configured endpoint. `Debug` hides the key and everything of the URL but its host
/// (webhook URLs often carry a token in the path).
pub struct Target {
    pub url: Url,
    key: Zeroizing<Vec<u8>>,
}

impl Target {
    pub fn new(url: Url, key: Zeroizing<Vec<u8>>) -> Self {
        Self { url, key }
    }

    pub fn sign(&self, msg_id: &str, timestamp: i64, body: &[u8]) -> String {
        sign(&self.key, msg_id, timestamp, body)
    }
}

/// The URL's host only, for logs and audit rows.
pub fn host_of(url: &str) -> String {
    Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_else(|| "invalid".into())
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("host", &self.url.host_str())
            .field("key", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The vector of the Standard Webhooks reference libraries
    /// (`libraries/python/tests/test_webhooks.py` and the other languages).
    #[test]
    fn standard_webhooks_vector() {
        let key = key_from_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw").unwrap();
        let sig = sign(
            &key,
            "msg_p5jXN8AQM9LWM0D4loKWxJek",
            1_614_265_330,
            br#"{"test": 2432232314}"#,
        );
        assert_eq!(sig, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=");
        // Binary payload vector from the same tests.
        let bytes: Vec<u8> = (0..=255u8).collect();
        assert_eq!(
            sign(&key, "msg_p5jXN8AQM9LWM0D4loKWxJek", 1_614_265_330, &bytes),
            "v1,sEcZ042G8Crqgxbybb3y0eDxQR3TcfYsk11I1XULhSI="
        );
    }

    #[test]
    fn secrets() {
        assert_eq!(
            &*key_from_secret("plain-secret-0123").unwrap(),
            b"plain-secret-0123"
        );
        assert!(key_from_secret("whsec_not base64!").is_err());
        assert!(key_from_secret("whsec_AAAA").is_err());
        // Missing padding is tolerated, as the reference libraries do.
        assert_eq!(
            key_from_secret("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaS")
                .unwrap()
                .len(),
            23
        );
    }

    #[test]
    fn debug_and_host_hide_secrets() {
        let t = Target::new(
            "https://hooks.example.com/T000/B000/XXXXsecretpath"
                .parse()
                .unwrap(),
            Zeroizing::new(b"key-bytes-0123456789".to_vec()),
        );
        let d = format!("{t:?}");
        assert!(!d.contains("secretpath") && !d.contains("key-bytes"), "{d}");
        assert_eq!(host_of(t.url.as_str()), "hooks.example.com");
    }
}
