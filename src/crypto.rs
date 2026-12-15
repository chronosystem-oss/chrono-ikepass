/*
 * chrono-ikepass
 * crypto.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! AES-256-GCM keyring for data at rest (design §5.3).
//!
//! New data is sealed with the primary key; older keys only decrypt.

use std::collections::BTreeMap;
use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
const KEY_PREFIX: &str = "base64:";

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("key id {0:?} must match [A-Za-z0-9_-]{{1,32}}")]
    InvalidKeyId(String),
    #[error("key {0:?}: value must be \"base64:<32 bytes>\"")]
    InvalidKeyMaterial(String),
    #[error("primary key {0:?} is not in the keyring")]
    MissingPrimary(String),
    #[error("keyring is empty")]
    Empty,
    #[error("key {0:?} is not in the keyring")]
    UnknownKey(String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key, AAD mismatch or tampered data)")]
    Decrypt,
    #[error("random number generator failed")]
    Rng,
    #[error("nonce must be {NONCE_LEN} bytes")]
    BadNonce,
}

pub fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

struct DataKey(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for DataKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DataKey([REDACTED])")
    }
}

/// Ciphertext plus what is needed to open it; maps to `*_ct`, `*_nonce`, `key_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; NONCE_LEN],
    pub key_id: String,
}

#[derive(Debug)]
pub struct Keyring {
    primary: String,
    keys: BTreeMap<String, DataKey>,
}

impl Keyring {
    /// Builds a keyring from `(id, "base64:...")` pairs.
    pub fn from_encoded<I, K, V>(primary: &str, entries: I) -> Result<Self, CryptoError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: AsRef<str>,
    {
        let mut keys = BTreeMap::new();
        for (id, value) in entries {
            let id = id.into();
            if !is_valid_key_id(&id) {
                return Err(CryptoError::InvalidKeyId(id));
            }
            let key =
                decode_key(value.as_ref()).ok_or_else(|| CryptoError::InvalidKeyMaterial(id.clone()))?;
            keys.insert(id, key);
        }
        if keys.is_empty() {
            return Err(CryptoError::Empty);
        }
        if !keys.contains_key(primary) {
            return Err(CryptoError::MissingPrimary(primary.to_owned()));
        }
        Ok(Self {
            primary: primary.to_owned(),
            keys,
        })
    }

    pub fn primary_id(&self) -> &str {
        &self.primary
    }

    pub fn key_ids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    pub fn seal(&self, device_id: Uuid, login_name: &str, plaintext: &[u8]) -> Result<Sealed, CryptoError> {
        self.seal_inner(device_id, login_name, None, plaintext)
    }

    /// Like [`Keyring::seal`] with a purpose label appended to the AAD, so a value sealed
    /// for one column cannot be swapped into another (e.g. a download payload vs the NT hash).
    pub fn seal_for(
        &self,
        purpose: &str,
        id: Uuid,
        label: &str,
        plaintext: &[u8],
    ) -> Result<Sealed, CryptoError> {
        self.seal_inner(id, label, Some(purpose), plaintext)
    }

    pub fn open_for(
        &self,
        purpose: &str,
        id: Uuid,
        label: &str,
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.open_inner(id, label, Some(purpose), sealed)
    }

    fn seal_inner(
        &self,
        device_id: Uuid,
        login_name: &str,
        purpose: Option<&str>,
        plaintext: &[u8],
    ) -> Result<Sealed, CryptoError> {
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Rng)?;
        let key_id = self.primary.clone();
        let cipher = self.cipher(&key_id)?;
        let aad = aad(device_id, login_name, &key_id, purpose);
        let ciphertext = cipher
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Encrypt)?;
        Ok(Sealed {
            ciphertext,
            nonce,
            key_id,
        })
    }

    pub fn open(
        &self,
        device_id: Uuid,
        login_name: &str,
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        self.open_inner(device_id, login_name, None, sealed)
    }

    fn open_inner(
        &self,
        device_id: Uuid,
        login_name: &str,
        purpose: Option<&str>,
        sealed: &Sealed,
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let cipher = self.cipher(&sealed.key_id)?;
        let aad = aad(device_id, login_name, &sealed.key_id, purpose);
        cipher
            .decrypt(
                &Nonce::from(sealed.nonce),
                Payload {
                    msg: &sealed.ciphertext,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }

    /// True when the value was sealed with a non-primary key and should be re-sealed.
    pub fn needs_reseal(&self, sealed: &Sealed) -> bool {
        sealed.key_id != self.primary
    }

    fn cipher(&self, key_id: &str) -> Result<Aes256Gcm, CryptoError> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| CryptoError::UnknownKey(key_id.to_owned()))?;
        Aes256Gcm::new_from_slice(key.0.as_ref()).map_err(|_| CryptoError::Encrypt)
    }
}

pub fn nonce_from_slice(b: &[u8]) -> Result<[u8; NONCE_LEN], CryptoError> {
    b.try_into().map_err(|_| CryptoError::BadNonce)
}

/// `device_id || len16(login_name) || login_name || len16(key_id) || key_id [|| len16(purpose) || purpose]`.
///
/// Length prefixes keep the concatenation unambiguous. The NT hash column has no purpose (M0 format).
fn aad(device_id: Uuid, login_name: &str, key_id: &str, purpose: Option<&str>) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 6 + login_name.len() + key_id.len());
    out.extend_from_slice(device_id.as_bytes());
    let parts = [Some(login_name), Some(key_id), purpose];
    for part in parts.into_iter().flatten().map(str::as_bytes) {
        let len = u16::try_from(part.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn decode_key(value: &str) -> Option<DataKey> {
    let b64 = value.trim().strip_prefix(KEY_PREFIX)?;
    let bytes = Zeroizing::new(base64::engine::general_purpose::STANDARD.decode(b64).ok()?);
    let arr: [u8; KEY_LEN] = bytes.as_slice().try_into().ok()?;
    Some(DataKey(Zeroizing::new(arr)))
}

/// Encodes key bytes in the format accepted by the key file.
pub fn encode_key(key: &[u8; KEY_LEN]) -> String {
    format!(
        "{KEY_PREFIX}{}",
        base64::engine::general_purpose::STANDARD.encode(key)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring() -> Keyring {
        Keyring::from_encoded(
            "k2",
            [("k1", encode_key(&[1u8; 32])), ("k2", encode_key(&[2u8; 32]))],
        )
        .unwrap()
    }

    #[test]
    fn seal_open_round_trip() {
        let r = ring();
        let id = Uuid::now_v7();
        let s = r
            .seal(id, "alice+k7mq@vpn.example.com", b"0123456789abcdef")
            .unwrap();
        assert_eq!(s.key_id, "k2");
        assert_eq!(s.ciphertext.len(), 16 + 16);
        let pt = r.open(id, "alice+k7mq@vpn.example.com", &s).unwrap();
        assert_eq!(pt.as_slice(), b"0123456789abcdef");
    }

    #[test]
    fn nonces_are_random() {
        let r = ring();
        let id = Uuid::now_v7();
        let a = r.seal(id, "a+aaaa@x.example", b"x").unwrap();
        let b = r.seal(id, "a+aaaa@x.example", b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn aad_mismatch_fails() {
        let r = ring();
        let id = Uuid::now_v7();
        let s = r.seal(id, "alice+k7mq@vpn.example.com", b"secret").unwrap();
        assert!(matches!(
            r.open(Uuid::now_v7(), "alice+k7mq@vpn.example.com", &s),
            Err(CryptoError::Decrypt)
        ));
        assert!(matches!(
            r.open(id, "bob+k7mq@vpn.example.com", &s),
            Err(CryptoError::Decrypt)
        ));
        let mut relabelled = s.clone();
        relabelled.key_id = "k1".into();
        assert!(matches!(
            r.open(id, "alice+k7mq@vpn.example.com", &relabelled),
            Err(CryptoError::Decrypt)
        ));
        let mut tampered = s;
        tampered.ciphertext[0] ^= 1;
        assert!(matches!(
            r.open(id, "alice+k7mq@vpn.example.com", &tampered),
            Err(CryptoError::Decrypt)
        ));
    }

    #[test]
    fn old_key_still_decrypts() {
        let old = Keyring::from_encoded("k1", [("k1", encode_key(&[1u8; 32]))]).unwrap();
        let id = Uuid::now_v7();
        let s = old.seal(id, "a+aaaa@x.example", b"v").unwrap();
        let new = ring();
        assert!(new.needs_reseal(&s));
        assert_eq!(new.open(id, "a+aaaa@x.example", &s).unwrap().as_slice(), b"v");
    }

    #[test]
    fn unknown_key_fails() {
        let r = ring();
        let s = Sealed {
            ciphertext: vec![0; 20],
            nonce: [0; 12],
            key_id: "k9".into(),
        };
        assert!(matches!(
            r.open(Uuid::now_v7(), "a", &s),
            Err(CryptoError::UnknownKey(_))
        ));
    }

    #[test]
    fn construction_errors() {
        assert!(matches!(
            Keyring::from_encoded("k1", Vec::<(String, String)>::new()),
            Err(CryptoError::Empty)
        ));
        assert!(matches!(
            Keyring::from_encoded("k9", [("k1", encode_key(&[1u8; 32]))]),
            Err(CryptoError::MissingPrimary(_))
        ));
        assert!(matches!(
            Keyring::from_encoded("k1", [("k1", "base64:AAAA")]),
            Err(CryptoError::InvalidKeyMaterial(_))
        ));
        assert!(matches!(
            Keyring::from_encoded("k1", [("k1", "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")]),
            Err(CryptoError::InvalidKeyMaterial(_))
        ));
        assert!(matches!(
            Keyring::from_encoded("bad id", [("bad id", encode_key(&[1u8; 32]))]),
            Err(CryptoError::InvalidKeyId(_))
        ));
    }

    #[test]
    fn debug_never_prints_key_material() {
        let r = ring();
        let dbg = format!("{r:?}");
        assert!(dbg.contains("REDACTED"));
        assert!(!dbg.contains("AQEB"));
        assert!(!dbg.contains("[1, 1"));
    }

    #[test]
    fn aad_is_unambiguous() {
        let id = Uuid::nil();
        assert_ne!(aad(id, "ab", "c", None), aad(id, "a", "bc", None));
        assert_ne!(aad(id, "a", "b", None), aad(id, "a", "b", Some("")));
    }

    #[test]
    fn purpose_separates_columns() {
        let r = ring();
        let id = Uuid::now_v7();
        let s = r.seal_for("download", id, "a+aaaa@x.example", b"v").unwrap();
        assert_eq!(
            r.open_for("download", id, "a+aaaa@x.example", &s)
                .unwrap()
                .as_slice(),
            b"v"
        );
        assert!(r.open(id, "a+aaaa@x.example", &s).is_err());
        assert!(r.open_for("idem", id, "a+aaaa@x.example", &s).is_err());
    }
}
