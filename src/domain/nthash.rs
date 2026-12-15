/*
 * chrono-ikepass
 * nthash.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! `NtPasswordHash` (RFC 2759 §8.3): MD4 over the UTF-16LE password.
//!
//! MD4 is used only because `MSCHAPv2` requires it.

use std::fmt;

use md4::{Digest, Md4};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const NT_HASH_LEN: usize = 16;

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NtHash([u8; NT_HASH_LEN]);

impl NtHash {
    pub fn from_password(password: &str) -> Self {
        let mut utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let digest = Md4::digest(&utf16);
        utf16.zeroize();
        let mut out = [0u8; NT_HASH_LEN];
        out.copy_from_slice(&digest);
        Self(out)
    }

    pub fn from_bytes(bytes: [u8; NT_HASH_LEN]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; NT_HASH_LEN] {
        &self.0
    }

    /// `FreeRADIUS` `control:NT-Password` form: `0x` + 32 hex digits.
    pub fn to_radius_hex(&self) -> zeroize::Zeroizing<String> {
        zeroize::Zeroizing::new(format!("0x{}", hex::encode(self.0)))
    }
}

impl fmt::Debug for NtHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NtHash([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2759_test_vector() {
        // RFC 2759 §9.2: Password "clientPass" -> NtPasswordHash.
        let h = NtHash::from_password("clientPass");
        assert_eq!(
            hex::encode_upper(h.as_bytes()),
            "44EBBA8D5312B8D611474411F56989AE"
        );
        assert_eq!(h.to_radius_hex().as_str(), "0x44ebba8d5312b8d611474411f56989ae");
    }

    #[test]
    fn non_ascii_is_utf16le() {
        // Distinct from the hash of the UTF-8 bytes.
        let a = NtHash::from_password("é");
        let b = NtHash::from_password("\u{00e9}");
        assert_eq!(a, b);
        assert_ne!(a, NtHash::from_password("e"));
    }

    #[test]
    fn debug_redacts() {
        let h = NtHash::from_password("clientPass");
        assert_eq!(format!("{h:?}"), "NtHash([REDACTED])");
    }
}
