/*
 * chrono-ikepass
 * secret.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Device secret and login suffix generation (design §5.2).

use std::fmt;

use secrecy::{ExposeSecret, SecretString};

/// 31 characters; `0 o 1 l i` are excluded to avoid misreading.
pub const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";
/// Random characters in a device secret (hyphens excluded).
pub const SECRET_CHARS: usize = 24;
/// Characters per hyphen-separated group.
pub const GROUP_LEN: usize = 4;
/// Length of the displayed secret including hyphens.
pub const SECRET_DISPLAY_LEN: usize = SECRET_CHARS + SECRET_CHARS / GROUP_LEN - 1;
/// Characters in a login name suffix.
pub const SUFFIX_LEN: usize = 4;

// Largest multiple of 31 that fits in a byte; bytes at or above it are rejected
// so that `b % 31` stays uniform.
const REJECT_AT: u8 = (256 / ALPHABET.len() * ALPHABET.len()) as u8;

#[derive(Debug, thiserror::Error)]
#[error("operating system random number generator failed: {0}")]
pub struct RngError(String);

/// Fills `out` with characters drawn uniformly from [`ALPHABET`] using the OS CSPRNG.
fn fill_from_alphabet(out: &mut [u8]) -> Result<(), RngError> {
    let mut pool = zeroize::Zeroizing::new([0u8; 64]);
    let mut filled = 0;
    while filled < out.len() {
        getrandom::fill(pool.as_mut()).map_err(|e| RngError(e.to_string()))?;
        for &b in pool.iter() {
            if b >= REJECT_AT {
                continue;
            }
            out[filled] = ALPHABET[usize::from(b) % ALPHABET.len()];
            filled += 1;
            if filled == out.len() {
                break;
            }
        }
    }
    Ok(())
}

/// A device secret in display form (`xxxx-xxxx-xxxx-xxxx-xxxx-xxxx`).
///
/// The hyphens are part of the secret: `MSCHAPv2` is challenge/response, so the
/// server cannot normalise what the user typed.
pub struct DeviceSecret(SecretString);

impl DeviceSecret {
    pub fn generate() -> Result<Self, RngError> {
        let mut raw = zeroize::Zeroizing::new([0u8; SECRET_CHARS]);
        fill_from_alphabet(raw.as_mut())?;
        let mut s = String::with_capacity(SECRET_DISPLAY_LEN);
        for (i, chunk) in raw.chunks(GROUP_LEN).enumerate() {
            if i > 0 {
                s.push('-');
            }
            // Alphabet is ASCII, so each byte is one char.
            s.extend(chunk.iter().map(|&b| char::from(b)));
        }
        Ok(Self(SecretString::from(s)))
    }

    /// Returns true when `s` has the exact shape of a generated secret.
    pub fn is_well_formed(s: &str) -> bool {
        s.len() == SECRET_DISPLAY_LEN
            && s.bytes().enumerate().all(|(i, b)| {
                if (i + 1) % (GROUP_LEN + 1) == 0 {
                    b == b'-'
                } else {
                    ALPHABET.contains(&b)
                }
            })
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl fmt::Debug for DeviceSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceSecret([REDACTED])")
    }
}

/// Generates a login name suffix (not secret; unique per user).
pub fn generate_suffix() -> Result<String, RngError> {
    let mut raw = [0u8; SUFFIX_LEN];
    fill_from_alphabet(&mut raw)?;
    Ok(raw.iter().map(|&b| char::from(b)).collect())
}

pub fn is_valid_suffix(s: &str) -> bool {
    s.len() == SUFFIX_LEN && s.bytes().all(|b| ALPHABET.contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alphabet_excludes_ambiguous_chars() {
        assert_eq!(ALPHABET.len(), 31);
        for c in b"0o1li" {
            assert!(!ALPHABET.contains(c));
        }
        let mut sorted = ALPHABET.to_vec();
        sorted.dedup();
        assert_eq!(sorted.len(), 31);
    }

    #[test]
    fn secret_has_expected_shape() {
        for _ in 0..200 {
            let s = DeviceSecret::generate().unwrap();
            assert_eq!(s.expose().len(), 29);
            assert!(DeviceSecret::is_well_formed(s.expose()), "{}", s.expose());
            assert_eq!(s.expose().matches('-').count(), 5);
        }
    }

    #[test]
    fn well_formed_rejects_variants() {
        assert!(DeviceSecret::is_well_formed("abcd-efgh-jkmn-pqrs-tuvw-xyz2"));
        assert!(!DeviceSecret::is_well_formed("abcdefghjkmnpqrstuvwxyz2"));
        assert!(!DeviceSecret::is_well_formed("abcd-efgh-jkmn-pqrs-tuvw-xyz0"));
        assert!(!DeviceSecret::is_well_formed("ABCD-efgh-jkmn-pqrs-tuvw-xyz2"));
        assert!(!DeviceSecret::is_well_formed("abcd-efgh-jkmn-pqrs-tuvwx-yz2"));
    }

    #[test]
    fn debug_does_not_leak() {
        let s = DeviceSecret::generate().unwrap();
        let dbg = format!("{s:?}");
        assert!(!dbg.contains(s.expose()));
        assert!(dbg.contains("REDACTED"));
    }

    #[test]
    fn secrets_differ() {
        let a = DeviceSecret::generate().unwrap();
        let b = DeviceSecret::generate().unwrap();
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn suffix_shape() {
        for _ in 0..200 {
            let s = generate_suffix().unwrap();
            assert!(is_valid_suffix(&s), "{s}");
        }
        assert!(!is_valid_suffix("k7m"));
        assert!(!is_valid_suffix("k7m0"));
    }

    #[test]
    fn distribution_is_roughly_uniform() {
        // 31 * 2000 draws; chi-square with 30 dof. 99.99th percentile is ~66.6.
        let n = 31 * 2000;
        let mut buf = vec![0u8; n];
        fill_from_alphabet(&mut buf).unwrap();
        let mut counts = [0u32; 31];
        for b in buf {
            let idx = ALPHABET.iter().position(|&a| a == b).unwrap();
            counts[idx] += 1;
        }
        let expected = 2000.0;
        let chi2: f64 = counts
            .iter()
            .map(|&c| {
                let d = f64::from(c) - expected;
                d * d / expected
            })
            .sum();
        assert!(chi2 < 80.0, "chi-square too high: {chi2} {counts:?}");
    }
}
