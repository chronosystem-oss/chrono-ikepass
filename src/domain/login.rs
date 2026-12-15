/*
 * chrono-ikepass
 * login.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Login names: `<login_base>+<suffix>@<vpn_domain>` (design §5.1).

use std::fmt;

use super::secret::is_valid_suffix;

pub const MAX_BASE_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoginError {
    #[error("login base is empty after normalisation")]
    EmptyBase,
    #[error("login base must match [a-z0-9._-]{{1,{MAX_BASE_LEN}}}")]
    InvalidBase,
    #[error("suffix must be 4 characters from the secret alphabet")]
    InvalidSuffix,
    #[error("invalid VPN domain")]
    InvalidDomain,
    #[error("login name must look like <base>+<suffix>@<domain>")]
    Malformed,
}

/// The per-user part of a login name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LoginBase(String);

impl LoginBase {
    /// Derives a base from an `IdP` claim (`preferred_username` or an email).
    ///
    /// Takes the local part of an email, drops a `+tag`, lowercases ASCII,
    /// removes characters outside `[a-z0-9._-]`, trims separators at both ends
    /// and truncates to [`MAX_BASE_LEN`].
    pub fn normalize(claim: &str) -> Result<Self, LoginError> {
        let local = claim.split('@').next().unwrap_or_default();
        let untagged = local.split('+').next().unwrap_or_default();
        let mut s: String = untagged
            .chars()
            .map(|c| c.to_ascii_lowercase())
            .filter(|c| is_base_char(*c))
            .collect();
        s.truncate(MAX_BASE_LEN);
        let trimmed = s.trim_matches(|c| matches!(c, '.' | '_' | '-'));
        if trimmed.is_empty() {
            return Err(LoginError::EmptyBase);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Accepts an already-normalised base (e.g. an administrator override).
    pub fn parse(s: &str) -> Result<Self, LoginError> {
        if s.is_empty()
            || s.len() > MAX_BASE_LEN
            || !s.chars().all(is_base_char)
            || s.starts_with(['.', '_', '-'])
            || s.ends_with(['.', '_', '-'])
        {
            return Err(LoginError::InvalidBase);
        }
        Ok(Self(s.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_base_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
}

/// Validates a DNS name used as the VPN domain (lowercase, LDH labels).
pub fn is_valid_domain(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

/// A full device login name, e.g. `alice+k7mq@vpn.example.com`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LoginName {
    full: String,
    plus: usize,
    at: usize,
}

impl LoginName {
    pub fn build(base: &LoginBase, suffix: &str, domain: &str) -> Result<Self, LoginError> {
        if !is_valid_suffix(suffix) {
            return Err(LoginError::InvalidSuffix);
        }
        if !is_valid_domain(domain) {
            return Err(LoginError::InvalidDomain);
        }
        let full = format!("{}+{}@{}", base.as_str(), suffix, domain);
        Self::parse(&full)
    }

    /// Parses a login name as received from RADIUS. Surrounding whitespace is
    /// trimmed and ASCII is lowercased; anything else must already be exact.
    pub fn parse(input: &str) -> Result<Self, LoginError> {
        let full = input.trim().to_ascii_lowercase();
        let at = full.find('@').ok_or(LoginError::Malformed)?;
        if full[at + 1..].contains('@') {
            return Err(LoginError::Malformed);
        }
        let plus = full[..at].find('+').ok_or(LoginError::Malformed)?;
        LoginBase::parse(&full[..plus]).map_err(|_| LoginError::Malformed)?;
        if !is_valid_suffix(&full[plus + 1..at]) {
            return Err(LoginError::Malformed);
        }
        if !is_valid_domain(&full[at + 1..]) {
            return Err(LoginError::Malformed);
        }
        Ok(Self { full, plus, at })
    }

    pub fn base(&self) -> &str {
        &self.full[..self.plus]
    }

    pub fn suffix(&self) -> &str {
        &self.full[self.plus + 1..self.at]
    }

    pub fn domain(&self) -> &str {
        &self.full[self.at + 1..]
    }

    pub fn as_str(&self) -> &str {
        &self.full
    }
}

impl fmt::Display for LoginName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.full)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_examples() {
        let cases = [
            ("alice", "alice"),
            ("Alice.Smith", "alice.smith"),
            ("alice@example.com", "alice"),
            ("alice+news@example.com", "alice"),
            ("  bob  ", "bob"),
            ("ジョン.doe", "doe"),
            ("-_.x_y.-", "x_y"),
            ("o'brien", "obrien"),
        ];
        for (input, want) in cases {
            assert_eq!(LoginBase::normalize(input).unwrap().as_str(), want, "{input}");
        }
    }

    #[test]
    fn normalize_rejects_empty() {
        assert_eq!(LoginBase::normalize("山田"), Err(LoginError::EmptyBase));
        assert_eq!(LoginBase::normalize("@example.com"), Err(LoginError::EmptyBase));
        assert_eq!(LoginBase::normalize("..."), Err(LoginError::EmptyBase));
    }

    #[test]
    fn normalize_truncates() {
        let long = "a".repeat(100);
        assert_eq!(LoginBase::normalize(&long).unwrap().as_str().len(), MAX_BASE_LEN);
    }

    #[test]
    fn parse_base_is_strict() {
        assert!(LoginBase::parse("alice").is_ok());
        assert!(LoginBase::parse("Alice").is_err());
        assert!(LoginBase::parse("a+b").is_err());
        assert!(LoginBase::parse(".a").is_err());
        assert!(LoginBase::parse("").is_err());
    }

    #[test]
    fn build_and_parse_round_trip() {
        let base = LoginBase::parse("alice").unwrap();
        let name = LoginName::build(&base, "k7mq", "vpn.example.com").unwrap();
        assert_eq!(name.as_str(), "alice+k7mq@vpn.example.com");
        let parsed = LoginName::parse(" Alice+K7MQ@VPN.example.com ").unwrap();
        assert_eq!(parsed, name);
        assert_eq!(parsed.base(), "alice");
        assert_eq!(parsed.suffix(), "k7mq");
        assert_eq!(parsed.domain(), "vpn.example.com");
    }

    #[test]
    fn build_rejects_bad_parts() {
        let base = LoginBase::parse("alice").unwrap();
        assert_eq!(
            LoginName::build(&base, "k7m0", "vpn.example.com"),
            Err(LoginError::InvalidSuffix)
        );
        assert_eq!(
            LoginName::build(&base, "k7mq", "localhost"),
            Err(LoginError::InvalidDomain)
        );
    }

    #[test]
    fn parse_rejects_malformed() {
        for bad in [
            "alice@vpn.example.com",
            "alice+k7mq",
            "alice+k7mq@vpn@example.com",
            "+k7mq@vpn.example.com",
            "alice+k7mqq@vpn.example.com",
            "al ice+k7mq@vpn.example.com",
            "alice+k7mq@-vpn.example.com",
        ] {
            assert!(LoginName::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn domain_validation() {
        assert!(is_valid_domain("vpn.example.com"));
        assert!(!is_valid_domain("VPN.example.com"));
        assert!(!is_valid_domain("example"));
        assert!(!is_valid_domain("a..b"));
        assert!(!is_valid_domain("a_b.example.com"));
    }
}
