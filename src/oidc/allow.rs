/*
 * chrono-ikepass
 * allow.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Who may sign in at all (S-7, threat-model R15): the email domain allowlist and the
//! required claims of `[oidc]`. Checked on every sign-in before a user or session is written.

use serde_json::Value;

use crate::config::OidcConfig;

/// Why a sign-in was refused. Never carries the full email address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denied {
    /// The allowlist is set and there is no `email` claim.
    EmailMissing,
    /// `email_verified` is missing or false and `allow_unverified_email` is off.
    EmailUnverified,
    /// The email's domain (lowercase) is not in the allowlist.
    EmailDomain(String),
    /// A required claim is missing or holds another value (claim name only).
    Claim(String),
}

impl Denied {
    /// Metric label and audit `reason`.
    pub fn reason(&self) -> &'static str {
        match self {
            Denied::Claim(_) => "required_claim",
            _ => "email_domain",
        }
    }

    /// Audit details: the reason and what failed, without the address.
    pub fn details(&self) -> Value {
        match self {
            Denied::EmailMissing => serde_json::json!({ "reason": self.reason(), "cause": "missing" }),
            Denied::EmailUnverified => {
                serde_json::json!({ "reason": self.reason(), "cause": "unverified" })
            }
            Denied::EmailDomain(d) => {
                serde_json::json!({ "reason": self.reason(), "cause": "not_allowed", "domain": d })
            }
            Denied::Claim(c) => serde_json::json!({ "reason": self.reason(), "claim": c }),
        }
    }
}

/// `email_verified` as a boolean. Some `IdPs` send the string `"true"`; anything else, or no
/// claim, is false.
pub fn is_verified(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// The part after the last `@`, lowercased. `None` without a local part or domain.
pub fn email_domain(email: &str) -> Option<String> {
    let (local, domain) = email.rsplit_once('@')?;
    (!local.is_empty() && !domain.is_empty()).then(|| domain.to_ascii_lowercase())
}

/// `example.com` matches only itself; `.example.com` matches any subdomain of it but not
/// `example.com` itself (list both to allow both). No other suffix matching.
pub fn domain_allowed(domain: &str, allowed: &[String]) -> bool {
    allowed.iter().any(|a| match a.strip_prefix('.') {
        Some(parent) => domain
            .strip_suffix(parent)
            .is_some_and(|head| head.len() > 1 && head.ends_with('.')),
        None => domain == a,
    })
}

/// A claim value equals one of `allowed`: a string, or any string in an array. Booleans and
/// numbers compare by their JSON text (`true`, `42`).
fn claim_matches(v: Option<&Value>, allowed: &[String]) -> bool {
    let one = |v: &Value| match v {
        Value::String(s) => allowed.iter().any(|a| a == s),
        Value::Bool(_) | Value::Number(_) => {
            let text = v.to_string();
            allowed.contains(&text)
        }
        _ => false,
    };
    match v {
        Some(Value::Array(items)) => items.iter().any(one),
        Some(v) => one(v),
        None => false,
    }
}

/// The email and its `email_verified` from the same source (ID token, else `UserInfo`).
#[derive(Debug, Clone, Copy, Default)]
pub struct Email<'a> {
    pub address: Option<&'a str>,
    pub verified: bool,
}

/// Applies `[oidc]`'s restrictions. `claim` looks a claim up in the ID token, then `UserInfo`.
pub fn check<'a>(
    cfg: &OidcConfig,
    email: Email<'_>,
    claim: impl Fn(&str) -> Option<&'a Value>,
) -> Result<(), Denied> {
    if !cfg.allowed_email_domains.is_empty() {
        let address = email.address.ok_or(Denied::EmailMissing)?;
        if !email.verified && !cfg.allow_unverified_email {
            return Err(Denied::EmailUnverified);
        }
        let domain = email_domain(address).ok_or(Denied::EmailMissing)?;
        if !domain_allowed(&domain, &cfg.allowed_email_domains) {
            let shown: String = domain.chars().take(253).collect();
            return Err(Denied::EmailDomain(shown));
        }
    }
    for (name, allowed) in &cfg.required_claims {
        if !claim_matches(claim(name), allowed) {
            return Err(Denied::Claim(name.clone()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn cfg(domains: &[&str], unverified: bool) -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.example.com".parse().unwrap(),
            client_id: "ikepass".into(),
            client_secret_env: None,
            scopes: vec!["openid".into()],
            groups_claim: "groups".into(),
            username_claim: "preferred_username".into(),
            admin_groups: vec![],
            id_token_algs: vec![],
            ca_file: None,
            allowed_email_domains: domains.iter().map(ToString::to_string).collect(),
            allow_unverified_email: unverified,
            required_claims: std::collections::BTreeMap::new(),
        }
    }

    fn email(a: &str, verified: bool) -> Email<'_> {
        Email {
            address: Some(a),
            verified,
        }
    }

    fn none(_: &str) -> Option<&'static Value> {
        None
    }

    #[test]
    fn empty_list_allows_everyone() {
        let c = cfg(&[], false);
        assert_eq!(check(&c, Email::default(), none), Ok(()));
        assert_eq!(check(&c, email("a@example.net", false), none), Ok(()));
    }

    #[test]
    fn exact_domain_and_case() {
        let c = cfg(&["example.com"], false);
        assert_eq!(check(&c, email("alice@example.com", true), none), Ok(()));
        assert_eq!(check(&c, email("Alice@EXAMPLE.COM", true), none), Ok(()));
        assert_eq!(
            check(&c, email("alice@example.net", true), none),
            Err(Denied::EmailDomain("example.net".into()))
        );
        // No suffix matching without the leading dot.
        assert_eq!(
            check(&c, email("alice@sub.example.com", true), none),
            Err(Denied::EmailDomain("sub.example.com".into()))
        );
        assert_eq!(
            check(&c, email("alice@badexample.com", true), none),
            Err(Denied::EmailDomain("badexample.com".into()))
        );
        // The last @ decides.
        assert_eq!(
            check(&c, email("\"x@example.com\"@example.net", true), none),
            Err(Denied::EmailDomain("example.net".into()))
        );
        assert_eq!(
            check(&c, email("example.com", true), none),
            Err(Denied::EmailMissing)
        );
        assert_eq!(
            check(&c, email("@example.com", true), none),
            Err(Denied::EmailMissing)
        );
    }

    #[test]
    fn subdomain_entries() {
        let c = cfg(&[".example.com"], false);
        assert!(check(&c, email("a@eu.example.com", true), none).is_ok());
        assert!(check(&c, email("a@x.eu.example.com", true), none).is_ok());
        assert!(check(&c, email("a@example.com", true), none).is_err());
        assert!(check(&c, email("a@badexample.com", true), none).is_err());
        assert!(check(&c, email("a@.example.com", true), none).is_err());
        let both = cfg(&["example.com", ".example.com"], false);
        assert!(check(&both, email("a@example.com", true), none).is_ok());
        assert!(check(&both, email("a@eu.example.com", true), none).is_ok());
    }

    #[test]
    fn missing_and_unverified_email() {
        let strict = cfg(&["example.com"], false);
        assert_eq!(check(&strict, Email::default(), none), Err(Denied::EmailMissing));
        assert_eq!(
            check(&strict, email("a@example.com", false), none),
            Err(Denied::EmailUnverified)
        );
        let trusting = cfg(&["example.com"], true);
        assert!(check(&trusting, email("a@example.com", false), none).is_ok());
        // Trusting unverified email does not widen the domain list.
        assert!(check(&trusting, email("a@example.net", false), none).is_err());
        assert_eq!(
            check(&trusting, Email::default(), none),
            Err(Denied::EmailMissing)
        );
    }

    #[test]
    fn verified_values() {
        assert!(is_verified(Some(&json!(true))));
        assert!(is_verified(Some(&json!("true"))));
        assert!(!is_verified(Some(&json!(false))));
        assert!(!is_verified(Some(&json!("false"))));
        assert!(!is_verified(Some(&json!(1))));
        assert!(!is_verified(None));
    }

    #[test]
    fn required_claims() {
        let mut c = cfg(&[], false);
        c.required_claims
            .insert("hd".into(), vec!["example.com".into(), "example.org".into()]);
        let hd_ok = json!("example.org");
        let hd_bad = json!("example.net");
        let list = json!(["x", "example.com"]);
        assert!(check(&c, Email::default(), |_| Some(&hd_ok)).is_ok());
        assert!(check(&c, Email::default(), |_| Some(&list)).is_ok());
        assert_eq!(
            check(&c, Email::default(), |_| Some(&hd_bad)),
            Err(Denied::Claim("hd".into()))
        );
        assert_eq!(check(&c, Email::default(), none), Err(Denied::Claim("hd".into())));

        let mut b = cfg(&[], false);
        b.required_claims.insert("internal".into(), vec!["true".into()]);
        let t = json!(true);
        let f = json!(false);
        assert!(check(&b, Email::default(), |_| Some(&t)).is_ok());
        assert!(check(&b, Email::default(), |_| Some(&f)).is_err());
    }

    #[test]
    fn details_never_hold_the_address() {
        let d = Denied::EmailDomain("example.net".into()).details();
        assert_eq!(d["reason"], "email_domain");
        assert_eq!(d["domain"], "example.net");
        assert!(!d.to_string().contains('@'));
        assert_eq!(Denied::Claim("hd".into()).reason(), "required_claim");
    }
}
