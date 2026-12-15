/*
 * chrono-ikepass
 * claims.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! ID token claim validation (`OpenID` Connect Core 1.0 §3.1.3.7) and claim extraction.

use serde_json::{Map, Value};
use subtle::ConstantTimeEq;

/// Clock skew tolerated for exp / iat / nbf / `auth_time`.
pub const LEEWAY_SECS: i64 = 60;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ClaimError {
    #[error("claims are not a JSON object")]
    NotObject,
    #[error("issuer mismatch")]
    Issuer,
    #[error("audience mismatch")]
    Audience,
    #[error("authorized party mismatch")]
    Azp,
    #[error("token expired")]
    Expired,
    #[error("token not yet valid")]
    NotYetValid,
    #[error("missing or invalid claim {0}")]
    Missing(&'static str),
    #[error("nonce mismatch")]
    Nonce,
    #[error("authentication is not fresh enough")]
    NotFresh,
    #[error("acr does not satisfy acr_values")]
    Acr,
}

/// What the relying party asked for in the authorization request.
#[derive(Debug, Clone)]
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now_secs: i64,
    /// `max_age` sent in the request.
    pub max_age_secs: Option<i64>,
    /// `prompt=login` was sent; authentication must not predate the request.
    pub reauth_since_secs: Option<i64>,
    /// When non-empty, `acr` must be one of these.
    pub acr_values: &'a [String],
}

/// Validated ID token claims.
#[derive(Debug, Clone)]
pub struct IdClaims {
    pub iss: String,
    pub sub: String,
    pub auth_time: Option<i64>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    pub raw: Map<String, Value>,
}

impl IdClaims {
    pub fn string(&self, name: &str) -> Option<&str> {
        lookup(&self.raw, name).and_then(Value::as_str)
    }
}

fn int(m: &Map<String, Value>, k: &'static str) -> Result<Option<i64>, ClaimError> {
    match m.get(k) {
        None | Some(Value::Null) => Ok(None),
        // Numeric dates may be non-integer (RFC 7519 §2); truncate.
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f as i64))
            .map(Some)
            .ok_or(ClaimError::Missing(k)),
        Some(_) => Err(ClaimError::Missing(k)),
    }
}

pub fn validate(payload: &[u8], e: &Expect<'_>) -> Result<IdClaims, ClaimError> {
    let raw: Map<String, Value> = match serde_json::from_slice(payload) {
        Ok(Value::Object(m)) => m,
        _ => return Err(ClaimError::NotObject),
    };
    let iss = raw
        .get("iss")
        .and_then(Value::as_str)
        .ok_or(ClaimError::Missing("iss"))?;
    if iss != e.issuer {
        return Err(ClaimError::Issuer);
    }
    let sub = raw
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 255)
        .ok_or(ClaimError::Missing("sub"))?;
    let aud: Vec<&str> = match raw.get("aud") {
        Some(Value::String(s)) => vec![s.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => return Err(ClaimError::Missing("aud")),
    };
    if !aud.contains(&e.client_id) {
        return Err(ClaimError::Audience);
    }
    let azp = raw.get("azp").and_then(Value::as_str);
    if (aud.len() > 1 && azp.is_none()) || azp.is_some_and(|a| a != e.client_id) {
        return Err(ClaimError::Azp);
    }
    let exp = int(&raw, "exp")?.ok_or(ClaimError::Missing("exp"))?;
    if exp + LEEWAY_SECS <= e.now_secs {
        return Err(ClaimError::Expired);
    }
    let iat = int(&raw, "iat")?.ok_or(ClaimError::Missing("iat"))?;
    if iat - LEEWAY_SECS > e.now_secs {
        return Err(ClaimError::NotYetValid);
    }
    if let Some(nbf) = int(&raw, "nbf")?
        && nbf - LEEWAY_SECS > e.now_secs
    {
        return Err(ClaimError::NotYetValid);
    }
    let nonce = raw
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(ClaimError::Nonce)?;
    if !bool::from(nonce.as_bytes().ct_eq(e.nonce.as_bytes())) {
        return Err(ClaimError::Nonce);
    }
    let auth_time = int(&raw, "auth_time")?;
    if e.max_age_secs.is_some() || e.reauth_since_secs.is_some() {
        // Core §3.1.3.7 step 13: auth_time is required when max_age was requested;
        // we also require it for prompt=login to detect an IdP that ignored the prompt.
        let at = auth_time.ok_or(ClaimError::Missing("auth_time"))?;
        if let Some(max_age) = e.max_age_secs
            && at + max_age + LEEWAY_SECS < e.now_secs
        {
            return Err(ClaimError::NotFresh);
        }
        if let Some(since) = e.reauth_since_secs
            && at + LEEWAY_SECS < since
        {
            return Err(ClaimError::NotFresh);
        }
    }
    let acr = raw.get("acr").and_then(Value::as_str).map(str::to_owned);
    if !e.acr_values.is_empty() && !acr.as_ref().is_some_and(|a| e.acr_values.contains(a)) {
        return Err(ClaimError::Acr);
    }
    let amr = string_list(raw.get("amr"));
    Ok(IdClaims {
        iss: iss.to_owned(),
        sub: sub.to_owned(),
        auth_time,
        acr,
        amr,
        raw,
    })
}

/// Looks a claim up by exact name first (URL-style names contain dots), then as a dotted path
/// (e.g. Keycloak `realm_access.roles`).
pub fn lookup<'a>(m: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    if let Some(v) = m.get(name) {
        return Some(v);
    }
    let mut parts = name.split('.');
    let mut cur = m.get(parts.next()?)?;
    for p in parts {
        cur = cur.as_object()?.get(p)?;
    }
    Some(cur)
}

/// An array of strings, or a single string, as a list. Anything else is empty.
pub fn string_list(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_owned).collect(),
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const NOW: i64 = 1_800_000_000;

    fn expect() -> Expect<'static> {
        Expect {
            issuer: "https://idp.example.com/realms/x",
            client_id: "ikepass",
            nonce: "n-123",
            now_secs: NOW,
            max_age_secs: None,
            reauth_since_secs: None,
            acr_values: &[],
        }
    }

    fn claims() -> Value {
        json!({
            "iss": "https://idp.example.com/realms/x",
            "sub": "u1",
            "aud": "ikepass",
            "exp": NOW + 300,
            "iat": NOW - 5,
            "nonce": "n-123",
            "auth_time": NOW - 10,
            "acr": "phr",
            "amr": ["pwd", "otp"],
        })
    }

    fn check(v: &Value, e: &Expect<'_>) -> Result<IdClaims, ClaimError> {
        validate(v.to_string().as_bytes(), e)
    }

    fn with(mut v: Value, k: &str, val: Value) -> Value {
        v[k] = val;
        v
    }

    #[test]
    fn accepts_valid() {
        let c = check(&claims(), &expect()).unwrap();
        assert_eq!(c.sub, "u1");
        assert_eq!(c.amr, vec!["pwd", "otp"]);
        assert_eq!(c.acr.as_deref(), Some("phr"));
        assert_eq!(c.auth_time, Some(NOW - 10));
    }

    #[test]
    fn rejects_bad_core_claims() {
        let e = expect();
        assert_eq!(
            check(&with(claims(), "iss", json!("https://evil.example.net")), &e).err(),
            Some(ClaimError::Issuer)
        );
        assert_eq!(
            check(&with(claims(), "aud", json!("other")), &e).err(),
            Some(ClaimError::Audience)
        );
        assert_eq!(
            check(&with(claims(), "aud", json!(["ikepass", "other"])), &e).err(),
            Some(ClaimError::Azp)
        );
        let multi = with(
            with(claims(), "aud", json!(["ikepass", "other"])),
            "azp",
            json!("ikepass"),
        );
        assert!(check(&multi, &e).is_ok());
        assert_eq!(
            check(&with(claims(), "azp", json!("other")), &e).err(),
            Some(ClaimError::Azp)
        );
        assert_eq!(
            check(&with(claims(), "exp", json!(NOW - LEEWAY_SECS - 1)), &e).err(),
            Some(ClaimError::Expired)
        );
        assert!(
            check(&with(claims(), "exp", json!(NOW - 30)), &e).is_ok(),
            "within leeway"
        );
        assert_eq!(
            check(&with(claims(), "iat", json!(NOW + 600)), &e).err(),
            Some(ClaimError::NotYetValid)
        );
        assert_eq!(
            check(&with(claims(), "nbf", json!(NOW + 600)), &e).err(),
            Some(ClaimError::NotYetValid)
        );
        assert_eq!(
            check(&with(claims(), "nonce", json!("other")), &e).err(),
            Some(ClaimError::Nonce)
        );
        let mut no_nonce = claims();
        no_nonce.as_object_mut().unwrap().remove("nonce");
        assert_eq!(check(&no_nonce, &e).err(), Some(ClaimError::Nonce));
        assert_eq!(
            check(&with(claims(), "sub", json!("")), &e).err(),
            Some(ClaimError::Missing("sub"))
        );
        assert_eq!(validate(b"[]", &e).err(), Some(ClaimError::NotObject));
    }

    #[test]
    fn freshness_and_acr() {
        let mut e = expect();
        e.max_age_secs = Some(5);
        // auth_time NOW-10, max_age 5, leeway 60: still fresh.
        assert!(check(&claims(), &e).is_ok());
        assert_eq!(
            check(&with(claims(), "auth_time", json!(NOW - 3600)), &e).err(),
            Some(ClaimError::NotFresh)
        );
        let mut no_at = claims();
        no_at.as_object_mut().unwrap().remove("auth_time");
        assert_eq!(check(&no_at, &e).err(), Some(ClaimError::Missing("auth_time")));

        let mut e = expect();
        e.reauth_since_secs = Some(NOW - 20);
        assert!(check(&claims(), &e).is_ok());
        // IdP ignored prompt=login and reused an old session.
        assert_eq!(
            check(&with(claims(), "auth_time", json!(NOW - 7200)), &e).err(),
            Some(ClaimError::NotFresh)
        );

        let acr = vec!["phr".to_owned(), "phrh".to_owned()];
        let mut e = expect();
        e.acr_values = &acr;
        assert!(check(&claims(), &e).is_ok());
        assert_eq!(
            check(&with(claims(), "acr", json!("pwd")), &e).err(),
            Some(ClaimError::Acr)
        );
    }

    #[test]
    fn claim_lookup() {
        let v = json!({
            "groups": ["a", "b"],
            "realm_access": { "roles": ["r1"] },
            "https://example.com/groups": "solo",
            "n": 3,
        });
        let m = v.as_object().unwrap();
        assert_eq!(string_list(lookup(m, "groups")), vec!["a", "b"]);
        assert_eq!(string_list(lookup(m, "realm_access.roles")), vec!["r1"]);
        assert_eq!(string_list(lookup(m, "https://example.com/groups")), vec!["solo"]);
        assert!(string_list(lookup(m, "n")).is_empty());
        assert!(lookup(m, "missing.path").is_none());
    }
}
