/*
 * chrono-ikepass
 * jwt.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Compact JWS parsing and signature verification for ID tokens.
//!
//! Only asymmetric algorithms are accepted; `none` and HMAC (`HS*`) never are,
//! because the client secret is not a signing key we want to trust (RFC 8725 §3.1).
//! ML-DSA-65 (RFC 9964) is verified with aws-lc-rs; ring has no ML-DSA (design §9.1).

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
    MlDsa65,
}

impl Alg {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RS256" => Alg::Rs256,
            "RS384" => Alg::Rs384,
            "RS512" => Alg::Rs512,
            "PS256" => Alg::Ps256,
            "PS384" => Alg::Ps384,
            "PS512" => Alg::Ps512,
            "ES256" => Alg::Es256,
            "ES384" => Alg::Es384,
            "EdDSA" => Alg::EdDsa,
            "ML-DSA-65" => Alg::MlDsa65,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Rs384 => "RS384",
            Alg::Rs512 => "RS512",
            Alg::Ps256 => "PS256",
            Alg::Ps384 => "PS384",
            Alg::Ps512 => "PS512",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
            Alg::EdDsa => "EdDSA",
            Alg::MlDsa65 => "ML-DSA-65",
        }
    }

    fn kty(self) -> &'static str {
        match self {
            Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512 => "RSA",
            Alg::Es256 | Alg::Es384 => "EC",
            Alg::EdDsa => "OKP",
            Alg::MlDsa65 => "AKP",
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JwtError {
    #[error("malformed token")]
    Malformed,
    #[error("algorithm {0:?} is not allowed")]
    AlgNotAllowed(String),
    #[error("unsupported critical header")]
    Crit,
    #[error("no matching signing key")]
    NoKey,
    #[error("signing key is unusable")]
    BadKey,
    #[error("signature verification failed")]
    BadSignature,
}

#[derive(Debug, Deserialize)]
struct RawHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    typ: Option<String>,
    #[serde(default)]
    crit: Option<serde_json::Value>,
}

#[derive(Debug, Clone)]
pub struct Header {
    pub alg: Alg,
    pub kid: Option<String>,
}

/// A parsed but not yet verified compact JWS.
#[derive(Debug)]
pub struct Unverified<'a> {
    pub header: Header,
    signing_input: &'a str,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> Unverified<'a> {
    pub fn parse(token: &'a str) -> Result<Self, JwtError> {
        let mut parts = token.split('.');
        let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(JwtError::Malformed);
        };
        let header_bytes = URL_SAFE_NO_PAD.decode(h).map_err(|_| JwtError::Malformed)?;
        let raw: RawHeader = serde_json::from_slice(&header_bytes).map_err(|_| JwtError::Malformed)?;
        let alg = Alg::parse(&raw.alg).ok_or_else(|| JwtError::AlgNotAllowed(raw.alg.clone()))?;
        if raw.crit.is_some() {
            return Err(JwtError::Crit);
        }
        if let Some(typ) = &raw.typ
            && !typ.eq_ignore_ascii_case("JWT")
        {
            return Err(JwtError::Malformed);
        }
        let payload = URL_SAFE_NO_PAD.decode(p).map_err(|_| JwtError::Malformed)?;
        let signature = URL_SAFE_NO_PAD.decode(s).map_err(|_| JwtError::Malformed)?;
        Ok(Self {
            header: Header { alg, kid: raw.kid },
            signing_input: &token[..h.len() + 1 + p.len()],
            payload,
            signature,
        })
    }

    /// Verifies the signature and returns the payload bytes.
    pub fn verify(self, key: &Jwk) -> Result<Vec<u8>, JwtError> {
        verify_signature(
            self.header.alg,
            key,
            self.signing_input.as_bytes(),
            &self.signature,
        )?;
        Ok(self.payload)
    }
}

/// A public JWK (RFC 7517). Private members are ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
    /// AKP public key (RFC 9964).
    #[serde(default, rename = "pub")]
    pub pub_: Option<String>,
}

impl Jwk {
    /// True when this key may verify a signature made with `alg`.
    pub fn fits(&self, alg: Alg) -> bool {
        if self.kty != alg.kty() {
            return false;
        }
        if self.use_.as_deref().is_some_and(|u| u != "sig") {
            return false;
        }
        if self.alg.as_deref().is_some_and(|a| a != alg.as_str()) {
            return false;
        }
        match alg {
            Alg::Es256 => self.crv.as_deref() == Some("P-256"),
            Alg::Es384 => self.crv.as_deref() == Some("P-384"),
            Alg::EdDsa => self.crv.as_deref() == Some("Ed25519"),
            // RFC 9964: an AKP key always names its algorithm.
            Alg::MlDsa65 => self.alg.is_some(),
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// Picks the key for a header. Without `kid`, a single fitting key is accepted.
    pub fn find(&self, header: &Header) -> Option<&Jwk> {
        if let Some(kid) = &header.kid {
            self.keys
                .iter()
                .find(|k| k.kid.as_deref() == Some(kid.as_str()) && k.fits(header.alg))
        } else {
            let mut fitting = self.keys.iter().filter(|k| k.fits(header.alg));
            match (fitting.next(), fitting.next()) {
                (Some(k), None) => Some(k),
                _ => None,
            }
        }
    }
}

fn b64(field: Option<&str>) -> Result<Vec<u8>, JwtError> {
    field
        .and_then(|v| URL_SAFE_NO_PAD.decode(v).ok())
        .ok_or(JwtError::BadKey)
}

const ML_DSA_65_PUB_LEN: usize = 1952;
const ML_DSA_65_SIG_LEN: usize = 3309;

fn verify_signature(alg: Alg, key: &Jwk, msg: &[u8], sig: &[u8]) -> Result<(), JwtError> {
    if !key.fits(alg) {
        return Err(JwtError::NoKey);
    }
    let result = match alg {
        Alg::Rs256 | Alg::Rs384 | Alg::Rs512 | Alg::Ps256 | Alg::Ps384 | Alg::Ps512 => {
            let params: &signature::RsaParameters = match alg {
                Alg::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                Alg::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                Alg::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                Alg::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                Alg::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                _ => &signature::RSA_PSS_2048_8192_SHA512,
            };
            let n = b64(key.n.as_deref())?;
            let e = b64(key.e.as_deref())?;
            RsaPublicKeyComponents { n: &n, e: &e }.verify(params, msg, sig)
        }
        Alg::Es256 | Alg::Es384 => {
            let x = b64(key.x.as_deref())?;
            let y = b64(key.y.as_deref())?;
            let (params, len): (&signature::EcdsaVerificationAlgorithm, usize) = if alg == Alg::Es256 {
                (&signature::ECDSA_P256_SHA256_FIXED, 32)
            } else {
                (&signature::ECDSA_P384_SHA384_FIXED, 48)
            };
            if x.len() != len || y.len() != len {
                return Err(JwtError::BadKey);
            }
            let mut point = Vec::with_capacity(1 + 2 * len);
            point.push(0x04);
            point.extend_from_slice(&x);
            point.extend_from_slice(&y);
            UnparsedPublicKey::new(params, point).verify(msg, sig)
        }
        Alg::EdDsa => {
            let x = b64(key.x.as_deref())?;
            UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig)
        }
        Alg::MlDsa65 => {
            let pk = b64(key.pub_.as_deref())?;
            if pk.len() != ML_DSA_65_PUB_LEN {
                return Err(JwtError::BadKey);
            }
            if sig.len() != ML_DSA_65_SIG_LEN {
                return Err(JwtError::BadSignature);
            }
            // Empty context, as RFC 9964 requires.
            aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_65, pk)
                .verify(msg, sig)
                .map_err(|_| ring::error::Unspecified)
        }
    };
    result.map_err(|_| JwtError::BadSignature)
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! ES256 signing helpers for unit tests.
    use super::*;
    use ring::rand::SystemRandom;
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};

    pub struct EsKey {
        pub kid: String,
        pair: EcdsaKeyPair,
    }

    impl EsKey {
        pub fn generate(kid: &str) -> Self {
            let rng = SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
            let pair =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
            Self {
                kid: kid.into(),
                pair,
            }
        }

        pub fn jwk(&self) -> Jwk {
            let pk = self.pair.public_key().as_ref();
            Jwk {
                kty: "EC".into(),
                kid: Some(self.kid.clone()),
                alg: Some("ES256".into()),
                use_: Some("sig".into()),
                n: None,
                e: None,
                crv: Some("P-256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(&pk[1..33])),
                y: Some(URL_SAFE_NO_PAD.encode(&pk[33..65])),
                pub_: None,
            }
        }

        pub fn sign_with_header(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
            let h = URL_SAFE_NO_PAD.encode(header.to_string());
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let input = format!("{h}.{p}");
            let sig = self.pair.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
        }

        pub fn sign(&self, claims: &serde_json::Value) -> String {
            self.sign_with_header(
                &serde_json::json!({ "alg": "ES256", "kid": self.kid, "typ": "JWT" }),
                claims,
            )
        }
    }

    pub struct MlDsaKey {
        pub kid: String,
        pair: aws_lc_rs::signature::PqdsaKeyPair,
    }

    impl MlDsaKey {
        pub fn generate(kid: &str) -> Self {
            Self {
                kid: kid.into(),
                pair: aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_65_SIGNING)
                    .unwrap(),
            }
        }

        pub fn jwk(&self) -> Jwk {
            use aws_lc_rs::signature::KeyPair as _;
            Jwk {
                kty: "AKP".into(),
                kid: Some(self.kid.clone()),
                alg: Some("ML-DSA-65".into()),
                use_: Some("sig".into()),
                n: None,
                e: None,
                crv: None,
                x: None,
                y: None,
                pub_: Some(URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())),
            }
        }

        pub fn sign(&self, claims: &serde_json::Value) -> String {
            let h = URL_SAFE_NO_PAD
                .encode(serde_json::json!({ "alg": "ML-DSA-65", "kid": self.kid, "typ": "JWT" }).to_string());
            let p = URL_SAFE_NO_PAD.encode(claims.to_string());
            let input = format!("{h}.{p}");
            let mut sig = vec![0; ML_DSA_65_SIG_LEN];
            let n = self.pair.sign(input.as_bytes(), &mut sig).unwrap();
            assert_eq!(n, ML_DSA_65_SIG_LEN);
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::{EsKey, MlDsaKey};
    use super::*;

    #[test]
    fn es256_round_trip() {
        let k = EsKey::generate("k1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        assert_eq!(u.header.alg, Alg::Es256);
        let set = JwkSet { keys: vec![k.jwk()] };
        let key = set.find(&u.header).unwrap();
        let payload = u.verify(key).unwrap();
        assert_eq!(payload, br#"{"sub":"a"}"#);
    }

    #[test]
    fn rejects_none_and_hmac() {
        for alg in ["none", "HS256", "HS512", "None", ""] {
            let h = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}"}}"#));
            let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"a"}"#);
            let token = format!("{h}.{p}.");
            assert!(
                matches!(Unverified::parse(&token), Err(JwtError::AlgNotAllowed(_))),
                "{alg}"
            );
        }
    }

    #[test]
    fn rejects_tampering_and_wrong_key() {
        let k = EsKey::generate("k1");
        let other = EsKey::generate("k1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        assert_eq!(u.verify(&other.jwk()), Err(JwtError::BadSignature));

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(r#"{"sub":"b"}"#);
        parts[1] = &forged;
        let forged_token = parts.join(".");
        let u = Unverified::parse(&forged_token).unwrap();
        assert_eq!(u.verify(&k.jwk()), Err(JwtError::BadSignature));
    }

    #[test]
    fn malformed_inputs() {
        for t in ["", "a.b", "a.b.c.d", "!!.e30.", "e30.e30.e30"] {
            assert!(Unverified::parse(t).is_err(), "{t}");
        }
        let k = EsKey::generate("k1");
        let crit = k.sign_with_header(
            &serde_json::json!({ "alg": "ES256", "kid": "k1", "crit": ["exp"] }),
            &serde_json::json!({}),
        );
        assert_eq!(Unverified::parse(&crit).err(), Some(JwtError::Crit));
        let at = k.sign_with_header(
            &serde_json::json!({ "alg": "ES256", "kid": "k1", "typ": "at+jwt" }),
            &serde_json::json!({}),
        );
        assert_eq!(Unverified::parse(&at).err(), Some(JwtError::Malformed));
    }

    #[test]
    fn key_selection() {
        let a = EsKey::generate("a");
        let b = EsKey::generate("b");
        let set = JwkSet {
            keys: vec![a.jwk(), b.jwk()],
        };
        let h = |kid: Option<&str>| Header {
            alg: Alg::Es256,
            kid: kid.map(String::from),
        };
        assert_eq!(set.find(&h(Some("b"))).unwrap().kid.as_deref(), Some("b"));
        assert!(set.find(&h(Some("c"))).is_none());
        // Ambiguous without kid.
        assert!(set.find(&h(None)).is_none());
        let single = JwkSet { keys: vec![a.jwk()] };
        assert!(single.find(&h(None)).is_some());
        // Wrong algorithm family.
        let rs = Header {
            alg: Alg::Rs256,
            kid: Some("a".into()),
        };
        assert!(set.find(&rs).is_none());
        let mut enc = a.jwk();
        enc.use_ = Some("enc".into());
        assert!(!enc.fits(Alg::Es256));
    }

    fn replace_sig(token: &str, sig: &[u8]) -> String {
        let (input, _) = token.rsplit_once('.').unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    #[test]
    fn ml_dsa_65_round_trip() {
        let k = MlDsaKey::generate("pq1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        assert_eq!(u.header.alg, Alg::MlDsa65);
        let set = JwkSet { keys: vec![k.jwk()] };
        let key = set.find(&u.header).unwrap();
        assert_eq!(u.verify(key).unwrap(), br#"{"sub":"a"}"#);
    }

    #[test]
    fn ml_dsa_65_jwk_from_json() {
        let k = MlDsaKey::generate("pq1");
        let jwk = k.jwk();
        let json = serde_json::json!({ "keys": [{
            "kty": "AKP", "kid": "pq1", "use": "sig", "alg": "ML-DSA-65", "pub": jwk.pub_,
        }] });
        let set: JwkSet = serde_json::from_value(json).unwrap();
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        let key = set.find(&u.header).unwrap();
        assert!(u.verify(key).is_ok());
    }

    // Tokens signed by another implementation (an OP on aws-lc-rs and Node's node:crypto),
    // so a mismatch in encoding or context is caught, not only a round trip through one library.
    #[test]
    fn ml_dsa_65_verifies_tokens_from_other_signers() {
        let f: serde_json::Value =
            serde_json::from_str(include_str!("../../tests/fixtures/ml-dsa-65-interop.json")).unwrap();
        let set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": [{
            "kty": "AKP", "kid": "pq-fixture", "alg": "ML-DSA-65", "pub": f["pub"],
        }] }))
        .unwrap();
        for name in ["rustToken", "nodeToken"] {
            let u = Unverified::parse(f[name].as_str().unwrap()).unwrap();
            let key = set.find(&u.header).unwrap();
            assert!(u.verify(key).is_ok(), "{name}");
        }
    }

    // A JWKS may carry keys of types this verifier does not know; they are skipped, not fatal.
    #[test]
    fn jwks_with_unknown_key_types_still_parses() {
        let k = MlDsaKey::generate("pq1");
        let set: JwkSet = serde_json::from_value(serde_json::json!({ "keys": [
            { "kty": "oct", "kid": "h", "k": "c2VjcmV0" },
            { "kty": "FUTURE", "kid": "pq1", "alg": "ML-DSA-65", "params": { "a": 1 } },
            { "kty": "AKP", "kid": "pq1", "alg": "ML-DSA-65", "pub": k.jwk().pub_ },
        ] }))
        .unwrap();
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        let key = set.find(&u.header).unwrap();
        assert_eq!(key.kty, "AKP");
        assert!(u.verify(key).is_ok());
    }

    #[test]
    fn ml_dsa_65_rejects_wrong_key_and_tampering() {
        let k = MlDsaKey::generate("pq1");
        let other = MlDsaKey::generate("pq1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        assert_eq!(u.verify(&other.jwk()), Err(JwtError::BadSignature));

        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = URL_SAFE_NO_PAD.encode(r#"{"sub":"b"}"#);
        parts[1] = &forged;
        let forged_token = parts.join(".");
        let u = Unverified::parse(&forged_token).unwrap();
        assert_eq!(u.verify(&k.jwk()), Err(JwtError::BadSignature));
    }

    #[test]
    fn ml_dsa_65_akp_key_needs_alg() {
        let k = MlDsaKey::generate("pq1");
        let mut jwk = k.jwk();
        jwk.alg = None;
        assert!(!jwk.fits(Alg::MlDsa65));
        let set = JwkSet {
            keys: vec![jwk.clone()],
        };
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let u = Unverified::parse(&token).unwrap();
        assert!(set.find(&u.header).is_none());
        assert_eq!(u.verify(&jwk), Err(JwtError::NoKey));
        // A different AKP algorithm does not fit either.
        let mut other = k.jwk();
        other.alg = Some("ML-DSA-44".into());
        assert!(!other.fits(Alg::MlDsa65));
    }

    #[test]
    fn ml_dsa_65_rejects_wrong_pub_length() {
        let k = MlDsaKey::generate("pq1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let full = URL_SAFE_NO_PAD.decode(k.jwk().pub_.unwrap()).unwrap();
        assert_eq!(full.len(), ML_DSA_65_PUB_LEN);
        for len in [0, ML_DSA_65_PUB_LEN - 1, 1312, 2592] {
            let mut bytes = full.clone();
            bytes.resize(len, 0);
            let mut jwk = k.jwk();
            jwk.pub_ = Some(URL_SAFE_NO_PAD.encode(&bytes));
            let u = Unverified::parse(&token).unwrap();
            assert_eq!(u.verify(&jwk), Err(JwtError::BadKey), "{len}");
        }
        let mut no_pub = k.jwk();
        no_pub.pub_ = None;
        let u = Unverified::parse(&token).unwrap();
        assert_eq!(u.verify(&no_pub), Err(JwtError::BadKey));
    }

    #[test]
    fn ml_dsa_65_rejects_wrong_sig_length() {
        let k = MlDsaKey::generate("pq1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let sig = URL_SAFE_NO_PAD.decode(token.rsplit_once('.').unwrap().1).unwrap();
        assert_eq!(sig.len(), ML_DSA_65_SIG_LEN);
        let mut longer = sig.clone();
        longer.push(0);
        for bad in [
            Vec::new(),
            sig[..sig.len() - 1].to_vec(),
            longer,
            vec![0; 2420],
            vec![0; 4627],
        ] {
            let bad_token = replace_sig(&token, &bad);
            let u = Unverified::parse(&bad_token).unwrap();
            assert_eq!(u.verify(&k.jwk()), Err(JwtError::BadSignature), "{}", bad.len());
        }
    }

    #[test]
    fn ml_dsa_65_header_does_not_take_other_key_types() {
        let k = MlDsaKey::generate("pq1");
        let token = k.sign(&serde_json::json!({ "sub": "a" }));
        let rsa = Jwk {
            kty: "RSA".into(),
            kid: Some("pq1".into()),
            alg: None,
            use_: Some("sig".into()),
            n: Some(URL_SAFE_NO_PAD.encode([0xc5; 256])),
            e: Some("AQAB".into()),
            crv: None,
            x: None,
            y: None,
            pub_: None,
        };
        assert!(!rsa.fits(Alg::MlDsa65));
        let u = Unverified::parse(&token).unwrap();
        let set = JwkSet {
            keys: vec![rsa.clone(), EsKey::generate("pq1").jwk()],
        };
        assert!(set.find(&u.header).is_none());
        assert_eq!(u.verify(&rsa), Err(JwtError::NoKey));
        // An AKP key cannot verify a classic algorithm either.
        assert!(!k.jwk().fits(Alg::Rs256));
        assert!(!k.jwk().fits(Alg::EdDsa));
    }

    #[test]
    fn ml_dsa_65_key_selection_by_kid() {
        let a = MlDsaKey::generate("pq-a");
        let b = MlDsaKey::generate("pq-b");
        let es = EsKey::generate("es-a");
        let set = JwkSet {
            keys: vec![es.jwk(), a.jwk(), b.jwk()],
        };
        let token = b.sign(&serde_json::json!({ "sub": "b" }));
        let u = Unverified::parse(&token).unwrap();
        let key = set.find(&u.header).unwrap();
        assert_eq!(key.kid.as_deref(), Some("pq-b"));
        assert!(u.verify(key).is_ok());
        let h = |kid: Option<&str>| Header {
            alg: Alg::MlDsa65,
            kid: kid.map(String::from),
        };
        assert!(set.find(&h(Some("es-a"))).is_none());
        assert!(set.find(&h(Some("pq-c"))).is_none());
        // Ambiguous without kid; a single AKP key is taken.
        assert!(set.find(&h(None)).is_none());
        let single = JwkSet {
            keys: vec![es.jwk(), a.jwk()],
        };
        assert_eq!(single.find(&h(None)).unwrap().kid.as_deref(), Some("pq-a"));
    }

    #[test]
    fn other_ml_dsa_levels_stay_refused() {
        for alg in ["ML-DSA-44", "ML-DSA-87", "ml-dsa-65"] {
            let h = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"{alg}"}}"#));
            let p = URL_SAFE_NO_PAD.encode(r#"{"sub":"a"}"#);
            assert!(
                matches!(
                    Unverified::parse(&format!("{h}.{p}.AA")),
                    Err(JwtError::AlgNotAllowed(_))
                ),
                "{alg}"
            );
        }
    }
}
