/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! `OpenID` Connect relying party: discovery, JWKS, authorization code + PKCE, ID token validation.
//!
//! Hand-rolled on reqwest (rustls) and ring instead of the `openidconnect` crate; see
//! docs/dev-notes.md (M1) for the reasons.

pub mod allow;
pub mod claims;
pub mod jwt;

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use url::Url;

use crate::config::OidcConfig;
pub use claims::{Expect, IdClaims};
use jwt::{JwkSet, Unverified};

const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_RESPONSE_BYTES: usize = 512 * 1024;
/// Discovery and JWKS are refreshed in the background this often.
const METADATA_TTL: Duration = Duration::from_secs(3600);
/// Minimum gap between JWKS fetches triggered by an unknown `kid`.
const DEFAULT_REFETCH_COOLDOWN: Duration = Duration::from_secs(30);

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("OIDC provider is not available yet")]
    NotReady,
    #[error("HTTP request to the IdP failed: {0}")]
    Http(String),
    #[error("IdP returned HTTP {0}")]
    Status(u16),
    #[error("IdP response is too large")]
    TooLarge,
    #[error("IdP response is invalid: {0}")]
    Invalid(String),
    #[error("discovery issuer {found:?} does not match the configured issuer")]
    IssuerMismatch { found: String },
    #[error("ID token: {0}")]
    Jwt(#[from] jwt::JwtError),
    #[error("ID token: {0}")]
    Claims(#[from] claims::ClaimError),
    #[error("cannot build HTTP client: {0}")]
    Client(String),
}

impl OidcError {
    /// True for errors that mean the user must authenticate again (as opposed to `IdP` outages).
    pub fn is_freshness(&self) -> bool {
        matches!(
            self,
            OidcError::Claims(claims::ClaimError::NotFresh | claims::ClaimError::Acr)
        )
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: Url,
    pub token_endpoint: Url,
    pub jwks_uri: Url,
    #[serde(default)]
    pub userinfo_endpoint: Option<Url>,
    #[serde(default)]
    pub code_challenge_methods_supported: Option<Vec<String>>,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Option<Vec<String>>,
}

/// Tokens from the token endpoint. Never stored; `Debug` is redacted.
pub struct Tokens {
    pub id_token: SecretString,
    pub access_token: Option<SecretString>,
}

impl fmt::Debug for Tokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Tokens([REDACTED])")
    }
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
    access_token: Option<String>,
}

struct Cached<T> {
    value: Arc<T>,
    fetched: Instant,
}

/// Parameters of one authorization request.
pub struct AuthRequest<'a> {
    pub state: &'a str,
    pub nonce: &'a str,
    pub pkce_challenge: &'a str,
    pub prompt_login: bool,
    pub max_age_secs: Option<u32>,
    pub acr_values: &'a [String],
}

pub struct OidcClient {
    cfg: OidcConfig,
    client_secret: Option<SecretString>,
    redirect_uri: String,
    http: reqwest::Client,
    meta: RwLock<Option<Cached<Metadata>>>,
    jwks: RwLock<Option<Cached<JwkSet>>>,
    fetch_lock: tokio::sync::Mutex<()>,
    refetch_cooldown_ms: AtomicU64,
}

impl fmt::Debug for OidcClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcClient")
            .field("issuer", &self.cfg.issuer.as_str())
            .field("client_id", &self.cfg.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "[REDACTED]"),
            )
            .finish_non_exhaustive()
    }
}

/// Compares issuers ignoring one trailing slash (`Url` adds it to bare hosts).
fn same_issuer(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl OidcClient {
    pub fn new(
        cfg: &OidcConfig,
        client_secret: Option<SecretString>,
        public_url: &Url,
    ) -> Result<Self, OidcError> {
        crate::tls::install_default_provider();
        let mut builder = reqwest::Client::builder()
            .timeout(HTTP_TIMEOUT)
            .connect_timeout(HTTP_TIMEOUT)
            .user_agent(concat!("ikepass/", env!("CARGO_PKG_VERSION")))
            .redirect(reqwest::redirect::Policy::limited(3))
            .https_only(true);
        if let Some(path) = &cfg.ca_file {
            let pem =
                std::fs::read(path).map_err(|e| OidcError::Client(format!("{}: {e}", path.display())))?;
            let certs = reqwest::Certificate::from_pem_bundle(&pem)
                .map_err(|e| OidcError::Client(format!("{}: {e}", path.display())))?;
            if certs.is_empty() {
                return Err(OidcError::Client(format!("{}: no certificates", path.display())));
            }
            builder = builder.tls_certs_only(certs);
        }
        let http = builder.build().map_err(|e| OidcError::Client(e.to_string()))?;
        let redirect_uri = public_url
            .join("/oidc/callback")
            .map_err(|e| OidcError::Client(e.to_string()))?
            .to_string();
        Ok(Self {
            cfg: cfg.clone(),
            client_secret,
            redirect_uri,
            http,
            meta: RwLock::new(None),
            jwks: RwLock::new(None),
            fetch_lock: tokio::sync::Mutex::new(()),
            refetch_cooldown_ms: AtomicU64::new(DEFAULT_REFETCH_COOLDOWN.as_millis() as u64),
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Tests shorten this to exercise key rotation without waiting.
    pub fn set_refetch_cooldown(&self, d: Duration) {
        self.refetch_cooldown_ms
            .store(d.as_millis() as u64, Ordering::Relaxed);
    }

    fn metadata(&self) -> Option<Arc<Metadata>> {
        self.meta
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.value.clone()))
    }

    fn jwk_set(&self) -> Option<(Arc<JwkSet>, Instant)> {
        self.jwks
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| (c.value.clone(), c.fetched)))
    }

    pub fn is_ready(&self) -> bool {
        self.metadata().is_some() && self.jwk_set().is_some()
    }

    /// Fetches discovery and JWKS when missing or older than the TTL.
    /// A failed refresh keeps the previous values; only a first fetch failure is an error.
    pub async fn refresh(&self) -> Result<(), OidcError> {
        let stale = |fetched: Option<Instant>| fetched.is_none_or(|t| t.elapsed() >= METADATA_TTL);
        let meta_at = self.meta.read().ok().and_then(|g| g.as_ref().map(|c| c.fetched));
        let jwks_at = self.jwk_set().map(|(_, t)| t);
        if !stale(meta_at) && !stale(jwks_at) {
            return Ok(());
        }
        let _guard = self.fetch_lock.lock().await;
        let result = async {
            let meta = self.discover().await?;
            let jwks = self.fetch_jwks(&meta.jwks_uri).await?;
            Ok::<_, OidcError>((meta, jwks))
        }
        .await;
        match result {
            Ok((meta, jwks)) => {
                if let Ok(mut g) = self.meta.write() {
                    *g = Some(Cached {
                        value: Arc::new(meta),
                        fetched: Instant::now(),
                    });
                }
                self.store_jwks(jwks);
                Ok(())
            }
            Err(e) if self.is_ready() => {
                tracing::warn!(error = %e, "OIDC metadata refresh failed; keeping the previous copy");
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    fn store_jwks(&self, jwks: JwkSet) {
        if let Ok(mut g) = self.jwks.write() {
            *g = Some(Cached {
                value: Arc::new(jwks),
                fetched: Instant::now(),
            });
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<T, OidcError> {
        let mut resp = req
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| OidcError::Http(e.without_url().to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(OidcError::Status(status.as_u16()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| OidcError::Http(e.without_url().to_string()))?
        {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(OidcError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| OidcError::Invalid(e.to_string()))
    }

    async fn discover(&self) -> Result<Metadata, OidcError> {
        let issuer = self.cfg.issuer.as_str().trim_end_matches('/');
        let url = format!("{issuer}/.well-known/openid-configuration");
        let meta: Metadata = self.get_json(self.http.get(url)).await?;
        if !same_issuer(&meta.issuer, self.cfg.issuer.as_str()) {
            return Err(OidcError::IssuerMismatch { found: meta.issuer });
        }
        for (name, u) in [
            ("authorization_endpoint", Some(&meta.authorization_endpoint)),
            ("token_endpoint", Some(&meta.token_endpoint)),
            ("jwks_uri", Some(&meta.jwks_uri)),
            ("userinfo_endpoint", meta.userinfo_endpoint.as_ref()),
        ] {
            if let Some(u) = u
                && u.scheme() != "https"
            {
                return Err(OidcError::Invalid(format!("{name} must use https")));
            }
        }
        if let Some(methods) = &meta.code_challenge_methods_supported
            && !methods.iter().any(|m| m == "S256")
        {
            return Err(OidcError::Invalid("IdP does not support PKCE S256".into()));
        }
        Ok(meta)
    }

    async fn fetch_jwks(&self, uri: &Url) -> Result<JwkSet, OidcError> {
        let set: JwkSet = self.get_json(self.http.get(uri.clone())).await?;
        tracing::debug!(keys = set.keys.len(), "fetched JWKS");
        Ok(set)
    }

    /// Builds the authorization URL (Authorization Code + PKCE S256).
    pub fn authorization_url(&self, req: &AuthRequest<'_>) -> Result<Url, OidcError> {
        let meta = self.metadata().ok_or(OidcError::NotReady)?;
        let mut url = meta.authorization_endpoint.clone();
        {
            let mut q = url.query_pairs_mut();
            q.append_pair("response_type", "code")
                .append_pair("client_id", &self.cfg.client_id)
                .append_pair("redirect_uri", &self.redirect_uri)
                .append_pair("scope", &self.cfg.scopes.join(" "))
                .append_pair("state", req.state)
                .append_pair("nonce", req.nonce)
                .append_pair("code_challenge", req.pkce_challenge)
                .append_pair("code_challenge_method", "S256");
            if req.prompt_login {
                q.append_pair("prompt", "login");
            }
            if let Some(m) = req.max_age_secs {
                q.append_pair("max_age", &m.to_string());
            }
            if !req.acr_values.is_empty() {
                q.append_pair("acr_values", &req.acr_values.join(" "));
            }
        }
        Ok(url)
    }

    pub async fn exchange_code(&self, code: &str, verifier: &str) -> Result<Tokens, OidcError> {
        let meta = self.metadata().ok_or(OidcError::NotReady)?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("code_verifier", verifier),
        ];
        let mut req = self.http.post(meta.token_endpoint.clone());
        let use_post = meta
            .token_endpoint_auth_methods_supported
            .as_ref()
            .is_some_and(|m| {
                !m.iter().any(|x| x == "client_secret_basic") && m.iter().any(|x| x == "client_secret_post")
            });
        match &self.client_secret {
            Some(secret) if !use_post => {
                // RFC 6749 §2.3.1: form-urlencode both parts before Basic.
                let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
                req = req.basic_auth(enc(&self.cfg.client_id), Some(enc(secret.expose_secret())));
            }
            Some(secret) => {
                form.push(("client_id", &self.cfg.client_id));
                form.push(("client_secret", secret.expose_secret()));
            }
            None => form.push(("client_id", &self.cfg.client_id)),
        }
        let resp: TokenResponse = self.get_json(req.form(&form)).await?;
        let id_token = resp
            .id_token
            .ok_or_else(|| OidcError::Invalid("token response has no id_token".into()))?;
        Ok(Tokens {
            id_token: SecretString::from(id_token),
            access_token: resp.access_token.map(SecretString::from),
        })
    }

    /// Verifies the signature (refetching JWKS once for an unknown `kid`) and validates claims.
    pub async fn verify_id_token(&self, token: &str, expect: &Expect<'_>) -> Result<IdClaims, OidcError> {
        let meta = self.metadata().ok_or(OidcError::NotReady)?;
        let unverified = Unverified::parse(token)?;
        let alg = unverified.header.alg.as_str();
        if !self.cfg.id_token_algs.is_empty() && !self.cfg.id_token_algs.iter().any(|a| a == alg) {
            return Err(jwt::JwtError::AlgNotAllowed(alg.to_owned()).into());
        }
        let (set, fetched) = self.jwk_set().ok_or(OidcError::NotReady)?;
        let key = if let Some(k) = set.find(&unverified.header) {
            k.clone()
        } else {
            let cooldown = Duration::from_millis(self.refetch_cooldown_ms.load(Ordering::Relaxed));
            if fetched.elapsed() < cooldown {
                return Err(jwt::JwtError::NoKey.into());
            }
            let _guard = self.fetch_lock.lock().await;
            // Another request may have refreshed while we waited.
            let (set, _) = self.jwk_set().ok_or(OidcError::NotReady)?;
            if let Some(k) = set.find(&unverified.header) {
                k.clone()
            } else {
                tracing::info!("ID token kid not in cached JWKS; refetching once");
                let fresh = self.fetch_jwks(&meta.jwks_uri).await?;
                let key = fresh.find(&unverified.header).cloned();
                self.store_jwks(fresh);
                key.ok_or(jwt::JwtError::NoKey)?
            }
        };
        let payload = unverified.verify(&key)?;
        let expect = Expect {
            issuer: &meta.issuer,
            ..expect.clone()
        };
        Ok(claims::validate(&payload, &expect)?)
    }

    /// Fetches `UserInfo` (used when the groups claim is not in the ID token). `sub` must match.
    pub async fn userinfo(
        &self,
        access_token: &SecretString,
        sub: &str,
    ) -> Result<Option<serde_json::Map<String, serde_json::Value>>, OidcError> {
        let meta = self.metadata().ok_or(OidcError::NotReady)?;
        let Some(endpoint) = meta.userinfo_endpoint.clone() else {
            return Ok(None);
        };
        let info: serde_json::Map<String, serde_json::Value> = self
            .get_json(self.http.get(endpoint).bearer_auth(access_token.expose_secret()))
            .await?;
        if info.get("sub").and_then(|v| v.as_str()) != Some(sub) {
            return Err(OidcError::Invalid(
                "userinfo sub does not match the ID token".into(),
            ));
        }
        Ok(Some(info))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_appendix_b() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn issuer_comparison() {
        assert!(same_issuer("https://idp.example.com", "https://idp.example.com/"));
        assert!(same_issuer(
            "https://idp.example.com/realms/x",
            "https://idp.example.com/realms/x"
        ));
        assert!(!same_issuer(
            "https://idp.example.com/realms/x",
            "https://idp.example.com/realms/y"
        ));
    }

    #[test]
    fn debug_redacts() {
        let t = Tokens {
            id_token: SecretString::from("eyJsecret".to_owned()),
            access_token: Some(SecretString::from("at-secret".to_owned())),
        };
        let d = format!("{t:?}");
        assert!(!d.contains("eyJ") && !d.contains("at-secret"));
        let cfg = OidcConfig {
            issuer: "https://idp.example.com".parse().unwrap(),
            client_id: "ikepass".into(),
            client_secret_env: None,
            scopes: vec!["openid".into()],
            groups_claim: "groups".into(),
            username_claim: "preferred_username".into(),
            admin_groups: vec![],
            id_token_algs: vec![],
            ca_file: None,
            allowed_email_domains: vec![],
            allow_unverified_email: false,
            required_claims: std::collections::BTreeMap::new(),
        };
        let c = OidcClient::new(
            &cfg,
            Some(SecretString::from("client-secret-value".to_owned())),
            &"https://vpn.example.com".parse().unwrap(),
        )
        .unwrap();
        let d = format!("{c:?}");
        assert!(!d.contains("client-secret-value"), "{d}");
        assert_eq!(c.redirect_uri(), "https://vpn.example.com/oidc/callback");
    }
}
