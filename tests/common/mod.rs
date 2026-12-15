/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Test harness: an in-process OIDC `IdP` over TLS and a cookie-keeping client for the public router.

#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::{ConnectInfo, Form, State};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ikepass::config::{EnvMap, Settings};
use ikepass::crypto::encode_key;
use ikepass::http::AppState;
use ikepass::server::Server;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _, RSA_PKCS1_SHA256, RsaKeyPair,
    RsaPublicKeyComponents,
};
use rustls_pki_types::PrivatePkcs8KeyDer;
use rustls_pki_types::pem::PemObject as _;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt as _;
use url::Url;

pub const CLIENT_ID: &str = "ikepass";
pub const CLIENT_SECRET: &str = "client-secret-for-tests";
pub const RADIUS_TOKEN: &str = "0123456789abcdef0123456789abcdef-test";
pub const PUBLIC_URL: &str = "https://vpn.example.com";
/// Queued only: the tests that use it do not run the delivery worker.
pub const DEFAULT_NOTIFY: &str = r#"[notify]
notify_user_on = ["device_issued", "device_revoked"]
notify_admin_on = []

[notify.smtp]
host = "smtp.example.com"
from = "ikepass@example.com"
"#;

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

enum Key {
    Rsa(RsaKeyPair),
    Es(EcdsaKeyPair),
    MlDsa(aws_lc_rs::signature::PqdsaKeyPair),
}

struct SigningKey {
    kid: String,
    key: Key,
}

impl SigningKey {
    fn jwk(&self) -> Value {
        match &self.key {
            Key::Rsa(k) => {
                let c = RsaPublicKeyComponents::<Vec<u8>>::from(k.public());
                json!({ "kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
                        "n": URL_SAFE_NO_PAD.encode(&c.n), "e": URL_SAFE_NO_PAD.encode(&c.e) })
            }
            Key::Es(k) => {
                let p = k.public_key().as_ref();
                json!({ "kty": "EC", "kid": self.kid, "use": "sig", "alg": "ES256", "crv": "P-256",
                        "x": URL_SAFE_NO_PAD.encode(&p[1..33]), "y": URL_SAFE_NO_PAD.encode(&p[33..65]) })
            }
            Key::MlDsa(k) => {
                use aws_lc_rs::signature::KeyPair as _;
                json!({ "kty": "AKP", "kid": self.kid, "use": "sig", "alg": "ML-DSA-65",
                        "pub": URL_SAFE_NO_PAD.encode(k.public_key().as_ref()) })
            }
        }
    }

    fn sign(&self, header: &Value, claims: &Value) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let rng = SystemRandom::new();
        let sig = match &self.key {
            Key::Rsa(k) => {
                let mut sig = vec![0u8; k.public().modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                    .unwrap();
                sig
            }
            Key::Es(k) => k.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
            Key::MlDsa(k) => {
                let mut sig = vec![0u8; aws_lc_rs::signature::ML_DSA_65_SIGNING.signature_len()];
                let n = k.sign(input.as_bytes(), &mut sig).unwrap();
                sig.truncate(n);
                sig
            }
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }

    fn alg(&self) -> &'static str {
        match self.key {
            Key::Rsa(_) => "RS256",
            Key::Es(_) => "ES256",
            Key::MlDsa(_) => "ML-DSA-65",
        }
    }
}

/// How the mock signs the next ID token.
#[derive(Clone)]
pub enum Sign {
    /// Current key with its `kid`.
    Normal,
    /// Current key, but advertise this `kid`.
    Kid(String),
    /// `alg: none`, empty signature.
    None,
    /// HS256 keyed with the client secret.
    Hs256,
}

struct Pending {
    claims: Value,
    challenge: String,
    sign: Sign,
}

struct IdpState {
    issuer: String,
    keys: Vec<SigningKey>,
    current: usize,
    codes: HashMap<String, Pending>,
    groups_in_userinfo: Option<Value>,
    userinfo_extra: Option<Value>,
}

#[derive(Clone)]
pub struct MockIdp {
    inner: Arc<Mutex<IdpState>>,
    pub jwks_hits: Arc<AtomicUsize>,
    pub token_hits: Arc<AtomicUsize>,
    pub issuer: String,
    pub ca_file: PathBuf,
    dir_guard: Arc<tempfile::TempDir>,
}

#[derive(Clone)]
struct Shared {
    idp: Arc<Mutex<IdpState>>,
    jwks_hits: Arc<AtomicUsize>,
    token_hits: Arc<AtomicUsize>,
}

async fn discovery(State(s): State<Shared>) -> Json<Value> {
    let iss = s.idp.lock().unwrap().issuer.clone();
    Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{iss}/auth"),
        "token_endpoint": format!("{iss}/token"),
        "jwks_uri": format!("{iss}/jwks"),
        "userinfo_endpoint": format!("{iss}/userinfo"),
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256", "ES256", "ML-DSA-65"],
    }))
}

async fn jwks(State(s): State<Shared>) -> Json<Value> {
    s.jwks_hits.fetch_add(1, Ordering::SeqCst);
    let g = s.idp.lock().unwrap();
    Json(json!({ "keys": g.keys.iter().map(SigningKey::jwk).collect::<Vec<_>>() }))
}

async fn token(
    State(shared): State<Shared>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> axum::response::Response {
    shared.token_hits.fetch_add(1, Ordering::SeqCst);
    let expected = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    if headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code")
        || form.get("redirect_uri").map(String::as_str) != Some("https://vpn.example.com/oidc/callback")
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_request"}))).into_response();
    }
    let mut g = shared.idp.lock().unwrap();
    let Some(p) = form.get("code").and_then(|c| g.codes.remove(c)) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != p.challenge {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant", "pkce": true})),
        )
            .into_response();
    }
    let key = &g.keys[g.current];
    let id_token = match p.sign {
        Sign::Normal => key.sign(
            &json!({"alg": key.alg(), "kid": key.kid, "typ": "JWT"}),
            &p.claims,
        ),
        Sign::Kid(kid) => key.sign(&json!({"alg": key.alg(), "kid": kid, "typ": "JWT"}), &p.claims),
        Sign::None => format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(p.claims.to_string())
        ),
        Sign::Hs256 => {
            let input = format!(
                "{}.{}",
                URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#),
                URL_SAFE_NO_PAD.encode(p.claims.to_string())
            );
            let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, CLIENT_SECRET.as_bytes());
            let tag = ring::hmac::sign(&k, input.as_bytes());
            format!("{input}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
        }
    };
    drop(g);
    Json(json!({
        "access_token": format!("at-{}", p.claims["sub"].as_str().unwrap_or_default()),
        "token_type": "Bearer",
        "expires_in": 300,
        "id_token": id_token,
    }))
    .into_response()
}

async fn userinfo(State(s): State<Shared>, headers: HeaderMap) -> axum::response::Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let Some(sub) = auth.strip_prefix("Bearer at-") else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let g = s.idp.lock().unwrap();
    let mut v = json!({ "sub": sub });
    if let Some(groups) = &g.groups_in_userinfo {
        v["groups"] = groups.clone();
    }
    if let Some(Value::Object(extra)) = &g.userinfo_extra {
        for (k, x) in extra {
            v[k] = x.clone();
        }
    }
    Json(v).into_response()
}

impl MockIdp {
    #[expect(
        clippy::unused_async,
        clippy::unused_async_trait_impl,
        reason = "async like the other harness constructors; every test awaits it"
    )]
    pub async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert = dir.path().join("idp.pem");
        let key = dir.path().join("idp.key");
        std::fs::write(&cert, ck.cert.pem()).unwrap();
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let issuer = format!("https://localhost:{port}/realms/test");

        let pem = include_bytes!("../fixtures/rsa-test-key.pem");
        let der = PrivatePkcs8KeyDer::from_pem_slice(pem).unwrap();
        let rsa = RsaKeyPair::from_pkcs8(der.secret_pkcs8_der()).unwrap();
        let state = Arc::new(Mutex::new(IdpState {
            issuer: issuer.clone(),
            keys: vec![SigningKey {
                kid: "rsa-1".into(),
                key: Key::Rsa(rsa),
            }],
            current: 0,
            codes: HashMap::new(),
            groups_in_userinfo: None,
            userinfo_extra: None,
        }));
        let shared = Shared {
            idp: state.clone(),
            jwks_hits: Arc::new(AtomicUsize::new(0)),
            token_hits: Arc::new(AtomicUsize::new(0)),
        };
        let app = Router::new()
            .route("/realms/test/.well-known/openid-configuration", get(discovery))
            .route("/realms/test/jwks", get(jwks))
            .route("/realms/test/token", post(token))
            .route("/realms/test/userinfo", get(userinfo))
            .with_state(shared.clone());
        ikepass::tls::install_default_provider();
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(
            ikepass::tls::server_config(&cert, &key, None).unwrap(),
        );
        let server = axum_server::tls_rustls::from_tcp_rustls(listener, tls).unwrap();
        tokio::spawn(async move {
            let _ = server.serve(app.into_make_service()).await;
        });
        Self {
            inner: state,
            jwks_hits: shared.jwks_hits,
            token_hits: shared.token_hits,
            issuer,
            ca_file: cert,
            dir_guard: Arc::new(dir),
        }
    }

    /// Adds an ES256 key and signs with it from now on (key rotation at the `IdP`).
    pub fn rotate_key(&self, kid: &str) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let k = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let mut g = self.inner.lock().unwrap();
        g.keys.push(SigningKey {
            kid: kid.into(),
            key: Key::Es(k),
        });
        g.current = g.keys.len() - 1;
    }

    /// Adds an ML-DSA-65 key (RFC 9964 AKP) and signs with it from now on.
    pub fn rotate_ml_dsa_key(&self, kid: &str) {
        let k =
            aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_65_SIGNING).unwrap();
        let mut g = self.inner.lock().unwrap();
        g.keys.push(SigningKey {
            kid: kid.into(),
            key: Key::MlDsa(k),
        });
        g.current = g.keys.len() - 1;
    }

    pub fn set_userinfo_groups(&self, groups: Option<Value>) {
        self.inner.lock().unwrap().groups_in_userinfo = groups;
    }

    /// More claims for the `UserInfo` response (an object).
    pub fn set_userinfo_extra(&self, extra: Option<Value>) {
        self.inner.lock().unwrap().userinfo_extra = extra;
    }

    pub fn default_claims(&self, sub: &str, nonce: &str) -> Value {
        let now = now_secs();
        json!({
            "iss": self.issuer,
            "sub": sub,
            "aud": CLIENT_ID,
            "exp": now + 300,
            "iat": now,
            "nonce": nonce,
            "auth_time": now,
            "acr": "phr",
            "amr": ["pwd", "otp"],
            "email": format!("{sub}@example.com"),
            "email_verified": true,
            "name": format!("User {sub}"),
            "preferred_username": sub,
            "groups": ["staff", "everyone"],
        })
    }

    /// Plays the `IdP` side of the authorization request in `location` and returns the
    /// callback path. `edit` may change the claims or the signing mode.
    pub fn authorize(&self, location: &str, sub: &str, edit: impl FnOnce(&mut Value, &mut Sign)) -> String {
        let url = Url::parse(location).unwrap();
        assert!(location.starts_with(&self.issuer), "{location}");
        let q: HashMap<String, String> = url.query_pairs().into_owned().collect();
        assert_eq!(q["response_type"], "code");
        assert_eq!(q["client_id"], CLIENT_ID);
        assert_eq!(q["code_challenge_method"], "S256");
        assert_eq!(q["redirect_uri"], "https://vpn.example.com/oidc/callback");
        let mut claims = self.default_claims(sub, &q["nonce"]);
        let mut sign = Sign::Normal;
        edit(&mut claims, &mut sign);
        let code = format!("code-{}", uuid::Uuid::now_v7().simple());
        self.inner.lock().unwrap().codes.insert(
            code.clone(),
            Pending {
                claims,
                challenge: q["code_challenge"].clone(),
                sign,
            },
        );
        format!("/oidc/callback?code={code}&state={}", q["state"])
    }
}

pub struct Resp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn location(&self) -> String {
        self.headers
            .get(header::LOCATION)
            .map_or_default(|v| v.to_str().unwrap().to_owned())
    }
    /// The `value` of the first `<input name="{name}" value="...">`.
    pub fn input(&self, name: &str) -> String {
        let html = self.text();
        let marker = format!("name=\"{name}\" value=\"");
        let start = html
            .find(&marker)
            .unwrap_or_else(|| panic!("no input {name} in {html}"))
            + marker.len();
        let end = html[start..].find('"').unwrap();
        html[start..start + end].to_owned()
    }
}

/// A browser: keeps cookies and sends requests through the router (no TCP).
pub struct App {
    pub state: AppState,
    router: Router,
    cookies: HashMap<String, String>,
    pub ip: SocketAddr,
    pub origin: Option<String>,
    /// `Sec-Fetch-Site` sent with form posts (browsers since 2023; absent by default).
    pub fetch_site: Option<String>,
    dir_guard: Arc<tempfile::TempDir>,
}

pub struct Options {
    pub max_devices: u32,
    pub extra_policy: String,
    pub issuer_override: Option<String>,
    pub default_class: String,
    /// More lines for the `[oidc]` section.
    pub oidc_extra: String,
    /// The `[notify]` section and anything after it (`[geo]`, `[audit]`...).
    pub notify: String,
    /// More environment variables (secrets named by `*_env`).
    pub env: Vec<(String, String)>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_devices: 5,
            extra_policy: String::new(),
            issuer_override: None,
            default_class: String::new(),
            oidc_extra: String::new(),
            notify: DEFAULT_NOTIFY.into(),
            env: Vec::new(),
        }
    }
}

impl App {
    pub async fn start(idp: &MockIdp, opts: Options) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("keys.toml");
        std::fs::write(&key, format!("k1 = \"{}\"\n", encode_key(&[9u8; 32]))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o400)).unwrap();
        }
        let issuer = opts.issuer_override.clone().unwrap_or_else(|| idp.issuer.clone());
        let toml = format!(
            r#"
[server]
public_listen = "127.0.0.1:0"
internal_listen = "127.0.0.1:0"
metrics_listen = "127.0.0.1:0"
public_url = "{PUBLIC_URL}"
shutdown_grace_secs = 1

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1"]

[storage]
url = "sqlite://{db}"

[crypto]
primary = "k1"
key_file = "{key}"

[oidc]
issuer = "{issuer}"
client_id = "{CLIENT_ID}"
client_secret_env = "IKEPASS_OIDC_CLIENT_SECRET"
scopes = ["openid", "email", "profile"]
admin_groups = ["vpn-admins"]
ca_file = "{ca}"
{oidc_extra}

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"

[policy]
max_devices_per_user = {max}
default_class = "{default_class}"
{extra}

[[class_map]]
idp_group = "vpn-admins"
class = "vg:admin"

[[class_map]]
idp_group = "staff"
class = "vg:staff"

[[class_map]]
idp_group = "contractors"
class = "vg:contractor"

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"

{notify}
"#,
            db = dir.path().join("ikepass.db").display(),
            key = key.display(),
            ca = idp.ca_file.display(),
            max = opts.max_devices,
            extra = opts.extra_policy,
            default_class = opts.default_class,
            oidc_extra = opts.oidc_extra,
            notify = opts.notify,
        );
        let path = dir.path().join("config.toml");
        std::fs::write(&path, toml).unwrap();
        let mut env = EnvMap::from_pairs([
            ("IKEPASS_RADIUS_TOKEN", RADIUS_TOKEN),
            ("IKEPASS_OIDC_CLIENT_SECRET", CLIENT_SECRET),
            ("IKEPASS_DAE_SECRET_GW1", "dae-secret-0123456789"),
        ]);
        for (k, v) in &opts.env {
            env.insert(k.clone(), v.clone());
        }
        let settings = Settings::load(&path, &env).unwrap();
        let srv = Server::prepare(settings).await.unwrap();
        let state = srv.state().clone();
        if let Some(o) = &state.oidc {
            o.set_refetch_cooldown(std::time::Duration::ZERO);
        }
        Self {
            router: ikepass::http::public_router(state.clone()),
            state,
            cookies: HashMap::new(),
            ip: "203.0.113.10:50000".parse().unwrap(),
            origin: Some(PUBLIC_URL.into()),
            fetch_site: None,
            dir_guard: Arc::new(dir),
        }
    }

    /// Another browser on the same server (fresh cookie jar).
    pub fn new_browser(&self) -> Self {
        Self {
            state: self.state.clone(),
            router: self.router.clone(),
            cookies: HashMap::new(),
            ip: self.ip,
            origin: self.origin.clone(),
            fetch_site: self.fetch_site.clone(),
            dir_guard: self.dir_guard.clone(),
        }
    }

    pub fn cookie(&self, name: &str) -> Option<&String> {
        self.cookies.get(name)
    }

    pub fn clear_cookies(&mut self) {
        self.cookies.clear();
    }

    pub async fn send(&mut self, mut req: Request<Body>) -> Resp {
        if !self.cookies.is_empty() {
            let c = self
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req.headers_mut().insert(header::COOKIE, c.parse().unwrap());
        }
        // The pages are localised; the assertions read English unless a test asks otherwise.
        if !req.headers().contains_key(header::ACCEPT_LANGUAGE) {
            req.headers_mut()
                .insert(header::ACCEPT_LANGUAGE, header::HeaderValue::from_static("en"));
        }
        req.extensions_mut().insert(ConnectInfo(self.ip));
        let resp = self.router.clone().oneshot(req).await.unwrap();
        let status = resp.status();
        let headers = resp.headers().clone();
        for sc in headers.get_all(header::SET_COOKIE) {
            let sc = sc.to_str().unwrap();
            let (kv, attrs) = sc.split_once(';').unwrap_or((sc, ""));
            let (k, v) = kv.split_once('=').unwrap();
            if attrs.contains("Max-Age=0") {
                self.cookies.remove(k);
            } else {
                self.cookies.insert(k.to_owned(), v.to_owned());
            }
        }
        let body = axum::body::to_bytes(resp.into_body(), 4 << 20)
            .await
            .unwrap()
            .to_vec();
        Resp {
            status,
            headers,
            body,
        }
    }

    pub async fn get(&mut self, path: &str) -> Resp {
        self.send(Request::get(path).body(Body::empty()).unwrap()).await
    }

    pub async fn get_json(&mut self, path: &str) -> Resp {
        self.send(
            Request::get(path)
                .header(header::ACCEPT, "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
    }

    pub async fn post(&mut self, path: &str, form: &[(&str, &str)]) -> Resp {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut b = Request::post(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(o) = &self.origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(s) = &self.fetch_site {
            b = b.header("sec-fetch-site", s);
        }
        self.send(b.body(Body::from(body)).unwrap()).await
    }

    pub async fn post_json_accept(&mut self, path: &str, form: &[(&str, &str)]) -> Resp {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let mut b = Request::post(path)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/problem+json");
        if let Some(o) = &self.origin {
            b = b.header(header::ORIGIN, o);
        }
        if let Some(s) = &self.fetch_site {
            b = b.header("sec-fetch-site", s);
        }
        self.send(b.body(Body::from(body)).unwrap()).await
    }

    /// Full login round trip. Returns the callback response.
    pub async fn login_with(
        &mut self,
        idp: &MockIdp,
        login_path: &str,
        sub: &str,
        edit: impl FnOnce(&mut Value, &mut Sign),
    ) -> Resp {
        let r = self.get(login_path).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        let cb = idp.authorize(&r.location(), sub, edit);
        self.get(&cb).await
    }

    pub async fn login(&mut self, idp: &MockIdp, sub: &str) -> Resp {
        let r = self.login_with(idp, "/login", sub, |_, _| {}).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        r
    }

    /// Signs in with a step-up for issuance and returns the new-device form.
    pub async fn login_for_issue(&mut self, idp: &MockIdp, sub: &str) -> Resp {
        let r = self.login_with(idp, "/login?purpose=issue", sub, |_, _| {}).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.text());
        assert_eq!(r.location(), "/devices/new");
        let form = self.get("/devices/new").await;
        assert_eq!(form.status, StatusCode::OK, "{}", form.text());
        form
    }

    /// Submits the new-device form and returns the pickup path.
    pub async fn issue(&mut self, label: &str, os: &str) -> Resp {
        let form = self.get("/devices/new").await;
        assert_eq!(form.status, StatusCode::OK, "{}", form.text());
        let csrf = form.input("csrf");
        let key = form.input("idempotency_key");
        self.post(
            "/devices",
            &[
                ("csrf", &csrf),
                ("idempotency_key", &key),
                ("label", label),
                ("os", os),
            ],
        )
        .await
    }

    /// The config file the server was started with (CLI tests).
    pub fn config_path(&self) -> std::path::PathBuf {
        self.dir_guard.path().join("config.toml")
    }

    pub async fn csrf(&mut self) -> String {
        let r = self.get("/devices").await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.text());
        r.input("csrf")
    }

    pub async fn audit_actions(&self) -> Vec<(String, String)> {
        sqlx::query_as("SELECT action, result FROM audit_log ORDER BY seq")
            .fetch_all(&self.state.pool)
            .await
            .unwrap()
    }
}

pub fn problem_code(r: &Resp) -> String {
    let v: Value = serde_json::from_slice(&r.body).unwrap_or_else(|_| panic!("not JSON: {}", r.text()));
    v["code"].as_str().unwrap_or_default().to_owned()
}

/// The sign-in link of the page a POST gets when it needs a recent sign-in.
pub fn reauth_link(r: &Resp) -> String {
    let t = r.text();
    let start = t
        .find(r#"id="reauth-login" class="btn btn-primary" href=""#)
        .map_or_else(|| panic!("no sign-in link in {t}"), |i| i + 48);
    let end = t[start..].find('"').unwrap();
    t[start..start + end]
        .replace("&amp;", "&")
        .replace("&#38;", "&")
        .replace("&#x2f;", "/")
        .replace("&#47;", "/")
}

/// Pulls the error code out of the HTML error page.
pub fn html_code(r: &Resp) -> String {
    let t = r.text();
    let start = t
        .find("<code>E_")
        .map_or_else(|| panic!("no code in {t}"), |i| i + 6);
    let end = t[start..].find('<').unwrap();
    t[start..start + end].to_owned()
}
