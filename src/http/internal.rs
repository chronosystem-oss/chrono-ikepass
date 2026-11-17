//! Internal listener for FreeRADIUS rlm_rest (design §4.2). M0 only serves `/healthz`.
//!
//! Every request needs HTTP Basic with the shared token; while not ready the
//! listener answers 503 so FreeRADIUS fails closed.

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine as _;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::AppState;

pub(super) fn router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(super::public::healthz))
        .fallback(|| async { StatusCode::NOT_FOUND })
        .layer(axum::middleware::from_fn_with_state(state.clone(), gate))
        .with_state(state)
}

async fn gate(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let presented = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(parse_basic);
    let authorized = presented.is_some_and(|(user, pass)| {
        credentials_match(
            &user,
            &pass,
            &state.config.radius.username,
            state.radius_token.expose_secret(),
        )
    });
    if !authorized {
        tracing::warn!("internal API: rejected request without valid credentials");
        let mut resp = StatusCode::UNAUTHORIZED.into_response();
        resp.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"ikepass-internal\""),
        );
        return resp;
    }
    if !state.readiness.is_ready() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    next.run(req).await
}

fn parse_basic(value: &str) -> Option<(zeroize::Zeroizing<String>, zeroize::Zeroizing<String>)> {
    let (scheme, encoded) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = zeroize::Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(encoded.trim())
            .ok()?,
    );
    let text = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = text.split_once(':')?;
    Some((user.to_owned().into(), pass.to_owned().into()))
}

/// Compares fixed-length digests in constant time so neither content nor length leaks.
fn credentials_match(user: &str, pass: &str, want_user: &str, want_pass: &str) -> bool {
    let u = Sha256::digest(user.as_bytes()).ct_eq(&Sha256::digest(want_user.as_bytes()));
    let p = Sha256::digest(pass.as_bytes()).ct_eq(&Sha256::digest(want_pass.as_bytes()));
    bool::from(u & p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_basic_forms() {
        let enc = base64::engine::general_purpose::STANDARD.encode("freeradius:tok:en");
        let (u, p) = parse_basic(&format!("Basic {enc}")).unwrap();
        assert_eq!(u.as_str(), "freeradius");
        assert_eq!(p.as_str(), "tok:en");
        assert!(parse_basic(&format!("basic {enc}")).is_some());
        assert!(parse_basic(&format!("Bearer {enc}")).is_none());
        assert!(parse_basic("Basic !!!").is_none());
        let no_colon = base64::engine::general_purpose::STANDARD.encode("nocolon");
        assert!(parse_basic(&format!("Basic {no_colon}")).is_none());
    }

    #[test]
    fn credential_comparison() {
        assert!(credentials_match("freeradius", "secret", "freeradius", "secret"));
        assert!(!credentials_match("freeradius", "secreT", "freeradius", "secret"));
        assert!(!credentials_match("other", "secret", "freeradius", "secret"));
        assert!(!credentials_match("freeradius", "", "freeradius", "secret"));
    }
}
