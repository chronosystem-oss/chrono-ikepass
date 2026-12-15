/*
 * chrono-ikepass
 * error.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Error responses (design §4.5): HTML for browsers, RFC 9457 problem+json on request.

use askama::Template;
use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use uuid::Uuid;

use super::AppState;
use super::i18n;
use crate::config::Locale;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    AuthRequired,
    FreshAuthRequired,
    Forbidden,
    Csrf,
    DeviceNotFound,
    DeviceLimit,
    DeviceNotActive,
    TokenUsed,
    TokenExpired,
    IdempotencyConflict,
    RateLimited,
    Internal,
    // Added in M1 (see docs/dev-notes.md).
    BadRequest,
    NoVpnClass,
    LoginNameUnavailable,
    Unavailable,
    // Added in M5.
    SessionNotFound,
    // Added in S-7.
    AccountNotAllowed,
    // Added with the browser e2e: an unknown path gets a page, not an empty 404.
    NotFound,
}

impl Code {
    pub const ALL: [Code; 19] = [
        Code::AuthRequired,
        Code::FreshAuthRequired,
        Code::Forbidden,
        Code::Csrf,
        Code::DeviceNotFound,
        Code::DeviceLimit,
        Code::DeviceNotActive,
        Code::TokenUsed,
        Code::TokenExpired,
        Code::IdempotencyConflict,
        Code::RateLimited,
        Code::Internal,
        Code::BadRequest,
        Code::NoVpnClass,
        Code::LoginNameUnavailable,
        Code::Unavailable,
        Code::SessionNotFound,
        Code::AccountNotAllowed,
        Code::NotFound,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Code::AuthRequired => "E_AUTH_REQUIRED",
            Code::FreshAuthRequired => "E_FRESH_AUTH_REQUIRED",
            Code::Forbidden => "E_FORBIDDEN",
            Code::Csrf => "E_CSRF",
            Code::DeviceNotFound => "E_DEVICE_NOT_FOUND",
            Code::DeviceLimit => "E_DEVICE_LIMIT",
            Code::DeviceNotActive => "E_DEVICE_NOT_ACTIVE",
            Code::TokenUsed => "E_TOKEN_USED",
            Code::TokenExpired => "E_TOKEN_EXPIRED",
            Code::IdempotencyConflict => "E_IDEMPOTENCY_CONFLICT",
            Code::RateLimited => "E_RATE_LIMITED",
            Code::Internal => "E_INTERNAL",
            Code::BadRequest => "E_BAD_REQUEST",
            Code::NoVpnClass => "E_NO_VPN_CLASS",
            Code::LoginNameUnavailable => "E_LOGIN_NAME_UNAVAILABLE",
            Code::Unavailable => "E_UNAVAILABLE",
            Code::SessionNotFound => "E_SESSION_NOT_FOUND",
            Code::AccountNotAllowed => "E_ACCOUNT_NOT_ALLOWED",
            Code::NotFound => "E_NOT_FOUND",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Code::AuthRequired | Code::FreshAuthRequired => StatusCode::UNAUTHORIZED,
            Code::Forbidden | Code::Csrf | Code::NoVpnClass | Code::AccountNotAllowed => {
                StatusCode::FORBIDDEN
            }
            Code::DeviceNotFound | Code::SessionNotFound | Code::NotFound => StatusCode::NOT_FOUND,
            Code::DeviceLimit | Code::DeviceNotActive | Code::LoginNameUnavailable => StatusCode::CONFLICT,
            Code::TokenUsed | Code::TokenExpired => StatusCode::GONE,
            Code::IdempotencyConflict => StatusCode::UNPROCESSABLE_ENTITY,
            Code::RateLimited => StatusCode::TOO_MANY_REQUESTS,
            Code::Internal => StatusCode::INTERNAL_SERVER_ERROR,
            Code::BadRequest => StatusCode::BAD_REQUEST,
            Code::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// `E_FRESH_AUTH_REQUIRED` -> `fresh-auth-required`.
    pub fn slug(self) -> String {
        self.as_str()
            .trim_start_matches("E_")
            .to_ascii_lowercase()
            .replace('_', "-")
    }
}

#[derive(Debug, Clone)]
pub struct AppError {
    pub code: Code,
    pub retry_after: Option<u64>,
    pub correlation: Option<Uuid>,
    /// Where the user can recover (e.g. sign in again). Relative path only.
    pub action: Option<String>,
    /// Which check refused the request, for the log only (never shown, never secrets).
    pub detail: Option<String>,
}

impl AppError {
    pub fn new(code: Code) -> Self {
        Self {
            code,
            retry_after: None,
            correlation: None,
            action: None,
            detail: None,
        }
    }

    /// Logs the cause with a correlation id shown to the user. The cause must not hold secrets.
    pub fn internal(cause: impl std::fmt::Display) -> Self {
        let id = Uuid::now_v7();
        tracing::error!(correlation = %id, error = %cause, "internal error");
        Self {
            correlation: Some(id),
            ..Self::new(Code::Internal)
        }
    }

    pub fn rate_limited(retry_after: u64) -> Self {
        Self {
            retry_after: Some(retry_after.max(1)),
            ..Self::new(Code::RateLimited)
        }
    }

    pub fn with_action(mut self, path: impl Into<String>) -> Self {
        self.action = Some(path.into());
        self
    }

    /// Names the failed check for the refusal log. Must not hold tokens, cookies or secrets.
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    /// Refusals logged at info so an operator can tell why a browser got 403.
    fn is_refusal(&self) -> bool {
        matches!(
            self.code,
            Code::Forbidden | Code::Csrf | Code::NoVpnClass | Code::AccountNotAllowed
        )
    }
}

impl From<Code> for AppError {
    fn from(c: Code) -> Self {
        AppError::new(c)
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        AppError::internal(e)
    }
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorPage<'a> {
    t: &'a i18n::Ui,
    brand: &'a crate::theme::Brand,
    title: &'a str,
    message: &'a str,
    code: &'a str,
    correlation: Option<String>,
    action: Option<&'a str>,
    signed_in: bool,
    csrf: &'a str,
    lang_next: Option<String>,
}

impl AppError {
    /// The HTML error page in `locale`.
    fn page(&self, locale: Locale, brand: &crate::theme::Brand) -> Response {
        let t = i18n::ui(locale);
        let (title, message) = t.error(&self.code.slug());
        let page = ErrorPage {
            t,
            brand,
            title: &title,
            message: &message,
            code: self.code.as_str(),
            correlation: self.correlation.map(|c| c.to_string()),
            action: self.action.as_deref(),
            signed_in: false,
            csrf: "",
            lang_next: None,
        };
        let body = page.render().unwrap_or_else(|_| self.code.as_str().to_owned());
        let mut resp = (self.code.status(), Html(body)).into_response();
        i18n::mark(&mut resp, locale);
        let h = resp.headers_mut();
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        if let Some(s) = self.retry_after {
            h.insert(header::RETRY_AFTER, HeaderValue::from(s));
        }
        resp.extensions_mut().insert(self.clone());
        resp
    }
}

impl IntoResponse for AppError {
    /// English here; [`negotiate`] re-renders the page in the request's language.
    fn into_response(self) -> Response {
        self.page(Locale::En, crate::theme::Brand::plain())
    }
}

pub(super) fn wants_json(accept: Option<&HeaderValue>) -> bool {
    accept
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json") || a.contains("application/problem+json"))
}

/// Renders [`AppError`] responses in the request's language, or as problem+json when the
/// client asks for JSON (titles in English: they are for programs).
pub(super) async fn negotiate(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // The admin API always answers in JSON.
    let json = wants_json(req.headers().get(header::ACCEPT)) || req.uri().path().starts_with("/api/");
    let locale = i18n::resolve(req.headers(), state.config.server.default_locale);
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or_else(|| "unmatched".to_owned(), |p| p.as_str().to_owned());
    let method = req.method().clone();
    let resp = next.run(req).await;
    let Some(err) = resp.extensions().get::<AppError>().cloned() else {
        return resp;
    };
    if err.is_refusal() {
        tracing::info!(
            code = err.code.as_str(),
            %method,
            route,
            reason = err.detail.as_deref().unwrap_or("-"),
            "request refused"
        );
    }
    if !json {
        let mut page = err.page(locale, &state.theme.brand);
        if let Some(v) = resp.headers().get(header::WWW_AUTHENTICATE) {
            page.headers_mut().insert(header::WWW_AUTHENTICATE, v.clone());
        }
        return page;
    }
    let t = i18n::ui(Locale::En);
    let (title, _) = t.error(&err.code.slug());
    let type_url = state
        .config
        .server
        .public_url
        .join(&format!("/errors/{}", err.code.slug()))
        .map_or_default(|u| u.to_string());
    let mut body = serde_json::json!({
        "type": type_url,
        "title": title,
        "status": err.code.status().as_u16(),
        "code": err.code.as_str(),
    });
    if let Some(c) = err.correlation {
        body["correlation_id"] = c.to_string().into();
    }
    let mut out = (err.code.status(), body.to_string()).into_response();
    let h = out.headers_mut();
    if let Some(v) = resp.headers().get(header::WWW_AUTHENTICATE) {
        h.insert(header::WWW_AUTHENTICATE, v.clone());
    }
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(s) = err.retry_after {
        h.insert(header::RETRY_AFTER, HeaderValue::from(s));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_and_statuses() {
        assert_eq!(Code::FreshAuthRequired.slug(), "fresh-auth-required");
        assert_eq!(Code::TokenUsed.status(), StatusCode::GONE);
        assert_eq!(Code::IdempotencyConflict.status().as_u16(), 422);
        assert!(wants_json(Some(&HeaderValue::from_static(
            "application/problem+json"
        ))));
        assert!(!wants_json(Some(&HeaderValue::from_static("text/html,*/*"))));
    }
}
