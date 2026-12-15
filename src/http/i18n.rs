/*
 * chrono-ikepass
 * i18n.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Locale per request: the language cookie, then `Accept-Language`, then
//! `server.default_locale`. `POST /lang` sets the cookie (the switch in the page header).

use axum::Form;
use axum::extract::{FromRequestParts, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use serde::Deserialize;

use super::AppState;
use super::error::{AppError, Code};
use super::session::{get_cookie, safe_return_path};
use crate::config::Locale;
pub use crate::i18n::{Ui, negotiate, ui};

pub const LANG_COOKIE: &str = "__Host-ikepass-lang";
const LANG_COOKIE_MAX_AGE: i64 = 365 * 86_400;

pub fn resolve(headers: &HeaderMap, default: Locale) -> Locale {
    if let Some(l) = get_cookie(headers, LANG_COOKIE).and_then(crate::i18n::parse_tag) {
        return l;
    }
    let accept = headers.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok());
    negotiate(accept, default)
}

/// The negotiated catalogue for this request.
#[derive(Debug, Clone, Copy)]
pub struct Lang(pub Locale);

impl Lang {
    pub fn ui(self) -> &'static Ui {
        ui(self.0)
    }
}

impl FromRequestParts<AppState> for Lang {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Lang(resolve(
            &parts.headers,
            state.config.server.default_locale,
        ))))
    }
}

/// `Content-Language` and `Vary` for a localised page.
pub fn mark(resp: &mut Response, locale: Locale) {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_LANGUAGE,
        HeaderValue::from_static(locale.as_str()),
    );
    h.insert(header::VARY, HeaderValue::from_static("Accept-Language, Cookie"));
}

#[derive(Deserialize)]
pub(super) struct LangForm {
    #[serde(default)]
    lang: String,
    #[serde(default)]
    next: String,
}

/// Sets the language cookie. No CSRF token: the switch is also on pages without a session
/// and only changes a display preference. Cross-site posts are still refused by Origin /
/// Sec-Fetch-Site.
pub(super) async fn switch(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(f): Form<LangForm>,
) -> Result<Response, AppError> {
    if let Some(origin) = headers.get(header::ORIGIN) {
        let expected = state.config.server.public_url.origin().ascii_serialization();
        if origin.to_str().ok() != Some(expected.as_str()) {
            return Err(Code::Csrf.into());
        }
    }
    if let Some(site) = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && site != "same-origin"
        && site != "none"
    {
        return Err(Code::Csrf.into());
    }
    let locale = crate::i18n::parse_tag(&f.lang).ok_or(Code::BadRequest)?;
    let next = if f.next == "/" || safe_return_path(&f.next) {
        f.next.as_str()
    } else {
        "/"
    };
    let mut resp = Redirect::to(next).into_response();
    let cookie = format!(
        "{LANG_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={LANG_COOKIE_MAX_AGE}",
        locale.as_str()
    );
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_wins_over_accept_language() {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("en"));
        assert_eq!(resolve(&h, Locale::Ja), Locale::En);
        h.insert(header::COOKIE, HeaderValue::from_static("__Host-ikepass-lang=ja"));
        assert_eq!(resolve(&h, Locale::En), Locale::Ja);
        // Unknown cookie value falls back to Accept-Language.
        h.insert(header::COOKIE, HeaderValue::from_static("__Host-ikepass-lang=fr"));
        assert_eq!(resolve(&h, Locale::Ja), Locale::En);
        assert_eq!(resolve(&HeaderMap::new(), Locale::Ja), Locale::Ja);
    }
}
