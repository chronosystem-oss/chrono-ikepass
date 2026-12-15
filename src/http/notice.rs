/*
 * chrono-ikepass
 * notice.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Notices after an action (design §4.3): the redirect after a POST carries
//! `?notice=<code>[,<code>]`, and the page shows the catalogue text of each known code at its
//! top. Only codes of [`CODES`] are shown; any other value is dropped, so no text of the URL
//! ever reaches the page. No JavaScript is needed; `static/app.js` only removes the
//! parameter from the address bar so a reload does not show it again.

use super::i18n::Ui;

/// The VPN of this browser is cut a few seconds later (design §2.8).
pub(crate) const DISCONNECT_SOON: &str = "disconnect-soon";

/// (code, alert style, button label for the `reauth-*` codes).
const CODES: &[(&str, &str, Option<&str>)] = &[
    ("approved", "success", None),
    ("approval-revoked", "success", None),
    ("renamed", "success", None),
    ("revoked", "success", None),
    ("revoked-all", "success", None),
    ("admin-allowed", "success", None),
    ("admin-rejected", "success", None),
    ("admin-revoked", "success", None),
    ("admin-disconnected", "success", None),
    // Back from the sign-in a POST asked for: the action has not run; press it again.
    ("reauth-approve", "success", Some("approve")),
    ("reauth-rotate", "success", Some("rotate")),
    ("reauth-issue", "success", Some("issue-submit")),
    (DISCONNECT_SOON, "warning", None),
    // The pickup page shows these itself; a URL cannot ask for them.
    ("issued", "success", None),
    ("rotated", "success", None),
];

const PAGE_ONLY: [&str; 2] = ["issued", "rotated"];

/// At most this many codes are read from one URL.
const MAX: usize = 4;

/// One alert at the top of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    pub code: &'static str,
    /// `success` or `warning` (the `alert-*` class).
    pub tone: &'static str,
    pub text: String,
}

fn known(code: &str) -> Option<&'static (&'static str, &'static str, Option<&'static str>)> {
    CODES.iter().find(|(c, _, _)| *c == code)
}

/// The catalogue id of the button an action (`approve`, `rotate`, `issue`) is pressed with.
pub fn button(action: &str) -> &'static str {
    known(&format!("reauth-{action}"))
        .and_then(|(_, _, label)| *label)
        .unwrap_or("issue-submit")
}

/// The catalogue text of a known code.
pub fn text(t: &Ui, code: &str) -> Option<Notice> {
    let (code, tone, action) = known(code)?;
    let text = match action {
        Some(label) => t.fmt("notice-reauth", &[("action", t.get(label))]),
        None => t.get(&format!("notice-{code}")).to_owned(),
    };
    Some(Notice { code, tone, text })
}

/// The notices named by a `?notice=` value: known codes only, each once.
pub fn parse(t: &Ui, raw: &str) -> Vec<Notice> {
    let mut out: Vec<Notice> = Vec::new();
    for code in raw.split(',').take(MAX).map(str::trim) {
        if PAGE_ONLY.contains(&code) {
            continue;
        }
        if let Some(n) = text(t, code)
            && !out.iter().any(|o| o.code == n.code)
        {
            out.push(n);
        }
    }
    out
}

/// `path` with `codes`, plus [`DISCONNECT_SOON`] when `held`.
pub fn to(path: &str, codes: &[&str], held: bool) -> String {
    let mut all: Vec<&str> = codes.iter().copied().filter(|c| known(c).is_some()).collect();
    if held {
        all.push(DISCONNECT_SOON);
    }
    if all.is_empty() {
        return path.to_owned();
    }
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}notice={}", all.join(","))
}

/// Every code, for the catalogue tests.
#[cfg(test)]
pub fn all_codes() -> impl Iterator<Item = &'static str> {
    CODES.iter().map(|(c, _, _)| *c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Locale;

    #[test]
    fn known_codes_only() {
        let t = crate::i18n::ui(Locale::En);
        let n = parse(t, "approved,disconnect-soon,approved,<script>,x");
        let codes: Vec<_> = n.iter().map(|n| (n.code, n.tone)).collect();
        assert_eq!(codes, [("approved", "success"), (DISCONNECT_SOON, "warning")]);
        assert!(parse(t, "").is_empty());
        assert!(parse(t, "Your account is locked, call +1 555").is_empty());
        // Only the first few codes are read.
        assert!(parse(t, "x,x,x,x,approved").is_empty());
        assert!(parse(t, "issued,rotated").is_empty(), "the pickup page's own");
    }

    #[test]
    fn reauth_names_the_button() {
        let t = crate::i18n::ui(Locale::En);
        let n = text(t, "reauth-rotate").unwrap();
        assert!(n.text.contains(t.get("rotate")), "{}", n.text);
        assert_eq!(button("approve"), "approve");
        assert_eq!(button("issue"), "issue-submit");
    }

    #[test]
    fn paths() {
        assert_eq!(to("/devices", &[], false), "/devices");
        assert_eq!(
            to("/devices", &["revoked"], true),
            "/devices?notice=revoked,disconnect-soon"
        );
        assert_eq!(
            to("/devices?x=1", &["renamed"], false),
            "/devices?x=1&notice=renamed"
        );
        assert_eq!(to("/devices", &["nope"], false), "/devices");
    }

    #[test]
    fn every_code_has_text() {
        for l in crate::i18n::LOCALES {
            let t = crate::i18n::ui(l);
            for c in all_codes() {
                let n = text(t, c).unwrap();
                assert!(
                    !n.text.starts_with("notice-") && !n.text.is_empty(),
                    "{c} in {}",
                    l.as_str()
                );
            }
        }
    }
}
