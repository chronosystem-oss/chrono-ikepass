/*
 * chrono-ikepass
 * i18n.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Localised strings (design §1.4: ja / en) from the Fluent catalogues in `locales/`.
//!
//! The catalogues are compiled in. Messages without variables are formatted once at start-up
//! ([`Ui::get`]); messages with variables are formatted on demand ([`Ui::fmt`]). Unicode
//! isolation marks are off: the output goes into HTML (escaped by askama) and into
//! generated profiles, where invisible marks would end up in names and messages.

use std::collections::HashMap;
use std::sync::LazyLock;

use fluent_bundle::concurrent::FluentBundle;
use fluent_bundle::{FluentArgs, FluentResource, FluentValue};
use fluent_syntax::ast;

use crate::config::Locale;
use crate::domain::device::{DeviceStatus, Os};

pub const LOCALES: [Locale; 2] = [Locale::Ja, Locale::En];

const FTL_JA: &str = include_str!("../locales/ja/ikepass.ftl");
const FTL_EN: &str = include_str!("../locales/en/ikepass.ftl");

fn source(locale: Locale) -> &'static str {
    match locale {
        Locale::Ja => FTL_JA,
        Locale::En => FTL_EN,
    }
}

/// One locale's catalogue.
pub struct Ui {
    locale: Locale,
    bundle: FluentBundle<FluentResource>,
    plain: HashMap<String, String>,
}

impl std::fmt::Debug for Ui {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ui")
            .field("locale", &self.locale)
            .finish_non_exhaustive()
    }
}

/// Message ids in a catalogue source, in file order.
pub fn message_ids(src: &str) -> Vec<String> {
    let res = match FluentResource::try_new(src.to_owned()) {
        Ok(r) | Err((r, _)) => r,
    };
    res.entries()
        .filter_map(|e| match e {
            ast::Entry::Message(m) => Some(m.id.name.to_owned()),
            _ => None,
        })
        .collect()
}

impl Ui {
    fn load(locale: Locale) -> Self {
        let res = match FluentResource::try_new(source(locale).to_owned()) {
            Ok(r) => r,
            Err((r, errors)) => {
                // Unreachable with the shipped catalogues (tested); keep what parsed.
                tracing::error!(
                    locale = locale.as_str(),
                    ?errors,
                    "Fluent catalogue has syntax errors"
                );
                r
            }
        };
        let ids = message_ids(source(locale));
        let lang = locale.as_str().parse().unwrap_or_default();
        let mut bundle = FluentBundle::new_concurrent(vec![lang]);
        bundle.set_use_isolating(false);
        if let Err(errors) = bundle.add_resource(res) {
            tracing::error!(locale = locale.as_str(), ?errors, "Fluent catalogue rejected");
        }
        let mut plain = HashMap::with_capacity(ids.len());
        for id in ids {
            if let Some(pattern) = bundle.get_message(&id).and_then(|m| m.value()) {
                let mut errors = Vec::new();
                let s = bundle.format_pattern(pattern, None, &mut errors);
                // Messages with variables fail without arguments; they go through `fmt`.
                if errors.is_empty() {
                    plain.insert(id.clone(), s.into_owned());
                }
            }
        }
        Self {
            locale,
            bundle,
            plain,
        }
    }

    pub fn locale(&self) -> Locale {
        self.locale
    }

    /// `lang` attribute / `Content-Language`.
    pub fn lang(&self) -> &'static str {
        self.locale.as_str()
    }

    /// A message without variables. An unknown id returns the id itself (and is caught by
    /// the completeness tests).
    pub fn get<'a>(&'a self, id: &'a str) -> &'a str {
        if let Some(s) = self.plain.get(id) {
            s
        } else {
            tracing::warn!(locale = self.lang(), id, "missing message");
            id
        }
    }

    /// A message with string variables.
    pub fn fmt(&self, id: &str, args: &[(&str, &str)]) -> String {
        let Some(pattern) = self.bundle.get_message(id).and_then(|m| m.value()) else {
            tracing::warn!(locale = self.lang(), id, "missing message");
            return id.to_owned();
        };
        let mut fa = FluentArgs::new();
        for (k, v) in args {
            fa.set(*k, FluentValue::from(*v));
        }
        let mut errors = Vec::new();
        let s = self.bundle.format_pattern(pattern, Some(&fa), &mut errors);
        if !errors.is_empty() {
            tracing::warn!(locale = self.lang(), id, ?errors, "message formatting failed");
        }
        s.into_owned()
    }

    pub fn has(&self, id: &str) -> bool {
        self.bundle.has_message(id)
    }

    /// Error page title and message for an error code slug (`device-limit`).
    pub fn error(&self, slug: &str) -> (String, String) {
        (
            self.get(&format!("error-{slug}-title")).to_owned(),
            self.get(&format!("error-{slug}-message")).to_owned(),
        )
    }

    pub fn status(&self, s: DeviceStatus) -> &str {
        self.get(match s {
            DeviceStatus::Active => "status-active",
            DeviceStatus::PendingAdmin => "status-pending_admin",
            DeviceStatus::Revoked => "status-revoked",
            DeviceStatus::Expired => "status-expired",
        })
    }

    pub fn os_name(&self, s: Os) -> &str {
        self.get(match s {
            Os::Ios => "os-ios",
            Os::Ipados => "os-ipados",
            Os::Macos => "os-macos",
            Os::Windows => "os-windows",
            Os::Android => "os-android",
            Os::Other => "os-other",
        })
    }

    /// Remaining time, rounded down to minutes: `8h 12m` / `8 時間 12 分`.
    pub fn duration(&self, ms: i64) -> String {
        let mins = ms.max(0) / 60_000;
        match (mins / 60, mins % 60) {
            (0, 0) => self.get("duration-lt1m").to_owned(),
            (0, m) => self.fmt("duration-m", &[("m", &m.to_string())]),
            (h, m) => self.fmt("duration-hm", &[("h", &h.to_string()), ("m", &format!("{m:02}"))]),
        }
    }
}

static CATALOGUE: LazyLock<[Ui; 2]> = LazyLock::new(|| [Ui::load(Locale::Ja), Ui::load(Locale::En)]);

pub fn ui(locale: Locale) -> &'static Ui {
    match locale {
        Locale::Ja => &CATALOGUE[0],
        Locale::En => &CATALOGUE[1],
    }
}

/// `ja` / `ja-JP` / `en-GB` -> a supported locale.
pub fn parse_tag(tag: &str) -> Option<Locale> {
    let tag = tag.trim().to_ascii_lowercase();
    match tag.split(['-', '_']).next().unwrap_or_default() {
        "ja" => Some(Locale::Ja),
        "en" => Some(Locale::En),
        _ => None,
    }
}

/// Picks the best supported locale from `Accept-Language`, falling back to `default`.
pub fn negotiate(accept_language: Option<&str>, default: Locale) -> Locale {
    let Some(header) = accept_language else {
        return default;
    };
    let mut best: Option<(f32, Locale)> = None;
    for part in header.split(',') {
        let mut fields = part.split(';');
        let tag = fields.next().unwrap_or_default();
        let q = fields
            .filter_map(|f| f.trim().strip_prefix("q="))
            .find_map(|v| v.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        if q <= 0.0 || q.is_nan() {
            continue;
        }
        let Some(locale) = parse_tag(tag) else {
            continue;
        };
        // Strictly greater keeps the first of equal-q entries (header order).
        if best.is_none_or(|(bq, _)| q > bq) {
            best = Some((q, locale));
        }
    }
    best.map_or(default, |(_, l)| l)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use super::*;

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(None, Locale::Ja), Locale::Ja);
        assert_eq!(negotiate(Some("en-US,en;q=0.9"), Locale::Ja), Locale::En);
        assert_eq!(negotiate(Some("fr, en;q=0.5, ja;q=0.8"), Locale::En), Locale::Ja);
        assert_eq!(negotiate(Some("fr, de"), Locale::En), Locale::En);
        assert_eq!(negotiate(Some("ja;q=0, en;q=0.1"), Locale::Ja), Locale::En);
        assert_eq!(negotiate(Some("ja-JP, en"), Locale::En), Locale::Ja);
        assert_eq!(negotiate(Some(""), Locale::En), Locale::En);
        assert_eq!(negotiate(Some("*"), Locale::En), Locale::En);
        assert_eq!(negotiate(Some("en;q=NaN, ja;q=0.2"), Locale::En), Locale::Ja);
        assert_eq!(negotiate(Some("EN-gb;q=0.7,de;q=0.9"), Locale::Ja), Locale::En);
        assert_eq!(parse_tag("ja_JP"), Some(Locale::Ja));
        assert_eq!(parse_tag("jav"), None);
    }

    #[test]
    fn catalogues_parse_cleanly() {
        for l in LOCALES {
            if let Err((_, errors)) = FluentResource::try_new(source(l).to_owned()) {
                panic!("{}: {errors:?}", l.as_str());
            }
        }
    }

    #[test]
    fn every_key_exists_in_every_locale() {
        let ja: BTreeSet<_> = message_ids(FTL_JA).into_iter().collect();
        let en: BTreeSet<_> = message_ids(FTL_EN).into_iter().collect();
        assert!(!en.is_empty());
        let only_en: Vec<_> = en.difference(&ja).collect();
        let only_ja: Vec<_> = ja.difference(&en).collect();
        assert!(
            only_en.is_empty() && only_ja.is_empty(),
            "only en: {only_en:?}, only ja: {only_ja:?}"
        );
        // No duplicate ids (the later one would silently lose).
        assert_eq!(message_ids(FTL_EN).len(), en.len());
        assert_eq!(message_ids(FTL_JA).len(), ja.len());
    }

    /// Variables used per message must match across locales, and every message must
    /// format without errors given its variables.
    #[test]
    fn variables_match_and_format() {
        fn vars(src: &str) -> HashMap<String, BTreeSet<String>> {
            let res = match FluentResource::try_new(src.to_owned()) {
                Ok(r) | Err((r, _)) => r,
            };
            let mut out = HashMap::new();
            for e in res.entries() {
                if let ast::Entry::Message(m) = e {
                    let mut set = BTreeSet::new();
                    if let Some(p) = &m.value {
                        for el in &p.elements {
                            if let ast::PatternElement::Placeable {
                                expression:
                                    ast::Expression::Inline(ast::InlineExpression::VariableReference { id }),
                            } = el
                            {
                                set.insert(id.name.to_owned());
                            }
                        }
                    }
                    out.insert(m.id.name.to_owned(), set);
                }
            }
            out
        }
        let ja = vars(FTL_JA);
        let en = vars(FTL_EN);
        for (id, v) in &en {
            assert_eq!(Some(v), ja.get(id), "variables differ for {id}");
        }
        for l in LOCALES {
            let t = ui(l);
            for (id, v) in &en {
                let args: Vec<(&str, &str)> = v.iter().map(|n| (n.as_str(), "x")).collect();
                let out = t.fmt(id, &args);
                assert!(
                    !out.is_empty() && !out.contains("{$") && out != *id,
                    "{}: {id} -> {out}",
                    l.as_str()
                );
                if v.is_empty() {
                    assert!(t.plain.contains_key(id.as_str()), "{id} should be plain");
                }
            }
        }
    }

    fn referenced_ids(text: &str) -> Vec<String> {
        let mut out = Vec::new();
        for pat in ["t.get(\"", "t.fmt(\""] {
            let mut rest = text;
            while let Some(i) = rest.find(pat) {
                rest = &rest[i + pat.len()..];
                if let Some(end) = rest.find('"') {
                    out.push(rest[..end].to_owned());
                }
            }
        }
        out
    }

    fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, out);
            } else if matches!(p.extension().and_then(|e| e.to_str()), Some("rs" | "html")) {
                out.push(p);
            }
        }
    }

    /// Every literal id used by the templates and the Rust code exists in both catalogues.
    #[test]
    fn templates_and_code_use_existing_keys() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut files = Vec::new();
        walk(&root.join("templates"), &mut files);
        walk(&root.join("src"), &mut files);
        let mut seen = 0;
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap();
            for id in referenced_ids(&text) {
                seen += 1;
                for l in LOCALES {
                    assert!(ui(l).has(&id), "{}: {id} missing in {}", f.display(), l.as_str());
                }
            }
        }
        assert!(seen > 50, "only {seen} references found");
    }

    #[test]
    fn dynamic_keys_exist() {
        for l in LOCALES {
            let t = ui(l);
            for code in crate::http::error::Code::ALL {
                let (title, msg) = t.error(&code.slug());
                assert!(
                    !title.starts_with("error-") && !msg.starts_with("error-"),
                    "{code:?}"
                );
            }
            for s in DeviceStatus::ALL {
                assert!(!t.status(*s).starts_with("status-"));
            }
            for o in Os::ALL {
                assert!(!t.os_name(*o).starts_with("os-"));
            }
        }
    }

    #[test]
    fn durations() {
        let en = ui(Locale::En);
        assert_eq!(en.duration(-5), "<1m");
        assert_eq!(en.duration(59_999), "<1m");
        assert_eq!(en.duration(45 * 60_000 + 30_000), "45m");
        assert_eq!(en.duration((8 * 60 + 2) * 60_000), "8h 02m");
        let ja = ui(Locale::Ja);
        assert_eq!(ja.duration((8 * 60 + 2) * 60_000), "8 時間 02 分");
        assert_eq!(ja.fmt("remaining", &[("time", "5 分")]), "残り 5 分");
        assert_eq!(en.get("no-such-key"), "no-such-key");
    }
}
