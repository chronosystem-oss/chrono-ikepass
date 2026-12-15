/*
 * chrono-ikepass
 * theme.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Branding of the web pages (`[ui]`, design §4.3): the product name, and a theme directory
//! whose files are served under `/theme/`.
//!
//! The directory is read once at start-up into memory. Requests never touch the file system,
//! so a path in a URL cannot reach anything outside the files listed here. Only regular files
//! directly in the directory with an allowed name and extension are taken; anything else is
//! skipped with a warning. Changes take effect after a restart.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use sha2::{Digest, Sha256};

use crate::config::UiConfig;
use crate::i18n::Ui;

/// Largest file taken from the theme directory.
pub const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Most files taken from the theme directory.
pub const MAX_FILES: usize = 64;
/// Largest sum of all files.
pub const MAX_TOTAL_BYTES: u64 = 8 * 1024 * 1024;
/// Longest `product_name` / `logo_alt`.
pub const MAX_NAME_CHARS: usize = 64;

/// Served type of an allowed extension.
pub fn content_type(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

/// `theme.css`, `logo-dark.svg`: ASCII letters, digits, `.`, `_`, `-`; starts with a letter
/// or digit; one of the allowed extensions.
fn allowed_name(name: &str) -> Option<&'static str> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return None;
    }
    let (_, ext) = name.rsplit_once('.')?;
    content_type(ext)
}

/// One file of the theme, in memory.
#[derive(Debug)]
pub struct ThemeFile {
    pub body: axum::body::Bytes,
    pub content_type: &'static str,
    /// First 16 hex digits of the SHA-256: the `ETag` and the `?v=` of links.
    pub version: String,
}

fn version_of(body: &[u8]) -> String {
    hex::encode(&Sha256::digest(body)[..8])
}

/// What the page layout needs: names and the URLs of the stylesheets, logos and icon.
#[derive(Debug, Clone)]
pub struct Brand {
    product_name: Option<String>,
    logo_alt: Option<String>,
    pub app_css: String,
    pub app_js: String,
    pub theme_css: Option<String>,
    pub logo: Option<String>,
    pub logo_dark: Option<String>,
    /// (URL, MIME type)
    pub favicon: Option<(String, &'static str)>,
}

pub const APP_CSS: &str = include_str!("../static/app.css");
pub const APP_JS: &str = include_str!("../static/app.js");

static PLAIN: LazyLock<Brand> = LazyLock::new(|| Brand {
    product_name: None,
    logo_alt: None,
    app_css: format!("/static/app.css?v={}", version_of(APP_CSS.as_bytes())),
    app_js: format!("/static/app.js?v={}", version_of(APP_JS.as_bytes())),
    theme_css: None,
    logo: None,
    logo_dark: None,
    favicon: None,
});

impl Brand {
    /// No theme, the localised product name.
    pub fn plain() -> &'static Brand {
        &PLAIN
    }

    /// The configured product name, else the localised one.
    pub fn name<'a>(&'a self, t: &'a Ui) -> &'a str {
        self.product_name.as_deref().unwrap_or_else(|| t.get("app-title"))
    }

    /// Alternative text of the logo: `logo_alt`, else the product name.
    pub fn logo_alt<'a>(&'a self, t: &'a Ui) -> &'a str {
        self.logo_alt.as_deref().unwrap_or_else(|| self.name(t))
    }
}

/// The loaded theme: the files by name and the page branding.
#[derive(Debug)]
pub struct Theme {
    files: BTreeMap<String, ThemeFile>,
    pub brand: Brand,
}

/// Result of reading a theme directory.
#[derive(Debug, Default)]
pub struct Scan {
    pub files: BTreeMap<String, ThemeFile>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Reads the files of `dir`. Used by `config check` and at start-up.
pub fn scan(dir: &Path) -> Scan {
    let mut out = Scan::default();
    let shown = dir.display();
    if !dir.is_absolute() {
        out.errors
            .push(format!("ui.theme_dir {shown} must be an absolute path"));
        return out;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            out.errors
                .push(format!("ui.theme_dir {shown} is not a readable directory: {e}"));
            return out;
        }
    };
    let mut total = 0u64;
    let mut names: Vec<_> = entries.filter_map(Result::ok).collect();
    names.sort_by_key(std::fs::DirEntry::file_name);
    for entry in names {
        let name = entry.file_name().to_string_lossy().into_owned();
        // The entry itself, not what a symlink points to: nothing outside the directory.
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) => {
                out.errors.push(format!("ui.theme_dir: {name}: {e}"));
                continue;
            }
        };
        if !meta.file_type().is_file() {
            out.warnings.push(format!(
                "ui.theme_dir: {name} skipped (only regular files directly in the directory are served)"
            ));
            continue;
        }
        let Some(content_type) = allowed_name(&name) else {
            out.warnings.push(format!(
                "ui.theme_dir: {name} skipped (allowed: names of letters, digits, '.', '_', '-' ending in .css, .svg, .png, .ico or .woff2)"
            ));
            continue;
        };
        if meta.len() > MAX_FILE_BYTES {
            out.errors.push(format!(
                "ui.theme_dir: {name} is {} bytes; the limit is {MAX_FILE_BYTES}",
                meta.len()
            ));
            continue;
        }
        if out.files.len() >= MAX_FILES {
            out.errors
                .push(format!("ui.theme_dir: more than {MAX_FILES} files"));
            break;
        }
        let body = match std::fs::read(entry.path()) {
            Ok(b) => b,
            Err(e) => {
                out.errors.push(format!("ui.theme_dir: {name}: {e}"));
                continue;
            }
        };
        // Grown since the metadata was read.
        if body.len() as u64 > MAX_FILE_BYTES {
            out.errors
                .push(format!("ui.theme_dir: {name} exceeds {MAX_FILE_BYTES} bytes"));
            continue;
        }
        total += body.len() as u64;
        if content_type.starts_with("text/css") && std::str::from_utf8(&body).is_err() {
            out.errors.push(format!("ui.theme_dir: {name} is not UTF-8"));
            continue;
        }
        out.files.insert(
            name,
            ThemeFile {
                version: version_of(&body),
                body: body.into(),
                content_type,
            },
        );
    }
    if total > MAX_TOTAL_BYTES {
        out.errors.push(format!(
            "ui.theme_dir: the files add up to {total} bytes; the limit is {MAX_TOTAL_BYTES}"
        ));
    }
    if out.errors.is_empty() && !out.files.contains_key("theme.css") {
        out.warnings
            .push(format!("ui.theme_dir {shown} has no theme.css"));
    }
    out
}

/// Checks the `product_name` and `logo_alt` values.
pub fn check_names(ui: &UiConfig) -> Vec<String> {
    let mut errors = Vec::new();
    for (key, value) in [
        ("ui.product_name", &ui.product_name),
        ("ui.logo_alt", &ui.logo_alt),
    ] {
        if let Some(v) = value
            && (v.trim().is_empty() || v.chars().count() > MAX_NAME_CHARS || v.chars().any(char::is_control))
        {
            errors.push(format!(
                "{key} must be 1 to {MAX_NAME_CHARS} characters without control characters"
            ));
        }
    }
    errors
}

impl Theme {
    /// No theme directory, no names.
    pub fn none() -> Self {
        Self {
            files: BTreeMap::new(),
            brand: Brand::plain().clone(),
        }
    }

    /// Reads `[ui]`. Errors are the ones `config check` reports.
    pub fn load(ui: &UiConfig) -> Result<Self, Vec<String>> {
        let mut errors = check_names(ui);
        let files = match &ui.theme_dir {
            Some(dir) => {
                let s = scan(dir);
                errors.extend(s.errors);
                for w in s.warnings {
                    tracing::warn!("{w}");
                }
                s.files
            }
            None => BTreeMap::new(),
        };
        if !errors.is_empty() {
            return Err(errors);
        }
        let url = |name: &str| files.get(name).map(|f| format!("/theme/{name}?v={}", f.version));
        let first = |names: &[&str]| names.iter().find_map(|n| url(n));
        let favicon = ["favicon.svg", "favicon.png", "favicon.ico"]
            .iter()
            .find_map(|n| Some((url(n)?, files[*n].content_type)));
        let brand = Brand {
            product_name: ui.product_name.clone(),
            logo_alt: ui.logo_alt.clone(),
            theme_css: url("theme.css"),
            logo: first(&["logo.svg", "logo.png"]),
            logo_dark: first(&["logo-dark.svg", "logo-dark.png"]),
            favicon,
            ..Brand::plain().clone()
        };
        Ok(Self { files, brand })
    }

    pub fn file(&self, name: &str) -> Option<&ThemeFile> {
        self.files.get(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn names() {
        for ok in [
            "theme.css",
            "logo.svg",
            "logo-dark.png",
            "favicon.ico",
            "Inter_400.woff2",
        ] {
            assert!(allowed_name(ok).is_some(), "{ok}");
        }
        for bad in [
            ".theme.css",
            "theme.CSS",
            "theme.js",
            "theme.html",
            "logo.svgz",
            "a b.css",
            "../x.css",
            "x/y.css",
            "-x.css",
            "theme",
            "ロゴ.svg",
        ] {
            assert!(allowed_name(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn loads_regular_files_and_skips_the_rest() {
        let d = dir();
        std::fs::write(d.path().join("theme.css"), ":root{--primary:red}").unwrap();
        std::fs::write(d.path().join("logo.svg"), "<svg/>").unwrap();
        std::fs::write(d.path().join("logo-dark.png"), [0x89, b'P']).unwrap();
        std::fs::write(d.path().join("favicon.ico"), [0u8; 4]).unwrap();
        std::fs::write(d.path().join("evil.html"), "<script>").unwrap();
        std::fs::create_dir(d.path().join("sub")).unwrap();
        std::fs::write(d.path().join("sub/x.css"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", d.path().join("passwd.css")).unwrap();
        let s = scan(d.path());
        assert!(s.errors.is_empty(), "{:?}", s.errors);
        assert_eq!(
            s.files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["favicon.ico", "logo-dark.png", "logo.svg", "theme.css"]
        );
        let joined = s.warnings.join("\n");
        assert!(joined.contains("evil.html") && joined.contains("sub"), "{joined}");
        #[cfg(unix)]
        assert!(joined.contains("passwd.css"), "{joined}");

        let theme = Theme::load(&UiConfig {
            theme_dir: Some(d.path().into()),
            product_name: Some("Example VPN".into()),
            logo_alt: None,
            ..UiConfig::default()
        })
        .unwrap();
        let b = &theme.brand;
        assert!(b.theme_css.as_deref().unwrap().starts_with("/theme/theme.css?v="));
        assert!(b.logo.as_deref().unwrap().starts_with("/theme/logo.svg?v="));
        assert!(
            b.logo_dark
                .as_deref()
                .unwrap()
                .starts_with("/theme/logo-dark.png?v=")
        );
        assert_eq!(b.favicon.as_ref().unwrap().1, "image/x-icon");
        let t = crate::i18n::ui(crate::config::Locale::En);
        assert_eq!(b.name(t), "Example VPN");
        assert_eq!(b.logo_alt(t), "Example VPN");
        assert_eq!(Brand::plain().name(t), t.get("app-title"));
        assert!(theme.file("evil.html").is_none() && theme.file("passwd.css").is_none());
    }

    #[test]
    fn refuses_bad_directories_and_sizes() {
        assert!(!scan(Path::new("relative/theme")).errors.is_empty());
        assert!(!scan(Path::new("/nonexistent/ikepass-theme")).errors.is_empty());
        let d = dir();
        std::fs::write(d.path().join("big.png"), vec![0u8; MAX_FILE_BYTES as usize + 1]).unwrap();
        std::fs::write(d.path().join("theme.css"), [0xff, 0xfe]).unwrap();
        let s = scan(d.path());
        let joined = s.errors.join("\n");
        assert!(
            joined.contains("big.png") && joined.contains("not UTF-8"),
            "{joined}"
        );
        let e = Theme::load(&UiConfig {
            theme_dir: Some(d.path().into()),
            product_name: Some("bad\nname".into()),
            logo_alt: Some(" ".into()),
            ..UiConfig::default()
        })
        .unwrap_err();
        assert_eq!(e.len(), 4, "{e:?}");
    }
}
