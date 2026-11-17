//! Minimal locale negotiation. Fluent catalogues replace the string table in M4.

use crate::config::Locale;

/// Picks the best supported locale from `Accept-Language`, falling back to `default`.
pub fn negotiate(accept_language: Option<&str>, default: Locale) -> Locale {
    let Some(header) = accept_language else {
        return default;
    };
    let mut best: Option<(f32, Locale)> = None;
    for part in header.split(',') {
        let mut fields = part.split(';');
        let tag = fields.next().unwrap_or_default().trim().to_ascii_lowercase();
        let q = fields
            .filter_map(|f| f.trim().strip_prefix("q="))
            .find_map(|v| v.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        if q <= 0.0 {
            continue;
        }
        let primary = tag.split('-').next().unwrap_or_default();
        let locale = match primary {
            "ja" => Locale::Ja,
            "en" => Locale::En,
            _ => continue,
        };
        // Strictly greater keeps the first of equal-q entries (header order).
        if best.is_none_or(|(bq, _)| q > bq) {
            best = Some((q, locale));
        }
    }
    best.map_or(default, |(_, l)| l)
}

pub struct IndexText {
    pub title: &'static str,
    pub message: &'static str,
}

pub fn index_text(locale: Locale) -> IndexText {
    match locale {
        Locale::Ja => IndexText {
            title: "VPN 端末の承認",
            message: "準備中です。ログインと端末の登録は次の版で使えるようになります。",
        },
        Locale::En => IndexText {
            title: "VPN device approval",
            message: "Coming soon. Sign-in and device registration arrive in the next release.",
        },
    }
}

#[cfg(test)]
mod tests {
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
    }
}
