/*
 * chrono-ikepass
 * timezone.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Display time zone of the web pages and the emails (`[ui] time_zone`, design §6.1).
//!
//! The tz database is compiled in (jiff `tzdb-bundle-always`), so a static musl binary
//! needs no tzdata on the host and renders the same everywhere. Machine-readable output
//! (the audit CSV, the API JSON, webhooks, the CLI) stays UTC RFC 3339.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// An IANA time zone, checked when the configuration is read.
#[derive(Debug, Clone)]
pub struct DisplayZone {
    name: String,
    tz: jiff::tz::TimeZone,
}

impl DisplayZone {
    /// `name` is an IANA name such as `Asia/Tokyo` or `UTC`.
    pub fn parse(name: &str) -> Result<Self, String> {
        let name = name.trim();
        // The bundled database only: no POSIX TZ strings, no files from the host.
        let tz = jiff::tz::db().get(name).map_err(|_| {
            format!("unknown time zone {name:?}: use an IANA name such as \"Asia/Tokyo\" or \"UTC\"")
        })?;
        Ok(Self {
            name: name.to_owned(),
            tz,
        })
    }

    pub fn utc() -> Self {
        Self {
            name: "UTC".into(),
            tz: jiff::tz::TimeZone::UTC,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// `2026-11-19 00:40 JST` for a Unix millisecond timestamp; `-` when out of range.
    pub fn format_ms(&self, ms: i64) -> String {
        match jiff::Timestamp::from_millisecond(ms) {
            Ok(ts) => ts
                .to_zoned_datetime(self.tz.clone())
                .strftime("%Y-%m-%d %H:%M %Z")
                .to_string(),
            Err(_) => "-".into(),
        }
    }

    /// `20:05:13`, `20:06:10` for two Unix millisecond timestamps on the same day; with the
    /// date (`2026-11-18 23:59:50`) when the days differ. `None` when out of range.
    pub fn format_span_ms(&self, first: i64, last: i64) -> Option<(String, String)> {
        let z = |ms| {
            jiff::Timestamp::from_millisecond(ms)
                .ok()
                .map(|t| t.to_zoned_datetime(self.tz.clone()))
        };
        let (a, b) = (z(first)?, z(last)?);
        let fmt = if a.date() == b.date() {
            "%H:%M:%S"
        } else {
            "%Y-%m-%d %H:%M:%S"
        };
        Some((a.strftime(fmt).to_string(), b.strftime(fmt).to_string()))
    }

    /// Unix milliseconds of the first instant of `date` (`YYYY-MM-DD`) in this zone.
    pub fn day_start_ms(&self, date: &str) -> Option<i64> {
        let d: jiff::civil::Date = date.trim().parse().ok()?;
        let z = d.to_zoned_datetime(self.tz.clone()).ok()?;
        Some(z.timestamp().as_millisecond())
    }
}

impl Default for DisplayZone {
    fn default() -> Self {
        Self::utc()
    }
}

impl<'de> Deserialize<'de> for DisplayZone {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s.is_empty() {
            return Ok(Self::utc());
        }
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl Serialize for DisplayZone {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2026-11-18 15:40 UTC
    const T: i64 = 1_795_016_400_000;

    #[test]
    fn utc_and_tokyo_cross_midnight() {
        assert_eq!(DisplayZone::utc().format_ms(T), "2026-11-18 15:40 UTC");
        let tokyo = DisplayZone::parse("Asia/Tokyo").unwrap();
        assert_eq!(tokyo.format_ms(T), "2026-11-19 00:40 JST");
        assert_eq!(DisplayZone::utc().format_ms(i64::MAX), "-");
    }

    #[test]
    fn spans_show_the_date_only_across_days() {
        let tokyo = DisplayZone::parse("Asia/Tokyo").unwrap();
        assert_eq!(
            tokyo.format_span_ms(T - 13_000, T + 57_000).unwrap(),
            ("00:39:47".into(), "00:40:57".into())
        );
        assert_eq!(
            tokyo.format_span_ms(T - 3_600_000, T).unwrap(),
            ("2026-11-18 23:40:00".into(), "2026-11-19 00:40:00".into())
        );
        assert!(tokyo.format_span_ms(0, i64::MAX).is_none());
    }

    #[test]
    fn daylight_saving_zone() {
        let ny = DisplayZone::parse("America/New_York").unwrap();
        assert_eq!(ny.format_ms(T), "2026-11-18 10:40 EST");
        // 2026-07-01 12:00 UTC
        assert_eq!(ny.format_ms(1_782_907_200_000), "2026-07-01 08:00 EDT");
    }

    #[test]
    fn invalid_names_are_rejected() {
        for bad in [
            "Asia/Tokio",
            "JST-9",
            "+09:00",
            "EST5EDT,M3.2.0,M11.1.0",
            "../etc/passwd",
            "   ",
        ] {
            assert!(DisplayZone::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(DisplayZone::parse("UTC").unwrap().name(), "UTC");
    }

    #[test]
    fn day_start_in_the_zone() {
        let tokyo = DisplayZone::parse("Asia/Tokyo").unwrap();
        // 2026-11-19 00:00 JST = 2026-11-18 15:00 UTC
        assert_eq!(tokyo.day_start_ms("2026-11-19"), Some(T - 40 * 60_000));
        assert_eq!(DisplayZone::utc().day_start_ms("2026-02-30"), None);
    }

    #[test]
    fn deserializes_from_config() {
        #[derive(Deserialize)]
        struct C {
            z: DisplayZone,
        }
        let c: C = toml::from_str("z = \"Asia/Tokyo\"").unwrap();
        assert_eq!(c.z.name(), "Asia/Tokyo");
        assert!(toml::from_str::<C>("z = \"Mars/Base\"").is_err());
    }
}
