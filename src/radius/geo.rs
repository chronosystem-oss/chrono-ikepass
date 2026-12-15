/*
 * chrono-ikepass
 * geo.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Country / ASN lookup for mismatch detection (design §8.4). [`Mmdb`] reads `MaxMind` DB
//! files (`[geo] country_mmdb` / `asn_mmdb`: `GeoLite2` or DB-IP Lite Country and ASN, N-9);
//! [`NoGeo`] answers nothing, so no flag is raised.

use std::net::IpAddr;
use std::path::Path;

use maxminddb::{PathElement, Reader};

use crate::config::GeoConfig;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub asn: Option<String>,
}

pub trait GeoLookup: Send + Sync {
    fn lookup(&self, ip: IpAddr) -> GeoInfo;
}

#[derive(Debug, Default)]
pub struct NoGeo;

impl GeoLookup for NoGeo {
    fn lookup(&self, _ip: IpAddr) -> GeoInfo {
        GeoInfo::default()
    }
}

/// The MMDB readers. Files are read into memory once; SIGHUP builds a new instance.
pub struct Mmdb {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}

impl std::fmt::Debug for Mmdb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Mmdb")
            .field(
                "country",
                &self.country.as_ref().map(|r| r.metadata().database_type.clone()),
            )
            .field(
                "asn",
                &self.asn.as_ref().map(|r| r.metadata().database_type.clone()),
            )
            .finish()
    }
}

fn open(key: &str, path: &Path) -> Result<Reader<Vec<u8>>, String> {
    Reader::open_readfile(path).map_err(|e| format!("{key} {}: {e}", path.display()))
}

impl Mmdb {
    pub fn load(cfg: &GeoConfig) -> Result<Self, String> {
        Ok(Self {
            country: cfg
                .country_mmdb
                .as_deref()
                .map(|p| open("geo.country_mmdb", p))
                .transpose()?,
            asn: cfg
                .asn_mmdb
                .as_deref()
                .map(|p| open("geo.asn_mmdb", p))
                .transpose()?,
        })
    }
}

impl GeoLookup for Mmdb {
    fn lookup(&self, ip: IpAddr) -> GeoInfo {
        let country = self.country.as_ref().and_then(|r| {
            r.lookup(ip)
                .ok()?
                .decode_path::<String>(&[PathElement::Key("country"), PathElement::Key("iso_code")])
                .ok()
                .flatten()
        });
        let asn = self.asn.as_ref().and_then(|r| {
            r.lookup(ip)
                .ok()?
                .decode_path::<u32>(&[PathElement::Key("autonomous_system_number")])
                .ok()
                .flatten()
                .map(|n| format!("AS{n}"))
        });
        GeoInfo { country, asn }
    }
}

/// Flag kinds (metric label `kind`). IP differences alone never flag (§8.4).
pub fn mismatches(approved: &GeoInfo, connecting: &GeoInfo) -> Vec<&'static str> {
    let differs = |a: &Option<String>, b: &Option<String>| matches!((a, b), (Some(x), Some(y)) if x != y);
    let mut out = Vec::new();
    if differs(&approved.country, &connecting.country) {
        out.push("country_change");
    }
    if differs(&approved.asn, &connecting.asn) {
        out.push("asn_change");
    }
    out
}

#[cfg(test)]
#[path = "../../tests/support/mmdb.rs"]
mod mmdb_writer;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmdb_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("geo.mmdb");
        std::fs::write(&path, super::mmdb_writer::sample()).unwrap();
        let cfg = GeoConfig {
            enabled: true,
            country_mmdb: Some(path.clone()),
            asn_mmdb: Some(path),
        };
        let db = Mmdb::load(&cfg).unwrap();
        assert_eq!(
            db.lookup("192.0.2.7".parse().unwrap()),
            GeoInfo {
                country: Some("JP".into()),
                asn: Some("AS64500".into())
            }
        );
        assert_eq!(
            db.lookup("198.51.100.1".parse().unwrap()).country.as_deref(),
            Some("US")
        );
        // Not in the database, and IPv6 in an IPv4 database: nothing.
        assert_eq!(db.lookup("10.0.0.1".parse().unwrap()), GeoInfo::default());
        assert_eq!(db.lookup("2001:db8::1".parse().unwrap()), GeoInfo::default());
        let missing = GeoConfig {
            enabled: true,
            country_mmdb: Some(dir.path().join("none.mmdb")),
            asn_mmdb: None,
        };
        assert!(Mmdb::load(&missing).unwrap_err().contains("geo.country_mmdb"));
    }

    fn g(c: Option<&str>, a: Option<&str>) -> GeoInfo {
        GeoInfo {
            country: c.map(Into::into),
            asn: a.map(Into::into),
        }
    }

    #[test]
    fn only_known_differences_flag() {
        assert!(mismatches(&g(Some("JP"), Some("AS1")), &g(Some("JP"), Some("AS1"))).is_empty());
        assert_eq!(
            mismatches(&g(Some("JP"), Some("AS1")), &g(Some("US"), Some("AS2"))),
            ["country_change", "asn_change"]
        );
        assert!(mismatches(&g(None, None), &g(Some("US"), Some("AS2"))).is_empty());
        assert!(mismatches(&g(Some("JP"), None), &g(None, Some("AS2"))).is_empty());
        assert_eq!(NoGeo.lookup("192.0.2.1".parse().unwrap()), GeoInfo::default());
    }
}
