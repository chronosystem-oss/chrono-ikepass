//! Country / ASN lookup for mismatch detection (design §8.4). The MMDB-backed lookup
//! (`[geo]`, N-9) is not implemented yet; [`NoGeo`] answers nothing, so no flag is raised.

use std::net::IpAddr;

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
mod tests {
    use super::*;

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
        assert!(NoGeo.lookup("192.0.2.1".parse().unwrap()) == GeoInfo::default());
    }
}
