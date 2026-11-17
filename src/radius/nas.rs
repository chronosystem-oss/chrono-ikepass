//! Which NAS a request came from (design §6.1 `[[nas]]`).
//!
//! FreeRADIUS already authenticates the NAS with the RADIUS secret; this check stops a
//! request from an unlisted NAS from being accepted or recorded under the wrong name.

use std::net::IpAddr;

use crate::config::NasConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nas {
    /// Configured entry name (or the presented identity when no `[[nas]]` is configured).
    Allowed(String),
    Denied,
}

/// - No `[[nas]]` entries: every NAS is accepted (a startup warning says so).
/// - Otherwise `NAS-Identifier` must equal an entry's `nas_identifier`, and when that
///   entry sets `nas_ip_address`, `NAS-IP-Address` must equal it too.
/// - Without `NAS-Identifier`, only entries with a matching `nas_ip_address` qualify.
pub fn identify(list: &[NasConfig], identifier: Option<&str>, ip: Option<IpAddr>) -> Nas {
    if list.is_empty() {
        let name = identifier
            .map(str::to_owned)
            .or_else(|| ip.map(|i| i.to_string()))
            .unwrap_or_else(|| "unknown".into());
        return Nas::Allowed(name);
    }
    let found = match identifier {
        Some(id) => list
            .iter()
            .find(|n| n.nas_identifier == id)
            .filter(|n| n.nas_ip_address.is_none_or(|want| ip == Some(want))),
        None => list
            .iter()
            .find(|n| n.nas_ip_address.is_some() && n.nas_ip_address == ip),
    };
    found.map_or(Nas::Denied, |n| Nas::Allowed(n.name.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, id: &str, ip: Option<&str>) -> NasConfig {
        NasConfig {
            name: name.into(),
            nas_identifier: id.into(),
            nas_ip_address: ip.map(|s| s.parse().unwrap()),
            dae_address: "127.0.0.1:3799".parse().unwrap(),
            dae_secret_env: "IKEPASS_DAE_SECRET_GW1".into(),
        }
    }

    #[test]
    fn empty_list_accepts_any() {
        assert_eq!(identify(&[], Some("gw9"), None), Nas::Allowed("gw9".into()));
        assert_eq!(
            identify(&[], None, Some("192.0.2.1".parse().unwrap())),
            Nas::Allowed("192.0.2.1".into())
        );
        assert_eq!(identify(&[], None, None), Nas::Allowed("unknown".into()));
    }

    #[test]
    fn identifier_and_optional_ip() {
        let ip = |s: &str| Some(s.parse().unwrap());
        let list = [
            entry("gw1", "gw1-id", None),
            entry("gw2", "gw2-id", Some("192.0.2.20")),
        ];
        assert_eq!(identify(&list, Some("gw1-id"), None), Nas::Allowed("gw1".into()));
        assert_eq!(
            identify(&list, Some("gw1-id"), ip("203.0.113.9")),
            Nas::Allowed("gw1".into())
        );
        assert_eq!(
            identify(&list, Some("gw2-id"), ip("192.0.2.20")),
            Nas::Allowed("gw2".into())
        );
        assert_eq!(identify(&list, Some("gw2-id"), ip("192.0.2.21")), Nas::Denied);
        assert_eq!(identify(&list, Some("gw2-id"), None), Nas::Denied);
        assert_eq!(identify(&list, Some("other"), None), Nas::Denied);
        assert_eq!(
            identify(&list, None, ip("192.0.2.20")),
            Nas::Allowed("gw2".into())
        );
        assert_eq!(identify(&list, None, None), Nas::Denied);
        // Case matters: identifiers are compared exactly.
        assert_eq!(identify(&list, Some("GW1-ID"), None), Nas::Denied);
    }
}
