/*
 * chrono-ikepass
 * nas.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Which NAS a request came from (design §6.1 `[[nas]]`).
//!
//! `FreeRADIUS` already authenticates the NAS with the RADIUS secret; this check stops a
//! request from an unlisted NAS from being accepted or recorded under the wrong name.

use std::net::IpAddr;

use crate::config::NasConfig;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nas {
    /// Configured entry name.
    Allowed(String),
    Denied,
}

/// - Configuration refuses an empty list (S-3); an empty list here denies everything.
/// - `NAS-Identifier` must equal an entry's `nas_identifier`, and when that
///   entry sets `nas_ip_address`, `NAS-IP-Address` must equal it too.
/// - Without `NAS-Identifier`, only entries with a matching `nas_ip_address` qualify.
pub fn identify(list: &[NasConfig], identifier: Option<&str>, ip: Option<IpAddr>) -> Nas {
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
    fn empty_list_denies() {
        assert_eq!(identify(&[], Some("gw9"), None), Nas::Denied);
        assert_eq!(
            identify(&[], None, Some("192.0.2.1".parse().unwrap())),
            Nas::Denied
        );
        assert_eq!(identify(&[], None, None), Nas::Denied);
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
