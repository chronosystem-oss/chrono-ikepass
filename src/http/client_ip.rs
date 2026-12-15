/*
 * chrono-ikepass
 * client_ip.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Client address resolution for `tls.mode = "proxy"`.

use std::net::IpAddr;

use axum::http::HeaderMap;

use crate::config::ProxyNet;

/// The address used for logging, rate limits and audit. Inserted as a request extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientIp(pub IpAddr);

/// Walks `X-Forwarded-For` from the right while hops are trusted proxies.
///
/// Only consulted when the TCP peer itself is a trusted proxy; otherwise the
/// header is attacker-controlled and ignored.
pub fn resolve(peer: IpAddr, headers: &HeaderMap, trusted: &[ProxyNet]) -> IpAddr {
    let peer = canonical(peer);
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(ip));
    if !is_trusted(peer) {
        return peer;
    }
    let mut client = peer;
    let hops = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect::<Vec<_>>();
    for hop in hops.into_iter().rev() {
        match hop.parse::<IpAddr>() {
            Ok(ip) => {
                client = canonical(ip);
                if !is_trusted(client) {
                    break;
                }
            }
            // A malformed entry ends the trustworthy part of the chain.
            Err(_) => break,
        }
    }
    client
}

fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn nets(list: &[&str]) -> Vec<ProxyNet> {
        list.iter().map(|s| s.parse().unwrap()).collect()
    }

    fn headers(xff: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in xff {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn untrusted_peer_ignores_header() {
        let ip = resolve(
            "198.51.100.7".parse().unwrap(),
            &headers(&["203.0.113.1"]),
            &nets(&["127.0.0.1"]),
        );
        assert_eq!(ip, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn trusted_peer_uses_rightmost_untrusted() {
        let trusted = nets(&["127.0.0.1", "10.0.0.0/8"]);
        let ip = resolve(
            "127.0.0.1".parse().unwrap(),
            &headers(&["203.0.113.9, 198.51.100.2", "10.1.2.3"]),
            &trusted,
        );
        assert_eq!(ip, "198.51.100.2".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn all_trusted_falls_back_to_leftmost() {
        let trusted = nets(&["10.0.0.0/8", "127.0.0.1"]);
        let ip = resolve("127.0.0.1".parse().unwrap(), &headers(&["10.0.0.5"]), &trusted);
        assert_eq!(ip, "10.0.0.5".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn garbage_stops_the_walk() {
        let trusted = nets(&["127.0.0.1"]);
        let ip = resolve(
            "127.0.0.1".parse().unwrap(),
            &headers(&["203.0.113.1, junk"]),
            &trusted,
        );
        assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn no_header_returns_peer() {
        let ip = resolve(
            "127.0.0.1".parse().unwrap(),
            &HeaderMap::new(),
            &nets(&["127.0.0.1"]),
        );
        assert_eq!(ip, "127.0.0.1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn v4_mapped_peer_is_canonicalised() {
        let ip = resolve(
            "::ffff:127.0.0.1".parse().unwrap(),
            &headers(&["203.0.113.4"]),
            &nets(&["127.0.0.1"]),
        );
        assert_eq!(ip, "203.0.113.4".parse::<IpAddr>().unwrap());
    }
}
