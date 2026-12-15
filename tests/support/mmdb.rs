/*
 * chrono-ikepass
 * mmdb.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! A minimal `MaxMind` DB writer for tests: an IPv4 database with 24-bit records whose
//! entries carry `country.iso_code` and `autonomous_system_number` (the fields of the
//! `GeoLite2` / DB-IP Lite Country and ASN databases). Format:
//! <https://maxmind.github.io/MaxMind-DB/>.

#![allow(dead_code, reason = "shared by several test binaries; each uses a subset")]

use std::net::Ipv4Addr;

pub struct Entry<'a> {
    pub net: Ipv4Addr,
    pub prefix: u8,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
}

#[derive(Clone, Copy)]
enum Rec {
    Empty,
    Node(usize),
    Data(usize),
}

fn string(out: &mut Vec<u8>, s: &str) {
    assert!(s.len() < 29);
    out.push(0x40 | s.len() as u8);
    out.extend_from_slice(s.as_bytes());
}
fn u16v(out: &mut Vec<u8>, v: u16) {
    out.push(0xA0 | 2);
    out.extend_from_slice(&v.to_be_bytes());
}
fn u32v(out: &mut Vec<u8>, v: u32) {
    out.push(0xC0 | 4);
    out.extend_from_slice(&v.to_be_bytes());
}
fn u64v(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&[8, 9 - 7]);
    out.extend_from_slice(&v.to_be_bytes());
}
fn map(out: &mut Vec<u8>, n: usize) {
    out.push(0xE0 | n as u8);
}
fn array(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&[n as u8, 11 - 7]);
}

pub fn build(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut nodes: Vec<[Rec; 2]> = vec![[Rec::Empty, Rec::Empty]];
    let mut data = Vec::new();
    let mut offsets = Vec::new();
    for (k, e) in entries.iter().enumerate() {
        offsets.push(data.len());
        let fields = usize::from(e.country.is_some()) + usize::from(e.asn.is_some());
        map(&mut data, fields);
        if let Some(c) = e.country {
            string(&mut data, "country");
            map(&mut data, 1);
            string(&mut data, "iso_code");
            string(&mut data, c);
        }
        if let Some(a) = e.asn {
            string(&mut data, "autonomous_system_number");
            u32v(&mut data, a);
        }
        let bits = u32::from(e.net);
        let mut node = 0;
        for i in 0..e.prefix {
            let b = ((bits >> (31 - i)) & 1) as usize;
            if i + 1 == e.prefix {
                nodes[node][b] = Rec::Data(k);
            } else {
                node = if let Rec::Node(n) = nodes[node][b] {
                    n
                } else {
                    nodes.push([Rec::Empty, Rec::Empty]);
                    let n = nodes.len() - 1;
                    nodes[node][b] = Rec::Node(n);
                    n
                };
            }
        }
    }
    let count = nodes.len();
    let value = |r: Rec| -> u32 {
        (match r {
            Rec::Empty => count,
            Rec::Node(n) => n,
            Rec::Data(k) => count + 16 + offsets[k],
        }) as u32
    };
    let mut out = Vec::new();
    for n in &nodes {
        for r in n {
            let v = value(*r);
            out.extend_from_slice(&v.to_be_bytes()[1..]);
        }
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    map(&mut out, 9);
    string(&mut out, "node_count");
    u32v(&mut out, count as u32);
    string(&mut out, "record_size");
    u16v(&mut out, 24);
    string(&mut out, "ip_version");
    u16v(&mut out, 4);
    string(&mut out, "database_type");
    string(&mut out, "ikepass-test");
    string(&mut out, "languages");
    array(&mut out, 1);
    string(&mut out, "en");
    string(&mut out, "binary_format_major_version");
    u16v(&mut out, 2);
    string(&mut out, "binary_format_minor_version");
    u16v(&mut out, 0);
    string(&mut out, "build_epoch");
    u64v(&mut out, 1_800_000_000);
    string(&mut out, "description");
    map(&mut out, 1);
    string(&mut out, "en");
    string(&mut out, "ikepass test data");
    out
}

/// 192.0.2.0/24 = JP / AS64500, 198.51.100.0/24 = US / AS64501, 203.0.113.0/24 = JP / AS64502.
pub fn sample() -> Vec<u8> {
    build(&[
        Entry {
            net: Ipv4Addr::new(192, 0, 2, 0),
            prefix: 24,
            country: Some("JP"),
            asn: Some(64500),
        },
        Entry {
            net: Ipv4Addr::new(198, 51, 100, 0),
            prefix: 24,
            country: Some("US"),
            asn: Some(64501),
        },
        Entry {
            net: Ipv4Addr::new(203, 0, 113, 0),
            prefix: 24,
            country: Some("JP"),
            asn: Some(64502),
        },
    ])
}
