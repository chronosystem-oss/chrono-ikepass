/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Per-OS connection profiles (design §7): the Apple `.mobileconfig`, the Windows
//! PowerShell script and the Android copy-and-paste field list, all fed by the same [`Input`].

pub mod android;
mod mobileconfig;
pub mod windows;

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::VpnConfig;
use crate::domain::device::Os;
use crate::i18n::Ui;

/// Proposals per client (design §7.1). The `STRONGSWAN_*` strings are the same proposals in
/// swanctl.conf syntax; a test checks that contrib/strongswan/swanctl.conf accepts each.
pub mod proposals {
    // Apple (.mobileconfig).
    pub const IKE_ENCRYPTION: &str = "AES-256-GCM";
    pub const IKE_INTEGRITY: &str = "SHA2-384";
    pub const IKE_DH_GROUP: i64 = 20;
    pub const IKE_LIFETIME_MINUTES: i64 = 480;
    pub const CHILD_ENCRYPTION: &str = "AES-256-GCM";
    pub const CHILD_INTEGRITY: &str = "SHA2-256";
    pub const CHILD_DH_GROUP: i64 = 19;
    pub const CHILD_LIFETIME_MINUTES: i64 = 60;
    pub const STRONGSWAN_APPLE_IKE: &str = "aes256gcm16-prfsha384-ecp384";
    pub const STRONGSWAN_APPLE_ESP: &str = "aes256gcm16-ecp256";
    // iOS / macOS 26 and later add a hybrid ML-KEM-768 exchange (RFC 9370 ADDKE1, IKEv2
    // transform ID 36) to the IKE and Child SAs. Older systems ignore the key and offer the
    // classical proposals above, which the gateway still accepts through `ke1_none`.
    pub const APPLE_PQ_KE_METHODS: &[i64] = &[36];
    // A gateway without ML-KEM still connects; the exchange is authenticated, so an attacker
    // cannot strip ADDKE1 from an offer the gateway would accept.
    pub const APPLE_ALLOW_PQ_FALLBACK: i64 = 1;
    pub const STRONGSWAN_APPLE_PQ_IKE: &str = "aes256gcm16-prfsha384-ecp384-ke1_mlkem768";
    pub const STRONGSWAN_APPLE_PQ_ESP: &str = "aes256gcm16-ecp256-ke1_mlkem768";

    // Windows (Set-VpnConnectionIPsecConfiguration). IKE uses CBC + SHA-256 + MODP-2048 for
    // compatibility (GCM in Windows IKE: to be tested on devices, design §7.3).
    pub const WINDOWS_ENCRYPTION_METHOD: &str = "AES256";
    pub const WINDOWS_INTEGRITY_CHECK_METHOD: &str = "SHA256";
    pub const WINDOWS_DH_GROUP: &str = "Group14";
    pub const WINDOWS_CIPHER_TRANSFORM: &str = "GCMAES256";
    pub const WINDOWS_AUTH_TRANSFORM: &str = "GCMAES256";
    pub const WINDOWS_PFS_GROUP: &str = "ECP256";
    pub const STRONGSWAN_WINDOWS_IKE: &str = "aes256-sha256-modp2048";
    pub const STRONGSWAN_WINDOWS_ESP: &str = "aes256gcm16-ecp256";

    // Android's built-in client offers fixed proposals (AOSP VpnIkev2Utils): IKE with MODP
    // 2048-4096 or Curve25519 only (no ECP), the first Child SA without a DH group. Of the
    // gateway's proposals it matches these.
    pub const STRONGSWAN_ANDROID_IKE: &str = "aes256-sha256-modp2048";
    pub const STRONGSWAN_ANDROID_ESP: &str = "aes256gcm16";
}

/// A downloadable profile. Android has none: its values are copied by hand ([`android`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// iOS / iPadOS / macOS.
    MobileConfig,
    /// Windows 10 / 11: a PowerShell script run without administrator rights.
    PowerShell,
}

impl Format {
    /// The profile format offered for a device OS, if any.
    pub fn for_os(os: Os) -> Option<Self> {
        match os {
            Os::Ios | Os::Ipados | Os::Macos => Some(Format::MobileConfig),
            Os::Windows => Some(Format::PowerShell),
            Os::Android | Os::Other => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Format::MobileConfig => "mobileconfig",
            Format::PowerShell => "ps1",
        }
    }

    /// The download path below `/p/{token}/` (design §4.3).
    pub fn path(self) -> &'static str {
        match self {
            Format::MobileConfig => "profile.mobileconfig",
            Format::PowerShell => "install.ps1",
        }
    }
}

/// Everything a generator needs. `secret` is embedded in the output.
pub struct Input<'a> {
    pub device_id: Uuid,
    /// The first device of a rotation chain. Apple's `PayloadIdentifier` is derived from it
    /// so that a renewed profile replaces the installed one (design §2.9).
    pub lineage_id: Uuid,
    pub login_name: &'a str,
    pub secret: &'a str,
    pub vpn: &'a VpnConfig,
    /// Language of the texts inside the profile (descriptions, script messages).
    pub t: &'a Ui,
}

impl std::fmt::Debug for Input<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Input")
            .field("device_id", &self.device_id)
            .field("lineage_id", &self.lineage_id)
            .field("login_name", &self.login_name)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

pub struct Rendered {
    pub content_type: &'static str,
    pub filename: String,
    /// Contains the device secret; zeroized on drop.
    pub body: Zeroizing<Vec<u8>>,
}

#[derive(Debug, thiserror::Error)]
#[error("profile generation failed: {0}")]
pub struct ProfileError(String);

pub fn render(format: Format, input: &Input<'_>) -> Result<Rendered, ProfileError> {
    match format {
        Format::MobileConfig => mobileconfig::render(input),
        Format::PowerShell => windows::render(input),
    }
}

/// A UUID that is stable for a device and a payload slot, so re-downloading or
/// regenerating a profile replaces the installed one instead of adding a copy.
pub fn stable_uuid(device_id: Uuid, slot: &str) -> Uuid {
    let mut h = Sha256::new();
    h.update(b"ikepass-profile-uuid\0");
    h.update(device_id.as_bytes());
    h.update(slot.as_bytes());
    let digest = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&digest[..16]);
    Uuid::new_v8(b)
}

/// `vpn.example.com` -> `com.example.vpn`.
pub fn reverse_dns(domain: &str) -> String {
    domain.rsplit('.').collect::<Vec<_>>().join(".")
}

/// Download name: ASCII only, unique per device (`ikepass-alice-k7mq.mobileconfig`).
pub fn file_stem(login_name: &str) -> String {
    let local = login_name.split('@').next().unwrap_or_default();
    let cleaned: String = local
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("ikepass-{cleaned}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(reverse_dns("vpn.example.com"), "com.example.vpn");
        assert_eq!(file_stem("alice+k7mq@vpn.example.com"), "ikepass-alice-k7mq");
        let id = Uuid::nil();
        assert_eq!(stable_uuid(id, "a"), stable_uuid(id, "a"));
        assert_ne!(stable_uuid(id, "a"), stable_uuid(id, "b"));
        assert_eq!(stable_uuid(id, "a").get_version_num(), 8);
        assert_eq!(Format::for_os(Os::Ios), Some(Format::MobileConfig));
        assert_eq!(Format::for_os(Os::Windows), Some(Format::PowerShell));
        assert_eq!(Format::for_os(Os::Android), None);
        assert_eq!(Format::for_os(Os::Other), None);
    }

    /// Whether a gateway proposal accepts a client proposal: the same core algorithms, and
    /// the client's additional key exchanges (`ke1_...`) all offered, `ke1_none` standing in
    /// for a client that offers none.
    fn accepts(gateway: &str, client: &str) -> bool {
        let split = |p: &str| -> (Vec<String>, Vec<String>) {
            let (ke, core): (Vec<&str>, Vec<&str>) = p.split('-').partition(|t| t.starts_with("ke1_"));
            (
                core.iter().map(ToString::to_string).collect(),
                ke.iter().map(ToString::to_string).collect(),
            )
        };
        let (gc, gk) = split(gateway);
        let (cc, ck) = split(client);
        if gc != cc {
            return false;
        }
        if ck.is_empty() {
            gk.is_empty() || gk.iter().any(|k| k == "ke1_none")
        } else {
            ck.iter().all(|k| gk.contains(k))
        }
    }

    #[test]
    fn accepts_matches_additional_key_exchanges() {
        let pq = "aes256gcm16-ecp256-ke1_mlkem768";
        let classic = "aes256gcm16-ecp256";
        assert!(accepts("aes256gcm16-ecp256-ke1_mlkem768-ke1_none", pq));
        assert!(accepts("aes256gcm16-ecp256-ke1_mlkem768-ke1_none", classic));
        assert!(accepts(classic, classic));
        assert!(!accepts(classic, pq));
        assert!(!accepts("aes256gcm16-ecp256-ke1_mlkem768", classic));
        assert!(!accepts("aes256gcm16-ecp384-ke1_mlkem768-ke1_none", pq));
    }

    /// Every client's proposal is offered by every connection of the contrib gateway config.
    #[test]
    fn contrib_strongswan_accepts_client_proposals() {
        let conf = include_str!("../../contrib/strongswan/swanctl.conf");
        let list = |key: &str| -> Vec<Vec<String>> {
            conf.lines()
                .map(str::trim)
                .filter_map(|l| l.strip_prefix(key)?.trim_start().strip_prefix('='))
                .map(|v| v.split(',').map(|p| p.trim().to_owned()).collect())
                .collect()
        };
        let ike = list("proposals");
        let esp = list("esp_proposals");
        assert_eq!(ike.len(), 2);
        assert_eq!(esp.len(), 2);
        for (name, want, lists) in [
            ("apple ike", proposals::STRONGSWAN_APPLE_IKE, &ike),
            ("apple esp", proposals::STRONGSWAN_APPLE_ESP, &esp),
            ("apple pq ike", proposals::STRONGSWAN_APPLE_PQ_IKE, &ike),
            ("apple pq esp", proposals::STRONGSWAN_APPLE_PQ_ESP, &esp),
            ("windows ike", proposals::STRONGSWAN_WINDOWS_IKE, &ike),
            ("windows esp", proposals::STRONGSWAN_WINDOWS_ESP, &esp),
            ("android ike", proposals::STRONGSWAN_ANDROID_IKE, &ike),
            ("android esp", proposals::STRONGSWAN_ANDROID_ESP, &esp),
        ] {
            for l in lists {
                assert!(l.iter().any(|p| accepts(p, want)), "{name}: {want} not in {l:?}");
            }
        }
    }
}
