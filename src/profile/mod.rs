//! Per-OS connection profiles (design §7).
//!
//! M1 renders the Apple `.mobileconfig`. The Windows `.ps1` and the Android copy screen
//! (design §7.3, §7.4) arrive in M4 as further [`Format`] variants fed by the same [`Input`].

mod mobileconfig;

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::config::VpnConfig;

/// Proposals shared by all generators (design §7.1).
pub mod proposals {
    pub const IKE_ENCRYPTION: &str = "AES-256-GCM";
    pub const IKE_INTEGRITY: &str = "SHA2-384";
    pub const IKE_DH_GROUP: i64 = 20;
    pub const IKE_LIFETIME_MINUTES: i64 = 480;
    pub const CHILD_ENCRYPTION: &str = "AES-256-GCM";
    pub const CHILD_INTEGRITY: &str = "SHA2-256";
    pub const CHILD_DH_GROUP: i64 = 19;
    pub const CHILD_LIFETIME_MINUTES: i64 = 60;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    /// iOS / iPadOS / macOS.
    MobileConfig,
}

impl Format {
    /// The profile format offered for a device OS, if any (M1: Apple only).
    pub fn for_os(os: &str) -> Option<Self> {
        match os {
            "ios" | "ipados" | "macos" => Some(Format::MobileConfig),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Format::MobileConfig => "mobileconfig",
        }
    }
}

/// Everything a generator needs. `secret` is embedded in the output.
pub struct Input<'a> {
    pub device_id: Uuid,
    pub login_name: &'a str,
    pub secret: &'a str,
    pub vpn: &'a VpnConfig,
}

impl std::fmt::Debug for Input<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Input")
            .field("device_id", &self.device_id)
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
        assert_eq!(Format::for_os("ios"), Some(Format::MobileConfig));
        assert_eq!(Format::for_os("windows"), None);
    }
}
