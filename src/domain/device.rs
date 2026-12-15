/*
 * chrono-ikepass
 * device.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/12/15.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Device state and platform (design §2.3, §5). The spellings are the database CHECK values
//! in `migrations/sqlite/0001_init.sql`, the JSON of the API and the audit details.

use super::text_enum::text_enum;

text_enum! {
    /// Where a device is in its life.
    pub enum DeviceStatus {
        PendingAdmin = "pending_admin",
        Active = "active",
        Revoked = "revoked",
        Expired = "expired",
    }
}

impl DeviceStatus {
    /// Counts toward the per-user device limit and can still be revoked or replaced.
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Active | Self::PendingAdmin)
    }
}

text_enum! {
    /// Why a device was revoked (`devices.revoke_reason`, the audit details and the
    /// `device_revoked` notification).
    pub enum RevokeReason {
        /// The owner revoked it.
        User = "user",
        Admin = "admin",
        /// An administrator refused a pending device.
        AdminReject = "admin_reject",
        /// The owner revoked every device.
        RevokeAll = "revoke_all",
        /// The replacement signed in first.
        Rotated = "rotated",
        /// The rotation grace period ended.
        RotationGrace = "rotation_grace",
        /// `ikepass admin device revoke`.
        Cli = "cli",
    }
}

impl RevokeReason {
    /// The device was replaced by a newer one rather than withdrawn.
    #[must_use]
    pub const fn is_rotation(self) -> bool {
        matches!(self, Self::Rotated | Self::RotationGrace)
    }
}

text_enum! {
    /// The operating system a device was issued for.
    pub enum Os {
        Ios = "ios",
        Ipados = "ipados",
        Macos = "macos",
        Windows = "windows",
        Android = "android",
        Other = "other",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spellings_round_trip() {
        for s in DeviceStatus::ALL {
            assert_eq!(s.as_str().parse::<DeviceStatus>(), Ok(*s));
            assert_eq!(serde_json::to_string(s).unwrap(), format!("\"{}\"", s.as_str()));
        }
        for o in Os::ALL {
            assert_eq!(o.as_str().parse::<Os>(), Ok(*o));
        }
    }

    #[test]
    fn spellings_match_the_database_check() {
        use crate::domain::text_enum::{check_values, spellings};
        let sql = include_str!("../../migrations/sqlite/0001_init.sql");
        assert_eq!(check_values(sql, "status"), spellings(DeviceStatus::ALL));
        assert_eq!(check_values(sql, "os"), spellings(Os::ALL));
    }

    #[test]
    fn unknown_values_are_rejected() {
        assert!("Active".parse::<DeviceStatus>().is_err());
        assert!("".parse::<DeviceStatus>().is_err());
        assert!("linux".parse::<Os>().is_err());
        assert!(serde_json::from_str::<Os>("\"IOS\"").is_err());
    }

    #[test]
    fn rotation_reasons() {
        let rot: Vec<_> = RevokeReason::ALL.iter().filter(|r| r.is_rotation()).collect();
        assert_eq!(rot, [&RevokeReason::Rotated, &RevokeReason::RotationGrace]);
    }

    #[test]
    fn only_active_and_pending_are_live() {
        let live: Vec<_> = DeviceStatus::ALL.iter().filter(|s| s.is_live()).collect();
        assert_eq!(live, [&DeviceStatus::PendingAdmin, &DeviceStatus::Active]);
    }
}
