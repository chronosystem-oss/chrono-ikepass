/*
 * chrono-ikepass
 * android.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! The Android copy-and-paste screen (design §7.4).
//!
//! Android's built-in "IKEv2/IPSec `MSCHAPv2`" VPN takes no importable profile, so the pickup
//! page lists the fields of Settings → VPN → Add VPN in the order the dialog shows them, with
//! the labels Android uses (AOSP Settings `vpn_dialog.xml` and `strings.xml`, Android 13 to 16).
//!
//! - There is no separate server ID field: Android uses the server address as the remote
//!   IKE identity (AOSP `VpnIkev2Utils`), so the address must match the certificate.
//! - "`IPSec` CA certificate" left at "(don't verify server)" means no pinned CA; for `IKEv2`
//!   Android then verifies the server against the system trust store (AOSP
//!   `Ikev2VpnProfile`, `IkeSessionParams`).
//! - The strongSwan app's `.sswan` profile is later work (design §7.4).

use super::Input;

/// What the user does with a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Copy the value and paste it.
    Copy,
    /// Copy the hidden password (shown on demand).
    Secret,
    /// Pick the shown option from a list.
    Select,
    /// Leave the default option as it is.
    KeepDefault,
}

#[derive(Debug, Clone)]
pub struct Field {
    /// Catalogue id of the field's label in Android.
    pub id: &'static str,
    pub label: String,
    pub value: String,
    pub action: Action,
    pub note: Option<String>,
}

impl Field {
    pub fn is_copy(&self) -> bool {
        self.action == Action::Copy
    }
    pub fn is_secret(&self) -> bool {
        self.action == Action::Secret
    }
    pub fn action_label(&self, t: &crate::i18n::Ui) -> String {
        match self.action {
            Action::Copy | Action::Secret => String::new(),
            Action::Select => t.get("android-select").to_owned(),
            Action::KeepDefault => t.get("android-keep-default").to_owned(),
        }
    }
}

/// The VPN type as Android lists it (not translated in AOSP).
pub const VPN_TYPE: &str = "IKEv2/IPSec MSCHAPv2";

/// The fields in dialog order. The returned password value is the device secret.
pub fn fields(input: &Input<'_>) -> Vec<Field> {
    let t = input.t;
    let f = |id: &'static str, value: &str, action: Action, note: Option<&str>| Field {
        id,
        label: t.get(id).to_owned(),
        value: value.to_owned(),
        action,
        note: note.map(|n| t.get(n).to_owned()),
    };
    vec![
        f("android-field-name", &input.vpn.display_name, Action::Copy, None),
        f(
            "android-field-type",
            VPN_TYPE,
            Action::Select,
            Some("android-note-type"),
        ),
        f(
            "android-field-server",
            &input.vpn.server_address,
            Action::Copy,
            Some("android-note-server"),
        ),
        f("android-field-identifier", input.login_name, Action::Copy, None),
        f(
            "android-field-ca",
            t.get("android-value-ca"),
            Action::KeepDefault,
            Some("android-note-ca"),
        ),
        f(
            "android-field-server-cert",
            t.get("android-value-server-cert"),
            Action::KeepDefault,
            None,
        ),
        f(
            "android-field-username",
            input.login_name,
            Action::Copy,
            Some("android-note-optional"),
        ),
        f(
            "android-field-password",
            input.secret,
            Action::Secret,
            Some("android-note-optional"),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use uuid::Uuid;

    use super::*;
    use crate::config::{Locale, VpnConfig};
    use crate::i18n::ui;

    fn table(locale: Locale) -> String {
        let vpn = VpnConfig {
            domain: "vpn.example.com".into(),
            server_address: "vpn.example.com".into(),
            remote_identifier: "vpn.example.com".into(),
            display_name: "Example VPN".into(),
            on_demand: false,
            include_all_networks: false,
            windows_split_routes: Vec::new(),
            windows_embed_secret: true,
        };
        let input = Input {
            device_id: Uuid::nil(),
            lineage_id: Uuid::nil(),
            login_name: "alice+k7mq@vpn.example.com",
            secret: "abcd-efgh-jkmn-pqrs-tuvw-xyz2",
            vpn: &vpn,
            t: ui(locale),
        };
        let mut out = String::new();
        for (i, f) in fields(&input).iter().enumerate() {
            writeln!(out, "{}. {} = {} [{:?}]", i + 1, f.label, f.value, f.action).unwrap();
            if let Some(n) = &f.note {
                writeln!(out, "   note: {n}").unwrap();
            }
        }
        out
    }

    #[test]
    fn snapshot_en() {
        insta::assert_snapshot!(table(Locale::En));
    }

    #[test]
    fn snapshot_ja() {
        insta::assert_snapshot!(table(Locale::Ja));
    }

    /// The labels are Android's own (AOSP Settings strings), not ours.
    #[test]
    fn labels_match_aosp() {
        let en: Vec<String> = table(Locale::En)
            .lines()
            .filter(|l| !l.starts_with("   "))
            .map(|l| {
                l.split_once(". ")
                    .unwrap()
                    .1
                    .split(" = ")
                    .next()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(
            en,
            [
                "Name",
                "Type",
                "Server address",
                "IPSec identifier",
                "IPSec CA certificate",
                "IPSec server certificate",
                "Username",
                "Password"
            ]
        );
        let ja = table(Locale::Ja);
        for l in [
            "サーバー アドレス",
            "IPSec ID",
            "IPSec CA 証明書",
            "IPSecサーバー証明書",
            "（サーバーを確認しない）",
        ] {
            assert!(ja.contains(l), "{l}");
        }
    }
}
