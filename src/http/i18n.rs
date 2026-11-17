//! Minimal locale negotiation. Fluent catalogues replace the string table in M4.

use crate::config::Locale;

/// Picks the best supported locale from `Accept-Language`, falling back to `default`.
pub fn negotiate(accept_language: Option<&str>, default: Locale) -> Locale {
    let Some(header) = accept_language else {
        return default;
    };
    let mut best: Option<(f32, Locale)> = None;
    for part in header.split(',') {
        let mut fields = part.split(';');
        let tag = fields.next().unwrap_or_default().trim().to_ascii_lowercase();
        let q = fields
            .filter_map(|f| f.trim().strip_prefix("q="))
            .find_map(|v| v.trim().parse::<f32>().ok())
            .unwrap_or(1.0);
        if q <= 0.0 {
            continue;
        }
        let primary = tag.split('-').next().unwrap_or_default();
        let locale = match primary {
            "ja" => Locale::Ja,
            "en" => Locale::En,
            _ => continue,
        };
        // Strictly greater keeps the first of equal-q entries (header order).
        if best.is_none_or(|(bq, _)| q > bq) {
            best = Some((q, locale));
        }
    }
    best.map_or(default, |(_, l)| l)
}

pub struct IndexText {
    pub title: &'static str,
    pub message: &'static str,
    pub sign_in: &'static str,
}

pub fn index_text(locale: Locale) -> IndexText {
    match locale {
        Locale::Ja => IndexText {
            title: "VPN 端末の承認",
            message: "組織のアカウントでログインし この端末の VPN 接続を登録します。",
            sign_in: "ログイン",
        },
        Locale::En => IndexText {
            title: "VPN device approval",
            message: "Sign in with your organisation account to register this device for VPN access.",
            sign_in: "Sign in",
        },
    }
}

/// UI strings for the signed-in pages. English only until the Fluent catalogues land in M4;
/// templates read every string from here so that M4 only swaps the source.
pub struct Ui {
    pub lang: &'static str,
    pub app_title: &'static str,
    pub sign_out: &'static str,
    pub devices: &'static str,
    pub new_device: &'static str,
    pub no_devices: &'static str,
    pub col_name: &'static str,
    pub col_os: &'static str,
    pub col_status: &'static str,
    pub col_login: &'static str,
    pub col_expires: &'static str,
    pub col_approval: &'static str,
    pub details: &'static str,
    pub limit_reached: &'static str,
    pub no_class: &'static str,
    pub issue_title: &'static str,
    pub issue_intro: &'static str,
    pub label: &'static str,
    pub os: &'static str,
    pub issue_submit: &'static str,
    pub pickup_title: &'static str,
    pub pickup_once: &'static str,
    pub server: &'static str,
    pub remote_id: &'static str,
    pub login_name: &'static str,
    pub secret: &'static str,
    pub copy: &'static str,
    pub copied: &'static str,
    pub download_profile: &'static str,
    pub profile_hint: &'static str,
    pub manual_hint: &'static str,
    pub back_to_devices: &'static str,
    pub rename: &'static str,
    pub revoke: &'static str,
    pub revoke_confirm: &'static str,
    pub revoke_all: &'static str,
    pub revoke_all_hint: &'static str,
    pub rotate: &'static str,
    pub rotate_hint: &'static str,
    pub created: &'static str,
    pub replaces: &'static str,
    pub none: &'static str,
    pub approve: &'static str,
    pub extend_approval: &'static str,
    pub approve_hint: &'static str,
    pub revoke_approval: &'static str,
    pub not_approved: &'static str,
    pub remaining: &'static str,
    pub error_code: &'static str,
    pub correlation: &'static str,
    pub try_again: &'static str,
}

static EN: Ui = Ui {
    lang: "en",
    app_title: "VPN device approval",
    sign_out: "Sign out",
    devices: "Your devices",
    new_device: "Add a device",
    no_devices: "No devices yet.",
    col_name: "Name",
    col_os: "OS",
    col_status: "Status",
    col_login: "Login name",
    col_expires: "Credential expires",
    col_approval: "Approved until",
    details: "Details",
    limit_reached: "You have reached the device limit. Revoke a device to add another.",
    no_class: "Your account is not in a group that may use the VPN. Ask your administrator.",
    issue_title: "Add a device",
    issue_intro: "Open this page on the device you want to connect. The secret is shown only once.",
    label: "Device name",
    os: "Operating system",
    issue_submit: "Create credentials",
    pickup_title: "Your VPN credentials",
    pickup_once: "This page is shown only once. Install the profile or copy the values now.",
    server: "Server",
    remote_id: "Remote ID",
    login_name: "Login name",
    secret: "Password",
    copy: "Copy",
    copied: "Copied",
    download_profile: "Download profile",
    profile_hint: "After downloading, open Settings to install the profile. Delete the file afterwards.",
    manual_hint: "Enter these values in the built-in IKEv2 VPN settings (EAP-MSCHAPv2).",
    back_to_devices: "Back to your devices",
    rename: "Rename",
    revoke: "Revoke",
    revoke_confirm: "Revoking disconnects the device and cannot be undone.",
    revoke_all: "Revoke all devices",
    revoke_all_hint: "Lost a device? Revoke everything and add your devices again.",
    rotate: "Renew credentials",
    rotate_hint: "Creates a new login for this device. The old one stops working after the new one connects.",
    created: "Created",
    replaces: "Replaces",
    none: "-",
    approve: "Approve",
    extend_approval: "Approve again",
    approve_hint: "Approving lets this device connect for the next hours. You will be asked to sign in again. \
                   A connection that is already up keeps its current end time.",
    revoke_approval: "End approval and disconnect",
    not_approved: "Not approved",
    remaining: "left:",
    error_code: "Error code",
    correlation: "Reference",
    try_again: "Continue",
};

pub fn ui() -> &'static Ui {
    &EN
}

impl Ui {
    pub fn error(&self, code: super::error::Code) -> (&'static str, &'static str) {
        use super::error::Code::*;
        match code {
            AuthRequired => ("Sign-in required", "Please sign in to continue."),
            FreshAuthRequired => (
                "Re-authentication required",
                "This action needs a recent sign-in. Sign in again and retry.",
            ),
            Forbidden => ("Not allowed", "You are not allowed to do this."),
            Csrf => (
                "Request rejected",
                "The request could not be verified. Reload the page and try again.",
            ),
            DeviceNotFound => ("Device not found", "The device does not exist."),
            DeviceLimit => ("Device limit reached", "Revoke a device before adding another."),
            DeviceNotActive => (
                "Device not active",
                "The device is revoked, expired or awaiting approval.",
            ),
            TokenUsed => (
                "Already used",
                "This link has already been used. Credentials are shown only once.",
            ),
            TokenExpired => ("Link expired", "This link has expired. Add the device again."),
            IdempotencyConflict => (
                "Conflicting request",
                "This form was already submitted with other values.",
            ),
            RateLimited => ("Too many requests", "Please wait a moment and try again."),
            Internal => ("Something went wrong", "An internal error occurred."),
            BadRequest => ("Invalid input", "Please check the form and try again."),
            NoVpnClass => (
                "No VPN access",
                "Your account is not in a group that may use the VPN. Ask your administrator.",
            ),
            LoginNameUnavailable => (
                "Login name unavailable",
                "A VPN login name could not be assigned to your account. Ask your administrator.",
            ),
            Unavailable => ("Temporarily unavailable", "Sign-in is not available right now."),
        }
    }

    pub fn status(&self, s: &str) -> &'static str {
        match s {
            "active" => "Active",
            "pending_admin" => "Awaiting administrator",
            "revoked" => "Revoked",
            "expired" => "Expired",
            _ => "Unknown",
        }
    }

    pub fn os_name(&self, s: &str) -> &'static str {
        match s {
            "ios" => "iPhone (iOS)",
            "ipados" => "iPad (iPadOS)",
            "macos" => "Mac (macOS)",
            "windows" => "Windows",
            "android" => "Android",
            _ => "Other",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        assert_eq!(negotiate(None, Locale::Ja), Locale::Ja);
        assert_eq!(negotiate(Some("en-US,en;q=0.9"), Locale::Ja), Locale::En);
        assert_eq!(negotiate(Some("fr, en;q=0.5, ja;q=0.8"), Locale::En), Locale::Ja);
        assert_eq!(negotiate(Some("fr, de"), Locale::En), Locale::En);
        assert_eq!(negotiate(Some("ja;q=0, en;q=0.1"), Locale::Ja), Locale::En);
        assert_eq!(negotiate(Some("ja-JP, en"), Locale::En), Locale::Ja);
        assert_eq!(negotiate(Some(""), Locale::En), Locale::En);
    }
}
