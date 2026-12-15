/*
 * chrono-ikepass
 * schema.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Typed configuration schema. Every section denies unknown fields.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize};
use url::Url;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: TlsConfig,
    #[serde(default)]
    pub internal_tls: Option<InternalTlsConfig>,
    pub storage: StorageConfig,
    pub crypto: CryptoConfig,
    /// Optional until M1; `/readyz` reports it as not configured.
    #[serde(default)]
    pub oidc: Option<OidcConfig>,
    pub vpn: VpnConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub class_map: Vec<ClassRule>,
    #[serde(default)]
    pub radius: RadiusConfig,
    #[serde(default)]
    pub nas: Vec<NasConfig>,
    #[serde(default)]
    pub notify: NotifyConfig,
    #[serde(default)]
    pub geo: GeoConfig,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub scheduler: SchedulerConfig,
    #[serde(default)]
    pub session: SessionConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub ui: UiConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    #[serde(default = "d_public_listen")]
    pub public_listen: SocketAddr,
    #[serde(default = "d_internal_listen")]
    pub internal_listen: SocketAddr,
    #[serde(default = "d_metrics_listen")]
    pub metrics_listen: SocketAddr,
    pub public_url: Url,
    #[serde(default)]
    pub default_locale: Locale,
    /// Seconds to wait for in-flight requests on SIGTERM/SIGINT.
    #[serde(default = "d_shutdown_grace")]
    pub shutdown_grace_secs: u64,
}

fn d_public_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 443))
}
fn d_internal_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}
fn d_metrics_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9464))
}
fn d_shutdown_grace() -> u64 {
    10
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    Ja,
    En,
}

impl Locale {
    pub fn as_str(self) -> &'static str {
        match self {
            Locale::Ja => "ja",
            Locale::En => "en",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    /// Terminate TLS in ikepass with rustls.
    #[default]
    Rustls,
    /// Plain HTTP behind a reverse proxy that terminates TLS.
    Proxy,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub mode: TlsMode,
    #[serde(default, deserialize_with = "empty_path_as_none")]
    pub cert_file: Option<PathBuf>,
    #[serde(default, deserialize_with = "empty_path_as_none")]
    pub key_file: Option<PathBuf>,
    /// Proxies whose `X-Forwarded-For` is trusted (proxy mode only).
    #[serde(default)]
    pub trusted_proxies: Vec<ProxyNet>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct InternalTlsConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Empty = no mTLS.
    #[serde(default, deserialize_with = "empty_path_as_none")]
    pub client_ca_file: Option<PathBuf>,
}

/// An IP network or a single address (treated as /32 or /128).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyNet(pub IpNet);

impl ProxyNet {
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.0.contains(&ip)
    }
}

impl FromStr for ProxyNet {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        if let Ok(net) = s.parse::<IpNet>() {
            return Ok(Self(net.trunc()));
        }
        s.parse::<IpAddr>()
            .map(|ip| Self(IpNet::from(ip)))
            .map_err(|_| format!("{s:?} is not an IP address or CIDR"))
    }
}

impl Serialize for ProxyNet {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for ProxyNet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// `sqlite:///absolute/path.db` or `sqlite:relative.db`.
    pub url: String,
    /// Apply pending migrations on `serve`.
    #[serde(default = "d_true")]
    pub auto_migrate: bool,
    #[serde(default = "d_busy_timeout")]
    pub busy_timeout_ms: u64,
    #[serde(default = "d_max_conn")]
    pub max_connections: u32,
}

fn d_true() -> bool {
    true
}
fn d_busy_timeout() -> u64 {
    5000
}
fn d_max_conn() -> u32 {
    8
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    pub primary: String,
    /// TOML file `{ <key_id> = "base64:..." }`, mode 0400.
    #[serde(default, deserialize_with = "empty_path_as_none")]
    pub key_file: Option<PathBuf>,
    /// Env var holding `id=base64:...,id2=base64:...` (alternative to `key_file`).
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub keys_env: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    pub issuer: Url,
    pub client_id: String,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub client_secret_env: Option<String>,
    #[serde(default = "d_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "d_groups_claim")]
    pub groups_claim: String,
    #[serde(default = "d_username_claim")]
    pub username_claim: String,
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Non-empty: the only ID token algorithms accepted (e.g. `["ML-DSA-65"]` once the `IdP` has
    /// moved to post-quantum signatures). Empty = every asymmetric algorithm ikepass supports.
    #[serde(default)]
    pub id_token_algs: Vec<String>,
    /// PEM bundle to trust for the `IdP` instead of the system roots (private CA).
    #[serde(default, deserialize_with = "empty_path_as_none")]
    pub ca_file: Option<PathBuf>,
    /// Non-empty: sign-in needs a verified `email` in one of these domains (S-7, threat-model
    /// R15). `example.com` matches exactly; `.example.com` matches any subdomain only.
    #[serde(default)]
    pub allowed_email_domains: Vec<String>,
    /// Accept an `email` whose `email_verified` is missing or false (`IdPs` that never send it).
    #[serde(default)]
    pub allow_unverified_email: bool,
    /// Every listed claim (ID token, else `UserInfo`) must hold one of the values, e.g.
    /// `hd = ["example.com"]` for Google or `tid = ["<tenant id>"]` for Entra ID.
    #[serde(default, deserialize_with = "claim_values")]
    pub required_claims: BTreeMap<String, Vec<String>>,
}

/// `name = "value"` or `name = ["a", "b"]`.
fn claim_values<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    let m = BTreeMap::<String, OneOrMany>::deserialize(d)?;
    Ok(m.into_iter()
        .map(|(k, v)| match v {
            OneOrMany::One(s) => (k, vec![s]),
            OneOrMany::Many(v) => (k, v),
        })
        .collect())
}

fn d_scopes() -> Vec<String> {
    ["openid", "email", "profile"].map(String::from).to_vec()
}
fn d_groups_claim() -> String {
    "groups".into()
}
fn d_username_claim() -> String {
    "preferred_username".into()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VpnConfig {
    /// Domain part of login names.
    pub domain: String,
    pub server_address: String,
    pub remote_identifier: String,
    pub display_name: String,
    /// Apple `OnDemandEnabled` (design §7.2). Off by default: an expired approval would retry forever.
    #[serde(default)]
    pub on_demand: bool,
    /// Apple `IncludeAllNetworks` (full tunnel). Organisation policy.
    #[serde(default)]
    pub include_all_networks: bool,
    /// Windows only (design §7.3). Empty = full tunnel (`-SplitTunneling:$false`); otherwise
    /// split tunnel with these routes (`Add-VpnConnectionRoute`). Windows does not route by
    /// the gateway's traffic selectors; Apple and Android do.
    #[serde(default)]
    pub windows_split_routes: Vec<String>,
    /// Windows only (design §7.3, threat-model R14, S-4). `true`: the script carries the
    /// password and saves it by connecting once. `false`: the script creates the connection
    /// without the password, which the user pastes from the pickup page at the first connect.
    #[serde(default = "d_true")]
    pub windows_embed_secret: bool,
}

/// How issuance and approval ask for a sign-in during the request (a max age of 0).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reauth {
    /// `prompt=login`: the `IdP` repeats the whole sign-in.
    #[default]
    PromptLogin,
    /// `acr_values` only: the `IdP`'s step-up asks for what the level needs (Keycloak: a
    /// Level of Authentication condition with Max Age 0). `auth_time` must still be new.
    AcrValues,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct PolicyConfig {
    pub approval_hours: u32,
    pub credential_days: u32,
    pub rotation_grace_days: u32,
    pub max_devices_per_user: u32,
    pub issue_grants_approval: bool,
    pub require_admin_approval: bool,
    /// 0 = a sign-in during this request (see `reauth`).
    pub issuance_max_age_secs: u32,
    pub approval_max_age_secs: u32,
    pub acr_values: Vec<String>,
    /// How a max age of 0 asks the `IdP` for a new sign-in.
    pub reauth: Reauth,
    /// Empty = refuse issuance when no `class_map` rule matches.
    pub default_class: String,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            approval_hours: 9,
            credential_days: 180,
            rotation_grace_days: 7,
            max_devices_per_user: 5,
            issue_grants_approval: true,
            require_admin_approval: false,
            issuance_max_age_secs: 0,
            approval_max_age_secs: 0,
            acr_values: Vec::new(),
            reauth: Reauth::default(),
            default_class: String::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClassRule {
    pub idp_group: String,
    pub class: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct RadiusConfig {
    /// Env var holding the HTTP Basic password used by `rlm_rest`.
    pub token_env: String,
    /// HTTP Basic user name used by `rlm_rest`.
    pub username: String,
    /// `Acct-Interim-Interval` returned on Access-Accept (seconds).
    pub acct_interim_secs: u32,
    /// Delay of the Disconnect-Request for a session whose Framed-IP-Address made the
    /// request that disconnects it, so the response can still pass the tunnel (0 = none).
    pub dae_in_tunnel_delay_secs: u32,
    /// Identical `radius.reject` rows (login name, reason, NAS) within this many seconds are
    /// written as one row with a count (0 = one row per reject).
    pub reject_audit_window_secs: u32,
}

impl Default for RadiusConfig {
    fn default() -> Self {
        Self {
            token_env: "IKEPASS_RADIUS_TOKEN".into(),
            username: "freeradius".into(),
            acct_interim_secs: 300,
            dae_in_tunnel_delay_secs: 3,
            reject_audit_window_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NasConfig {
    pub name: String,
    pub nas_identifier: String,
    /// When set, `NAS-IP-Address` must also match.
    #[serde(default)]
    pub nas_ip_address: Option<IpAddr>,
    pub dae_address: SocketAddr,
    pub dae_secret_env: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyEvent {
    DeviceIssued,
    DeviceRevoked,
    CredentialExpiring,
    PendingAdmin,
    /// An administrator allowed a `pending_admin` device (M5).
    DeviceAllowed,
    ApprovalCreated,
    FlagRaised,
    DaeFailed,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct NotifyConfig {
    pub notify_user_on: Vec<NotifyEvent>,
    pub notify_admin_on: Vec<NotifyEvent>,
    pub admin_emails: Vec<String>,
    pub smtp: Option<SmtpConfig>,
    pub webhook: Vec<WebhookConfig>,
    /// PEM bundle trusted instead of the system roots for SMTP and webhooks (private CA).
    #[serde(deserialize_with = "empty_path_as_none")]
    pub ca_file: Option<PathBuf>,
    /// Hours a notification is retried (exponential backoff) before it is given up.
    pub retry_hours: u32,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        use NotifyEvent::{
            CredentialExpiring, DaeFailed, DeviceAllowed, DeviceIssued, DeviceRevoked, FlagRaised,
            PendingAdmin,
        };
        Self {
            notify_user_on: vec![
                DeviceIssued,
                DeviceRevoked,
                CredentialExpiring,
                PendingAdmin,
                DeviceAllowed,
            ],
            notify_admin_on: vec![PendingAdmin, FlagRaised, DaeFailed],
            admin_emails: Vec::new(),
            smtp: None,
            webhook: Vec::new(),
            ca_file: None,
            retry_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub host: String,
    #[serde(default = "d_smtp_port")]
    pub port: u16,
    /// STARTTLS on `port` (true) or implicit TLS / SMTPS (false).
    #[serde(default = "d_true")]
    pub starttls: bool,
    pub from: String,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub username: Option<String>,
    #[serde(default, deserialize_with = "empty_string_as_none")]
    pub password_env: Option<String>,
    /// Seconds to wait for the SMTP server per command.
    #[serde(default = "d_smtp_timeout")]
    pub timeout_secs: u32,
}

fn d_smtp_timeout() -> u32 {
    30
}

fn d_smtp_port() -> u16 {
    587
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub url: Url,
    /// `whsec_<base64>` (Standard Webhooks) or any other string used as raw key bytes.
    pub secret_env: String,
    /// Events sent to this webhook. Absent = `notify_admin_on`.
    #[serde(default)]
    pub events: Option<Vec<NotifyEvent>>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoConfig {
    pub enabled: bool,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub country_mmdb: Option<PathBuf>,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub asn_mmdb: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct RetentionConfig {
    pub audit_days: u32,
    pub sessions_days: u32,
    pub devices_days: u32,
    pub approvals_days: u32,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            audit_days: 400,
            sessions_days: 90,
            devices_days: 400,
            approvals_days: 400,
        }
    }
}

/// Periodic jobs (design §2.7, §2.9, §5.5).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SchedulerConfig {
    /// Seconds between passes.
    pub interval_secs: u32,
    /// An open session is disconnected (DAE) this long after its approval or credential ended.
    pub expiry_grace_secs: u32,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            interval_secs: 60,
            expiry_grace_secs: 120,
        }
    }
}

/// Browser sign-in sessions (design §4.3).
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct SessionConfig {
    /// Absolute lifetime of a non-admin session.
    pub absolute_secs: u32,
    /// Absolute lifetime of a session that signed in as an admin (S-6). Group membership is
    /// read only at sign-in, so this bounds how long a removed admin keeps admin rights.
    pub admin_absolute_secs: u32,
    /// A session unused for this long ends.
    pub idle_secs: u32,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            absolute_secs: 8 * 3600,
            admin_absolute_secs: 3600,
            idle_secs: 3600,
        }
    }
}

/// Where audit rows are copied as JSON Lines besides the database (design §8.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditExport {
    #[default]
    None,
    Stdout,
    Syslog,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SyslogFacility {
    Auth,
    #[default]
    Authpriv,
    Daemon,
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}

impl SyslogFacility {
    /// RFC 5424 facility code.
    pub fn code(self) -> u8 {
        match self {
            SyslogFacility::Auth => 4,
            SyslogFacility::Authpriv => 10,
            SyslogFacility::Daemon => 3,
            SyslogFacility::Local0 => 16,
            SyslogFacility::Local1 => 17,
            SyslogFacility::Local2 => 18,
            SyslogFacility::Local3 => 19,
            SyslogFacility::Local4 => 20,
            SyslogFacility::Local5 => 21,
            SyslogFacility::Local6 => 22,
            SyslogFacility::Local7 => 23,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct AuditConfig {
    pub export: AuditExport,
    /// Unix datagram socket of the local syslog daemon.
    pub syslog_socket: PathBuf,
    pub syslog_facility: SyslogFacility,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            export: AuditExport::None,
            syslog_socket: PathBuf::from("/dev/log"),
            syslog_facility: SyslogFacility::Authpriv,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct LogConfig {
    pub format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive; `RUST_LOG` wins when set.
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Text,
            level: "info".into(),
        }
    }
}

/// `[ui]`: branding of the web pages. Every key is optional.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct UiConfig {
    /// Directory whose files are served under `/theme/` (`theme.css`, `logo.svg`, ...).
    #[serde(deserialize_with = "empty_path_as_none")]
    pub theme_dir: Option<PathBuf>,
    /// Replaces the localised product name in the top bar and the page titles.
    #[serde(deserialize_with = "empty_string_as_none")]
    pub product_name: Option<String>,
    /// Alternative text of the logo. Defaults to the product name.
    #[serde(deserialize_with = "empty_string_as_none")]
    pub logo_alt: Option<String>,
    /// IANA zone of the times on the pages and in the emails. Default `UTC`.
    pub time_zone: crate::timezone::DisplayZone,
}

fn empty_path_as_none<'de, D: Deserializer<'de>>(d: D) -> Result<Option<PathBuf>, D::Error> {
    Ok(Option::<String>::deserialize(d)?
        .filter(|s| !s.is_empty())
        .map(PathBuf::from))
}

fn empty_string_as_none<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(Option::<String>::deserialize(d)?.filter(|s| !s.is_empty()))
}
