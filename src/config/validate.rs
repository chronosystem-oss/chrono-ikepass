/*
 * chrono-ikepass
 * validate.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Semantic validation. Collects every problem so `config check` can report them all at once.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::ops::RangeInclusive;

use super::schema::{
    Config, CryptoConfig, GeoConfig, NasConfig, NotifyConfig, NotifyEvent, OidcConfig, PolicyConfig,
    RadiusConfig, Reauth, RetentionConfig, StorageConfig, TlsMode, UiConfig, VpnConfig,
};
use crate::crypto::is_valid_key_id;
use crate::domain::login::is_valid_domain;

#[derive(Debug, Default)]
pub(crate) struct Report {
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

impl Report {
    pub fn error(&mut self, msg: impl Into<String>) {
        self.errors.push(msg.into());
    }
    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
    fn range(&mut self, key: &str, v: u32, r: RangeInclusive<u32>) {
        if !r.contains(&v) {
            self.error(format!("{key} = {v}: must be in {}..={}", r.start(), r.end()));
        }
    }
}

pub(crate) fn is_valid_env_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// RADIUS Class values we emit and that strongSwan matches as group names.
pub(crate) fn is_valid_class(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ':' | '.' | '_' | '-'))
}

pub(crate) fn validate(c: &Config, r: &mut Report) {
    server(c, r);
    tls(c, r);
    storage(&c.storage, r);
    crypto(&c.crypto, r);
    if let Some(o) = &c.oidc {
        oidc(o, &c.policy, r);
    }
    vpn(&c.vpn, r);
    policy(&c.policy, r);
    class_map(c, r);
    radius(&c.radius, r);
    nas(&c.nas, r);
    notify(&c.notify, r);
    geo(&c.geo, r);
    ui(&c.ui, r);
    retention(&c.retention, r);
    r.range("scheduler.interval_secs", c.scheduler.interval_secs, 1..=3600);
    r.range(
        "scheduler.expiry_grace_secs",
        c.scheduler.expiry_grace_secs,
        0..=3600,
    );
    r.range("session.absolute_secs", c.session.absolute_secs, 300..=7 * 86400);
    r.range(
        "session.admin_absolute_secs",
        c.session.admin_absolute_secs,
        300..=7 * 86400,
    );
    r.range("session.idle_secs", c.session.idle_secs, 60..=7 * 86400);
    if c.session.admin_absolute_secs > c.session.absolute_secs {
        r.error("session.admin_absolute_secs must not exceed session.absolute_secs");
    }
    if c.log.level.trim().is_empty() {
        r.error("log.level must not be empty");
    }
}

fn server(c: &Config, r: &mut Report) {
    let s = &c.server;
    let listeners = [
        ("server.public_listen", s.public_listen),
        ("server.internal_listen", s.internal_listen),
        ("server.metrics_listen", s.metrics_listen),
    ];
    for (i, (a_name, a)) in listeners.iter().enumerate() {
        for (b_name, b) in &listeners[i + 1..] {
            if conflicts(*a, *b) {
                r.error(format!("{a_name} and {b_name} both use {a}"));
            }
        }
    }
    if s.public_url.scheme() != "https" {
        r.error("server.public_url must use https (cookies are __Host- / Secure)");
    }
    if s.public_url.host_str().is_none() {
        r.error("server.public_url must have a host");
    }
    if s.public_url.path() != "/" || s.public_url.query().is_some() {
        r.error("server.public_url must not contain a path or query (cookies use the __Host- prefix)");
    }
    if s.shutdown_grace_secs > 300 {
        r.error("server.shutdown_grace_secs must be <= 300");
    }
    if c.internal_tls.is_none() && !s.internal_listen.ip().is_loopback() {
        r.error("server.internal_listen is not loopback: configure [internal_tls] to expose it");
    }
    if !s.metrics_listen.ip().is_loopback() {
        r.warn("server.metrics_listen is not loopback; /metrics has no authentication");
    }
}

/// Port 0 means "pick any" and never conflicts; otherwise same port on
/// overlapping addresses does.
fn conflicts(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() != 0
        && a.port() == b.port()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

fn tls(c: &Config, r: &mut Report) {
    let t = &c.tls;
    match t.mode {
        TlsMode::Rustls => {
            if t.cert_file.is_none() || t.key_file.is_none() {
                r.error("tls.mode = \"rustls\" requires tls.cert_file and tls.key_file");
            }
            if !t.trusted_proxies.is_empty() {
                r.error("tls.trusted_proxies is only valid with tls.mode = \"proxy\"");
            }
        }
        TlsMode::Proxy => {
            if t.cert_file.is_some() || t.key_file.is_some() {
                r.error("tls.cert_file / tls.key_file are not used with tls.mode = \"proxy\"; remove them");
            }
            if t.trusted_proxies.is_empty() {
                r.error("tls.mode = \"proxy\" requires tls.trusted_proxies (the reverse proxy addresses)");
            }
            if t.trusted_proxies.iter().any(|p| p.0.prefix_len() == 0) {
                r.error("tls.trusted_proxies must not contain 0.0.0.0/0 or ::/0");
            }
        }
    }
}

fn storage(s: &StorageConfig, r: &mut Report) {
    if s.url.starts_with("postgres://") || s.url.starts_with("postgresql://") {
        r.error("storage.url: PostgreSQL is not supported yet; use sqlite://");
    } else if crate::storage::sqlite_path(&s.url).is_none() {
        r.error(format!(
            "storage.url {:?}: expected sqlite:///absolute/path.db or sqlite:relative.db",
            s.url
        ));
    }
    if !(100..=60_000).contains(&s.busy_timeout_ms) {
        r.error("storage.busy_timeout_ms must be in 100..=60000");
    }
    r.range("storage.max_connections", s.max_connections, 1..=64);
}

fn crypto(c: &CryptoConfig, r: &mut Report) {
    if !is_valid_key_id(&c.primary) {
        r.error("crypto.primary must match [A-Za-z0-9_-]{1,32}");
    }
    if c.key_file.is_none() && c.keys_env.is_none() {
        r.error("crypto: set key_file or keys_env");
    }
    if let Some(name) = &c.keys_env
        && !is_valid_env_name(name)
    {
        r.error(format!(
            "crypto.keys_env {name:?} is not a valid environment variable name"
        ));
    }
}

fn oidc(o: &OidcConfig, p: &PolicyConfig, r: &mut Report) {
    if o.issuer.scheme() != "https" {
        r.error("oidc.issuer must use https");
    }
    if o.client_id.trim().is_empty() {
        r.error("oidc.client_id must not be empty");
    }
    if let Some(name) = &o.client_secret_env
        && !is_valid_env_name(name)
    {
        r.error(format!(
            "oidc.client_secret_env {name:?} is not a valid environment variable name"
        ));
    }
    if !o.scopes.iter().any(|s| s == "openid") {
        r.error("oidc.scopes must include \"openid\"");
    }
    if o.groups_claim.is_empty() || o.username_claim.is_empty() {
        r.error("oidc.groups_claim and oidc.username_claim must not be empty");
    }
    for alg in &o.id_token_algs {
        if crate::oidc::jwt::Alg::parse(alg).is_none() {
            r.error(format!(
                "oidc.id_token_algs: {alg:?} is not a supported algorithm"
            ));
        }
    }
    if o.admin_groups.iter().any(|g| g.trim().is_empty()) {
        r.error("oidc.admin_groups must not contain empty names");
    }
    if o.admin_groups.is_empty() {
        r.warn("oidc.admin_groups is empty; nobody can use the admin UI");
    }
    if let Some(ca) = &o.ca_file
        && !ca.is_file()
    {
        r.error(format!("oidc.ca_file {} is not a readable file", ca.display()));
    }
    sign_in_restrictions(o, p, r);
}

/// S-7 / threat-model R15.
fn sign_in_restrictions(o: &OidcConfig, p: &PolicyConfig, r: &mut Report) {
    for d in &o.allowed_email_domains {
        if !is_valid_domain(d.strip_prefix('.').unwrap_or(d)) {
            r.error(format!(
                "oidc.allowed_email_domains: {d:?} must be a lowercase DNS name (\"example.com\"), \
                 or one with a leading dot for its subdomains (\".example.com\")"
            ));
        }
    }
    if o.allow_unverified_email && o.allowed_email_domains.is_empty() {
        r.warn("oidc.allow_unverified_email has no effect while oidc.allowed_email_domains is empty");
    }
    for (name, values) in &o.required_claims {
        if name.trim().is_empty() {
            r.error("oidc.required_claims must not contain an empty claim name");
        }
        if values.is_empty() || values.iter().any(std::string::String::is_empty) {
            r.error(format!(
                "oidc.required_claims.{name} must list at least one non-empty value"
            ));
        }
    }
    // Kept a warning: installs that restrict sign-in at the IdP must keep starting.
    if o.allowed_email_domains.is_empty() && o.required_claims.is_empty() && !p.default_class.is_empty() {
        r.warn(
            "policy.default_class is set and oidc.allowed_email_domains is empty: every account the IdP \
             signs in can issue devices. Restrict sign-in at the IdP or set oidc.allowed_email_domains \
             (docs/threat-model.md R15)",
        );
    }
}

fn vpn(v: &VpnConfig, r: &mut Report) {
    if !is_valid_domain(&v.domain) {
        r.error(format!("vpn.domain {:?} must be a lowercase DNS name", v.domain));
    }
    if v.server_address.trim().is_empty() {
        r.error("vpn.server_address must not be empty");
    } else if !host_like(&v.server_address) {
        r.error(format!(
            "vpn.server_address {:?} must be a DNS name or an IP address",
            v.server_address
        ));
    }
    if v.remote_identifier.trim().is_empty() {
        r.error("vpn.remote_identifier must not be empty (must match the server certificate SAN)");
    } else if !host_like(&v.remote_identifier) {
        r.error(format!(
            "vpn.remote_identifier {:?} must be a DNS name or an IP address",
            v.remote_identifier
        ));
    }
    // Android's built-in client uses the server address as the server's IKE identity.
    if !v.server_address.eq_ignore_ascii_case(&v.remote_identifier) {
        r.warn(format!(
            "vpn.server_address {:?} differs from vpn.remote_identifier {:?}: Android identifies the server \
             by its address, so Android devices may fail to connect",
            v.server_address, v.remote_identifier
        ));
    }
    if v.display_name.trim().is_empty() {
        r.error("vpn.display_name must not be empty");
    } else if v.display_name.chars().count() > 64 || v.display_name.chars().any(char::is_control) {
        r.error("vpn.display_name must be at most 64 characters without control characters");
    }
    for route in &v.windows_split_routes {
        if route.parse::<ipnet::IpNet>().is_err() {
            r.error(format!(
                "vpn.windows_split_routes: {route:?} is not a CIDR prefix (192.0.2.0/24)"
            ));
        }
    }
}

/// A DNS name or an IP literal: letters, digits, `.`, `-`, and `:` for IPv6.
fn host_like(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b':')
}

fn policy(p: &PolicyConfig, r: &mut Report) {
    r.range("policy.approval_hours", p.approval_hours, 1..=24);
    r.range("policy.credential_days", p.credential_days, 1..=730);
    r.range("policy.rotation_grace_days", p.rotation_grace_days, 0..=90);
    if p.rotation_grace_days >= p.credential_days {
        r.error("policy.rotation_grace_days must be shorter than policy.credential_days");
    }
    r.range("policy.max_devices_per_user", p.max_devices_per_user, 1..=20);
    r.range(
        "policy.issuance_max_age_secs",
        p.issuance_max_age_secs,
        0..=86_400,
    );
    r.range(
        "policy.approval_max_age_secs",
        p.approval_max_age_secs,
        0..=86_400,
    );
    if p.acr_values.iter().any(|a| a.trim().is_empty()) {
        r.error("policy.acr_values must not contain empty values");
    }
    if p.reauth == Reauth::AcrValues && p.acr_values.is_empty() {
        r.error("policy.reauth = \"acr_values\" needs policy.acr_values (the level the IdP asks for again)");
    }
    if p.issue_grants_approval && !crate::approvals::issuance_covers_approval(p) {
        r.warn(
            "policy.issue_grants_approval has no effect: issuance_max_age_secs is looser than \
             approval_max_age_secs, so devices are issued without an approval",
        );
    }
    if !p.default_class.is_empty() && !is_valid_class(&p.default_class) {
        r.error("policy.default_class must match [A-Za-z0-9:._-]{1,64}");
    }
}

fn class_map(c: &Config, r: &mut Report) {
    let mut seen = BTreeSet::new();
    for (i, rule) in c.class_map.iter().enumerate() {
        if rule.idp_group.trim().is_empty() {
            r.error(format!("class_map[{i}].idp_group must not be empty"));
        }
        if !is_valid_class(&rule.class) {
            r.error(format!(
                "class_map[{i}].class {:?} must match [A-Za-z0-9:._-]{{1,64}}",
                rule.class
            ));
        }
        if !seen.insert(rule.idp_group.as_str()) {
            r.error(format!(
                "class_map[{i}].idp_group {:?} is listed twice; only the first rule would ever match",
                rule.idp_group
            ));
        }
    }
    if c.class_map.is_empty() && c.policy.default_class.is_empty() {
        r.warn("class_map is empty and policy.default_class is unset; device issuance will be refused");
    }
}

fn radius(c: &RadiusConfig, r: &mut Report) {
    if !is_valid_env_name(&c.token_env) {
        r.error(format!(
            "radius.token_env {:?} is not a valid environment variable name",
            c.token_env
        ));
    }
    if c.username.is_empty() || c.username.contains(':') {
        r.error("radius.username must be non-empty and must not contain ':'");
    }
    r.range("radius.acct_interim_secs", c.acct_interim_secs, 60..=3600);
    r.range(
        "radius.dae_in_tunnel_delay_secs",
        c.dae_in_tunnel_delay_secs,
        0..=30,
    );
    r.range(
        "radius.reject_audit_window_secs",
        c.reject_audit_window_secs,
        0..=3600,
    );
}

fn nas(list: &[NasConfig], r: &mut Report) {
    // S-3 (product owner): an empty list would accept every NAS and leave DAE without a target.
    if list.is_empty() {
        r.error("at least one [[nas]] is required (name, nas_identifier, dae_address, dae_secret_env)");
    }
    let mut names = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for (i, n) in list.iter().enumerate() {
        if n.name.trim().is_empty() {
            r.error(format!("nas[{i}].name must not be empty"));
        }
        if !names.insert(n.name.as_str()) {
            r.error(format!("nas[{i}].name {:?} is duplicated", n.name));
        }
        if n.nas_identifier.trim().is_empty() {
            r.error(format!("nas[{i}].nas_identifier must not be empty"));
        }
        if !ids.insert(n.nas_identifier.as_str()) {
            r.error(format!(
                "nas[{i}].nas_identifier {:?} is duplicated",
                n.nas_identifier
            ));
        }
        if n.dae_address.port() == 0 || n.dae_address.ip().is_unspecified() {
            r.error(format!(
                "nas[{i}].dae_address must be a concrete address and port"
            ));
        }
        if !is_valid_env_name(&n.dae_secret_env) {
            r.error(format!(
                "nas[{i}].dae_secret_env {:?} is not a valid environment variable name",
                n.dae_secret_env
            ));
        }
    }
}

fn notify(n: &NotifyConfig, r: &mut Report) {
    for (i, e) in n.admin_emails.iter().enumerate() {
        if !looks_like_email(e) {
            r.error(format!("notify.admin_emails[{i}] {e:?} is not an email address"));
        }
    }
    if !n.notify_admin_on.is_empty() && n.admin_emails.is_empty() && n.webhook.is_empty() {
        r.warn("notify.notify_admin_on is set but there are no admin_emails or webhooks");
    }
    if let Some(s) = &n.smtp {
        if s.host.trim().is_empty() {
            r.error("notify.smtp.host must not be empty");
        }
        if s.port == 0 {
            r.error("notify.smtp.port must not be 0");
        }
        if !looks_like_email(&s.from) {
            r.error("notify.smtp.from must be an email address");
        }
        if let Some(name) = &s.password_env
            && !is_valid_env_name(name)
        {
            r.error(format!(
                "notify.smtp.password_env {name:?} is not a valid environment variable name"
            ));
        }
    } else if !n.notify_user_on.is_empty() || !n.admin_emails.is_empty() {
        r.warn("notify.smtp is not configured; email notifications are disabled");
    }
    if n.notify_user_on.contains(&NotifyEvent::DaeFailed) {
        r.error("notify.notify_user_on: dae_failed is sent to administrators only");
    }
    r.range("notify.retry_hours", n.retry_hours, 1..=168);
    if let Some(ca) = &n.ca_file
        && !ca.is_file()
    {
        r.error(format!("notify.ca_file {} is not a readable file", ca.display()));
    }
    if let Some(s) = &n.smtp {
        r.range("notify.smtp.timeout_secs", s.timeout_secs, 1..=300);
    }
    for (i, w) in n.webhook.iter().enumerate() {
        if w.url.scheme() != "https" {
            r.error(format!("notify.webhook[{i}].url must use https"));
        }
        if !is_valid_env_name(&w.secret_env) {
            r.error(format!(
                "notify.webhook[{i}].secret_env {:?} is not a valid environment variable name",
                w.secret_env
            ));
        }
    }
}

fn looks_like_email(s: &str) -> bool {
    match s.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.contains('@')
                && !s.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

fn geo(g: &GeoConfig, r: &mut Report) {
    if g.enabled && g.country_mmdb.is_none() && g.asn_mmdb.is_none() {
        r.error("geo.enabled = true requires geo.country_mmdb and/or geo.asn_mmdb");
    }
    if g.enabled {
        for (key, path) in [
            ("geo.country_mmdb", &g.country_mmdb),
            ("geo.asn_mmdb", &g.asn_mmdb),
        ] {
            if let Some(p) = path
                && !p.is_file()
            {
                r.error(format!("{key} {} is not a readable file", p.display()));
            }
        }
    }
}

fn ui(u: &UiConfig, r: &mut Report) {
    for e in crate::theme::check_names(u) {
        r.error(e);
    }
    if let Some(dir) = &u.theme_dir {
        let s = crate::theme::scan(dir);
        for e in s.errors {
            r.error(e);
        }
        for w in s.warnings {
            r.warn(w);
        }
    }
}

fn retention(t: &RetentionConfig, r: &mut Report) {
    r.range("retention.audit_days", t.audit_days, 1..=3650);
    r.range("retention.sessions_days", t.sessions_days, 1..=3650);
    r.range("retention.devices_days", t.devices_days, 1..=3650);
    r.range("retention.approvals_days", t.approvals_days, 1..=3650);
}
