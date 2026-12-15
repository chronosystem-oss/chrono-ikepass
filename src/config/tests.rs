/*
 * chrono-ikepass
 * tests.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

use std::io::Write as _;
use std::path::PathBuf;

use secrecy::ExposeSecret;

use super::*;
use crate::crypto::encode_key;

struct Fixture {
    dir: tempfile::TempDir,
    env: EnvMap,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("keys.toml");
        write_private(&key_path, &format!("k1 = \"{}\"\n", encode_key(&[7u8; 32])));
        let env = EnvMap::from_pairs([
            ("IKEPASS_RADIUS_TOKEN", "r".repeat(40)),
            ("IKEPASS_DAE_SECRET_GW1", "d".repeat(20)),
        ]);
        Self { dir, env }
    }

    fn key_path(&self) -> PathBuf {
        self.dir.path().join("keys.toml")
    }

    fn base(&self) -> String {
        format!(
            r#"
[server]
public_listen = "127.0.0.1:0"
internal_listen = "127.0.0.1:0"
metrics_listen = "127.0.0.1:0"
public_url = "https://vpn.example.com"

[tls]
mode = "proxy"
trusted_proxies = ["127.0.0.1", "10.0.0.0/8"]

[storage]
url = "sqlite://{db}"

[crypto]
primary = "k1"
key_file = "{key}"

[vpn]
domain = "vpn.example.com"
server_address = "vpn.example.com"
remote_identifier = "vpn.example.com"
display_name = "Example VPN"

[[class_map]]
idp_group = "staff"
class = "vg:staff"

[[nas]]
name = "gw1"
nas_identifier = "gw1"
dae_address = "127.0.0.1:3799"
dae_secret_env = "IKEPASS_DAE_SECRET_GW1"
"#,
            db = self.dir.path().join("t.db").display(),
            key = self.key_path().display()
        )
    }

    fn write(&self, toml: &str) -> PathBuf {
        let p = self.dir.path().join("config.toml");
        std::fs::write(&p, toml).unwrap();
        p
    }

    fn load(&self, toml: &str) -> Result<Settings, ConfigError> {
        Settings::load(&self.write(toml), &self.env)
    }

    fn errors(&self, toml: &str) -> Vec<String> {
        match self.load(toml) {
            Err(ConfigError::Invalid(e)) => e,
            Err(other) => vec![other.to_string()],
            Ok(_) => panic!("expected config to be rejected"),
        }
    }
}

fn write_private(path: &std::path::Path, content: &str) {
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(content.as_bytes()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o400)).unwrap();
    }
}

fn has(errors: &[String], needle: &str) -> bool {
    errors.iter().any(|e| e.contains(needle))
}

#[test]
fn minimal_config_loads_with_defaults() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.policy.approval_hours, 9);
    assert_eq!(s.config.policy.credential_days, 180);
    assert_eq!(s.config.retention.audit_days, 400);
    assert_eq!(s.config.radius.username, "freeradius");
    assert_eq!(s.keyring.primary_id(), "k1");
    assert_eq!(s.secrets.radius_token.expose_secret().len(), 40);
    assert!(s.secrets.dae.contains_key("gw1"));
    assert!(s.config.oidc.is_none());
}

#[test]
fn env_overrides_apply() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__POLICY__APPROVAL_HOURS", "12");
    f.env.insert("IKEPASS__VPN__DISPLAY_NAME", "Other VPN");
    f.env.insert("IKEPASS__LOG__FORMAT", "json");
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.policy.approval_hours, 12);
    assert_eq!(s.config.vpn.display_name, "Other VPN");
    assert_eq!(s.config.log.format, LogFormat::Json);
}

#[test]
fn env_override_is_validated() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__POLICY__APPROVAL_HOURS", "25");
    let e = f.errors(&f.base());
    assert!(has(&e, "policy.approval_hours = 25"), "{e:?}");
}

#[test]
fn unknown_env_override_is_rejected() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__POLICY__APROVAL_HOURS", "12");
    let e = f.errors(&f.base());
    assert!(has(&e, "aproval_hours"), "{e:?}");
}

#[test]
fn malformed_env_key_is_rejected() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__POLICY____X", "1");
    let e = f.errors(&f.base());
    assert!(has(&e, "IKEPASS__<SECTION>__<KEY>"), "{e:?}");
}

#[test]
fn unknown_fields_are_rejected() {
    let f = Fixture::new();
    let e = f.errors(&format!("{}\n[policy]\napproval_hour = 9\n", f.base()));
    assert!(has(&e, "approval_hour"), "{e:?}");
}

#[test]
fn policy_ranges() {
    let f = Fixture::new();
    let e = f.errors(&format!(
        "{}\n[policy]\napproval_hours = 0\nmax_devices_per_user = 21\ncredential_days = 0\n",
        f.base()
    ));
    assert!(has(&e, "policy.approval_hours = 0"), "{e:?}");
    assert!(has(&e, "policy.max_devices_per_user = 21"), "{e:?}");
    assert!(has(&e, "policy.credential_days = 0"), "{e:?}");
    // All errors are reported together.
    assert!(e.len() >= 3);
}

#[test]
fn reauth_by_acr_values_needs_a_level() {
    let f = Fixture::new();
    let e = f.errors(&format!("{}\n[policy]\nreauth = \"acr_values\"\n", f.base()));
    assert!(has(&e, "policy.reauth"), "{e:?}");
    let s = f
        .load(&format!(
            "{}\n[policy]\nreauth = \"acr_values\"\nacr_values = [\"mfa-fresh\"]\n",
            f.base()
        ))
        .unwrap();
    assert_eq!(s.config.policy.reauth, Reauth::AcrValues);
    assert_eq!(
        f.load(&f.base()).unwrap().config.policy.reauth,
        Reauth::PromptLogin
    );
    let e = f.errors(&format!("{}\n[policy]\nreauth = \"none\"\n", f.base()));
    assert!(has(&e, "reauth"), "{e:?}");
}

#[test]
fn class_map_rules() {
    let f = Fixture::new();
    let e = f.errors(&format!(
        "{}\n[[class_map]]\nidp_group = \"staff\"\nclass = \"vg staff\"\n",
        f.base()
    ));
    assert!(has(&e, "listed twice"), "{e:?}");
    assert!(has(&e, "class_map[1].class"), "{e:?}");
}

#[test]
fn nas_is_required() {
    let f = Fixture::new();
    let base = f.base();
    let without = &base[..base.find("[[nas]]").unwrap()];
    let e = f.errors(without);
    assert!(has(&e, "at least one [[nas]] is required"), "{e:?}");
}

#[test]
fn scheduler_settings() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.scheduler.interval_secs, 60);
    assert_eq!(s.config.scheduler.expiry_grace_secs, 120);
    let bad = format!(
        "{}\n[scheduler]\ninterval_secs = 0\nexpiry_grace_secs = 7200\n",
        f.base()
    );
    let e = f.errors(&bad);
    assert!(has(&e, "scheduler.interval_secs = 0"), "{e:?}");
    assert!(has(&e, "scheduler.expiry_grace_secs = 7200"), "{e:?}");
    let loose = format!(
        "{}\n[policy]\nissuance_max_age_secs = 900\napproval_max_age_secs = 300\n",
        f.base()
    );
    let s = f.load(&loose).unwrap();
    assert!(
        s.warnings
            .iter()
            .any(|w| w.contains("issue_grants_approval has no effect")),
        "{:?}",
        s.warnings
    );
}

#[test]
fn session_settings() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.session.absolute_secs, 8 * 3600);
    assert_eq!(s.config.session.admin_absolute_secs, 3600);
    assert_eq!(s.config.session.idle_secs, 3600);
    let bad = format!(
        "{}\n[session]\nabsolute_secs = 1800\nadmin_absolute_secs = 3600\nidle_secs = 10\n",
        f.base()
    );
    let e = f.errors(&bad);
    assert!(has(&e, "session.admin_absolute_secs must not exceed"), "{e:?}");
    assert!(has(&e, "session.idle_secs = 10"), "{e:?}");
    let e = f.errors(&format!("{}\n[session]\nadmin_absolute_secs = 0\n", f.base()));
    assert!(has(&e, "session.admin_absolute_secs = 0"), "{e:?}");
}

#[test]
fn nas_entries() {
    let f = Fixture::new();
    let toml = format!(
        "{}\n[[nas]]\nname = \"gw1\"\nnas_identifier = \"gw1\"\ndae_address = \"0.0.0.0:3799\"\ndae_secret_env = \"lower\"\n",
        f.base()
    );
    let e = f.errors(&toml);
    assert!(has(&e, "nas[1].name \"gw1\" is duplicated"), "{e:?}");
    assert!(has(&e, "nas[1].nas_identifier"), "{e:?}");
    assert!(has(&e, "nas[1].dae_address"), "{e:?}");
    assert!(has(&e, "nas[1].dae_secret_env"), "{e:?}");
}

#[test]
fn bad_socket_addr_is_a_parse_error() {
    let f = Fixture::new();
    let toml = f.base().replace("127.0.0.1:3799", "localhost:3799");
    let e = f.errors(&toml);
    assert!(has(&e, "dae_address"), "{e:?}");
}

#[test]
fn missing_secrets_are_reported() {
    let mut f = Fixture::new();
    f.env = EnvMap::from_pairs([("IKEPASS_RADIUS_TOKEN", "short")]);
    let e = f.errors(&f.base());
    assert!(has(&e, "IKEPASS_RADIUS_TOKEN must be at least 32"), "{e:?}");
    assert!(has(&e, "IKEPASS_DAE_SECRET_GW1 is not set"), "{e:?}");
}

#[test]
fn secrets_never_appear_in_debug() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    let dbg = format!("{s:?}");
    assert!(!dbg.contains(&"r".repeat(40)));
    assert!(!dbg.contains(&"d".repeat(20)));
    let env_dbg = format!("{:?}", f.env);
    assert!(!env_dbg.contains(&"r".repeat(40)));
}

#[test]
fn tls_mode_rules() {
    let f = Fixture::new();
    let rustls_without_files = f.base().replace(
        "mode = \"proxy\"\ntrusted_proxies = [\"127.0.0.1\", \"10.0.0.0/8\"]",
        "mode = \"rustls\"",
    );
    let e = f.errors(&rustls_without_files);
    assert!(has(&e, "requires tls.cert_file"), "{e:?}");

    let open_proxy = f.base().replace("\"10.0.0.0/8\"", "\"0.0.0.0/0\"");
    let e = f.errors(&open_proxy);
    assert!(has(&e, "must not contain 0.0.0.0/0"), "{e:?}");

    let bad_ip = f.base().replace("\"10.0.0.0/8\"", "\"10.0.0.0/33\"");
    let e = f.errors(&bad_ip);
    assert!(has(&e, "not an IP address or CIDR"), "{e:?}");
}

#[test]
fn public_url_must_be_https_without_path() {
    let f = Fixture::new();
    let e = f.errors(
        &f.base()
            .replace("https://vpn.example.com", "http://vpn.example.com/app"),
    );
    assert!(has(&e, "must use https"), "{e:?}");
    assert!(has(&e, "must not contain a path"), "{e:?}");
}

#[test]
fn internal_listener_must_be_loopback_without_tls() {
    let f = Fixture::new();
    let e = f.errors(&f.base().replace(
        "internal_listen = \"127.0.0.1:0\"",
        "internal_listen = \"0.0.0.0:8443\"",
    ));
    assert!(has(&e, "internal_listen is not loopback"), "{e:?}");
}

#[test]
fn listener_conflicts() {
    let f = Fixture::new();
    let toml = f
        .base()
        .replace(
            "public_listen = \"127.0.0.1:0\"",
            "public_listen = \"0.0.0.0:9464\"",
        )
        .replace(
            "metrics_listen = \"127.0.0.1:0\"",
            "metrics_listen = \"127.0.0.1:9464\"",
        );
    let e = f.errors(&toml);
    assert!(has(&e, "both use"), "{e:?}");
}

#[test]
fn storage_url_rules() {
    let f = Fixture::new();
    let toml = f.base().replace("url = \"sqlite://", "url = \"postgres://");
    assert!(has(&f.errors(&toml), "PostgreSQL is not supported"));
    let toml = f.base().replace("url = \"sqlite://", "url = \"mysql://");
    assert!(has(&f.errors(&toml), "expected sqlite://"));
}

#[test]
fn key_file_rules() {
    let f = Fixture::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(f.key_path(), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(has(&f.errors(&f.base()), "allows access by others"));
        std::fs::set_permissions(f.key_path(), std::fs::Permissions::from_mode(0o440)).unwrap();
        let s = f.load(&f.base()).unwrap();
        assert!(s.warnings.iter().any(|w| w.contains("group access")));
    }
    let e = f.errors(&f.base().replace("primary = \"k1\"", "primary = \"k2\""));
    assert!(has(&e, "primary key \"k2\" is not in the keyring"), "{e:?}");
}

#[test]
fn keys_from_env() {
    let mut f = Fixture::new();
    f.env.insert(
        "IKEPASS_KEYS",
        format!("k2={},k3={}", encode_key(&[2u8; 32]), encode_key(&[3u8; 32])),
    );
    let toml = f.base().replace(
        &format!("key_file = \"{}\"", f.key_path().display()),
        "keys_env = \"IKEPASS_KEYS\"",
    );
    let toml = toml.replace("primary = \"k1\"", "primary = \"k3\"");
    let s = f.load(&toml).unwrap();
    assert_eq!(s.keyring.key_ids().collect::<Vec<_>>(), ["k2", "k3"]);
}

#[test]
fn oidc_section_validation() {
    let mut f = Fixture::new();
    let toml = format!(
        "{}\n[oidc]\nissuer = \"http://idp.example.com\"\nclient_id = \"\"\nclient_secret_env = \"IKEPASS_OIDC_CLIENT_SECRET\"\nscopes = [\"email\"]\n",
        f.base()
    );
    let e = f.errors(&toml);
    assert!(has(&e, "oidc.issuer must use https"), "{e:?}");
    assert!(has(&e, "oidc.client_id"), "{e:?}");
    assert!(has(&e, "must include \"openid\""), "{e:?}");
    assert!(has(&e, "IKEPASS_OIDC_CLIENT_SECRET is not set"), "{e:?}");
    f.env.insert("IKEPASS_OIDC_CLIENT_SECRET", "x");
    let ok = toml
        .replace("http://idp", "https://idp")
        .replace("client_id = \"\"", "client_id = \"ikepass\"")
        .replace("[\"email\"]", "[\"openid\"]");
    assert!(f.load(&ok).unwrap().secrets.oidc_client_secret.is_some());
}

fn oidc_with(f: &Fixture, oidc_extra: &str, policy: &str) -> String {
    format!(
        "{}\n[policy]\n{policy}\n[oidc]\nissuer = \"https://idp.example.com\"\nclient_id = \"ikepass\"\nadmin_groups = [\"a\"]\n{oidc_extra}\n",
        f.base()
    )
}

#[test]
fn id_token_algs_accepts_only_supported_names() {
    let f = Fixture::new();
    let s = f
        .load(&oidc_with(&f, "id_token_algs = [\"ML-DSA-65\", \"ES256\"]", ""))
        .unwrap();
    assert_eq!(
        s.config.oidc.as_ref().unwrap().id_token_algs,
        ["ML-DSA-65", "ES256"]
    );
    for bad in ["HS256", "none"] {
        let e = f.errors(&oidc_with(&f, &format!("id_token_algs = [\"{bad}\"]"), ""));
        assert!(has(&e, "oidc.id_token_algs"), "{bad}: {e:?}");
    }
}

#[test]
fn sign_in_restriction_settings() {
    let f = Fixture::new();
    let s = f.load(&oidc_with(&f, "", "")).unwrap();
    let o = s.config.oidc.as_ref().unwrap();
    assert!(o.allowed_email_domains.is_empty() && !o.allow_unverified_email);
    assert!(o.required_claims.is_empty());

    let ok = oidc_with(
        &f,
        "allowed_email_domains = [\"example.com\", \".example.org\"]\n\
         [oidc.required_claims]\nhd = \"example.com\"\ntid = [\"t1\", \"t2\"]",
        "",
    );
    let s = f.load(&ok).unwrap();
    let o = s.config.oidc.as_ref().unwrap();
    assert_eq!(o.allowed_email_domains, ["example.com", ".example.org"]);
    assert_eq!(o.required_claims["hd"], ["example.com"]);
    assert_eq!(o.required_claims["tid"], ["t1", "t2"]);

    for bad in [
        "Example.com",
        "example",
        "@example.com",
        "*.example.com",
        "..example.com",
        "",
    ] {
        let e = f.errors(&oidc_with(&f, &format!("allowed_email_domains = [{bad:?}]"), ""));
        assert!(has(&e, "oidc.allowed_email_domains"), "{bad}: {e:?}");
    }
    let e = f.errors(&oidc_with(&f, "[oidc.required_claims]\nhd = []", ""));
    assert!(has(&e, "oidc.required_claims.hd"), "{e:?}");
    let e = f.errors(&oidc_with(&f, "[oidc.required_claims]\nhd = [\"\"]", ""));
    assert!(has(&e, "oidc.required_claims.hd"), "{e:?}");

    let s = f
        .load(&oidc_with(&f, "allow_unverified_email = true", ""))
        .unwrap();
    assert!(
        s.warnings
            .iter()
            .any(|w| w.contains("allow_unverified_email has no effect"))
    );
}

#[test]
fn default_class_without_allowlist_warns() {
    let f = Fixture::new();
    let r15 = |s: &Settings| s.warnings.iter().any(|w| w.contains("R15"));
    let s = f
        .load(&oidc_with(&f, "", "default_class = \"vg:staff\""))
        .unwrap();
    assert!(r15(&s), "{:?}", s.warnings);
    assert!(!r15(&f.load(&oidc_with(&f, "", "")).unwrap()));
    let listed = oidc_with(
        &f,
        "allowed_email_domains = [\"example.com\"]",
        "default_class = \"vg:staff\"",
    );
    assert!(!r15(&f.load(&listed).unwrap()));
    let claims = oidc_with(
        &f,
        "[oidc.required_claims]\nhd = \"example.com\"",
        "default_class = \"vg:staff\"",
    );
    assert!(!r15(&f.load(&claims).unwrap()));
}

#[test]
fn missing_file() {
    let f = Fixture::new();
    let r = Settings::load(&f.dir.path().join("nope.toml"), &f.env);
    assert!(matches!(r, Err(ConfigError::NotFound(_))));
}

#[test]
fn config_path_precedence() {
    let env = EnvMap::from_pairs([("IKEPASS_CONFIG", "/tmp/env.toml")]);
    assert_eq!(
        config_path(Some(Path::new("/x.toml")), &env),
        PathBuf::from("/x.toml")
    );
    assert_eq!(config_path(None, &env), PathBuf::from("/tmp/env.toml"));
    assert_eq!(
        config_path(None, &EnvMap::default()),
        PathBuf::from(DEFAULT_CONFIG_PATH)
    );
}

#[test]
fn example_config_parses() {
    // The shipped example must stay in sync with the schema (secrets/files are not checked here).
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/config.example.toml");
    let cfg = load_raw(&path, &EnvMap::default()).unwrap();
    let mut report = validate::Report::default();
    validate::validate(&cfg, &mut report);
    assert!(report.errors.is_empty(), "{:?}", report.errors);
    assert_eq!(cfg.nas.len(), 1);
    assert!(cfg.oidc.is_some());
}

#[test]
fn env_override_numeric_looking_string() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__VPN__DISPLAY_NAME", "12345");
    f.env.insert("IKEPASS__POLICY__ISSUE_GRANTS_APPROVAL", "false");
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.vpn.display_name, "12345");
    assert!(!s.config.policy.issue_grants_approval);
}

#[test]
fn env_override_array() {
    let mut f = Fixture::new();
    f.env.insert("IKEPASS__POLICY__ACR_VALUES", "[phr, phrh]");
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.policy.acr_values, ["phr", "phrh"]);
}

#[test]
fn radius_m2_settings() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.radius.acct_interim_secs, 300);
    assert!(s.config.nas.iter().all(|n| n.nas_ip_address.is_none()));

    let toml = format!(
        "{}\n[[nas]]\nname = \"gw2\"\nnas_identifier = \"gw2\"\nnas_ip_address = \"192.0.2.20\"\n\
         dae_address = \"192.0.2.20:3799\"\ndae_secret_env = \"IKEPASS_DAE_SECRET_GW1\"\n",
        f.base()
    );
    let s = f.load(&toml).unwrap();
    assert_eq!(
        s.config.nas[1].nas_ip_address,
        Some("192.0.2.20".parse().unwrap())
    );

    let bad = format!("{}\n[radius]\nacct_interim_secs = 30\n", f.base());
    assert!(
        has(&f.errors(&bad), "radius.acct_interim_secs = 30"),
        "{:?}",
        f.errors(&bad)
    );
}

#[test]
fn reject_audit_window() {
    let f = Fixture::new();
    assert_eq!(
        f.load(&f.base()).unwrap().config.radius.reject_audit_window_secs,
        60
    );
    let off = format!("{}\n[radius]\nreject_audit_window_secs = 0\n", f.base());
    assert_eq!(f.load(&off).unwrap().config.radius.reject_audit_window_secs, 0);
    let bad = format!("{}\n[radius]\nreject_audit_window_secs = 3601\n", f.base());
    assert!(
        has(&f.errors(&bad), "radius.reject_audit_window_secs = 3601"),
        "{:?}",
        f.errors(&bad)
    );
}

#[test]
fn dae_in_tunnel_delay() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert_eq!(s.config.radius.dae_in_tunnel_delay_secs, 3);
    let off = format!("{}\n[radius]\ndae_in_tunnel_delay_secs = 0\n", f.base());
    assert_eq!(f.load(&off).unwrap().config.radius.dae_in_tunnel_delay_secs, 0);
    let bad = format!("{}\n[radius]\ndae_in_tunnel_delay_secs = 31\n", f.base());
    assert!(
        has(&f.errors(&bad), "radius.dae_in_tunnel_delay_secs = 31"),
        "{:?}",
        f.errors(&bad)
    );
}

#[test]
fn vpn_m4_settings() {
    let f = Fixture::new();
    let s = f.load(&f.base()).unwrap();
    assert!(s.config.vpn.windows_split_routes.is_empty());
    let hostile = f
        .base()
        .replace(
            "server_address = \"vpn.example.com\"",
            "server_address = \"vpn.example.com'; calc\"",
        )
        .replace(
            "remote_identifier = \"vpn.example.com\"",
            "remote_identifier = \"vpn.example.com\"\nwindows_split_routes = [\"192.0.2.0/24\", \"10.0.0.0/33\"]",
        );
    let e = f.errors(&hostile);
    assert!(has(&e, "vpn.server_address"), "{e:?}");
    assert!(has(&e, "\"10.0.0.0/33\" is not a CIDR prefix"), "{e:?}");
    assert_eq!(
        e.iter().filter(|m| m.contains("windows_split_routes")).count(),
        1,
        "{e:?}"
    );

    let ip = f.base().replace(
        "server_address = \"vpn.example.com\"",
        "server_address = \"192.0.2.10\"",
    );
    let s = f.load(&ip).unwrap();
    assert!(
        s.warnings.iter().any(|w| w.contains("Android")),
        "{:?}",
        s.warnings
    );
}
