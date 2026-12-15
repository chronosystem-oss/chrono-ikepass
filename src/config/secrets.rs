/*
 * chrono-ikepass
 * secrets.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Resolves `*_env` references and loads the data keys.

use std::collections::BTreeMap;
use std::path::Path;

use secrecy::{ExposeSecret, SecretString};

use super::EnvMap;
use super::schema::Config;
use super::validate::{Report, is_valid_env_name};
use crate::crypto::Keyring;

pub const MIN_RADIUS_TOKEN_LEN: usize = 32;
pub const MIN_DAE_SECRET_LEN: usize = 16;
pub const MIN_WEBHOOK_SECRET_LEN: usize = 16;

/// Secret values from the environment. `Debug` prints `[REDACTED]`.
#[derive(Debug)]
pub struct Secrets {
    pub radius_token: SecretString,
    pub oidc_client_secret: Option<SecretString>,
    /// Keyed by `nas.name`.
    pub dae: BTreeMap<String, SecretString>,
    pub smtp_password: Option<SecretString>,
    /// Same order as `notify.webhook`.
    pub webhook: Vec<SecretString>,
}

/// Returns `None` when any error was recorded.
pub(crate) fn resolve(c: &Config, env: &EnvMap, r: &mut Report) -> Option<(Secrets, Keyring)> {
    let before = r.errors.len();

    let radius_token = required(
        env,
        "radius.token_env",
        &c.radius.token_env,
        MIN_RADIUS_TOKEN_LEN,
        r,
    );
    let oidc_client_secret = c
        .oidc
        .as_ref()
        .and_then(|o| o.client_secret_env.as_deref())
        .map(|name| required(env, "oidc.client_secret_env", name, 1, r));
    let dae = c
        .nas
        .iter()
        .map(|n| {
            let v = required(
                env,
                &format!("nas[{}].dae_secret_env", n.name),
                &n.dae_secret_env,
                MIN_DAE_SECRET_LEN,
                r,
            );
            (n.name.clone(), v)
        })
        .collect();
    let smtp_password = c
        .notify
        .smtp
        .as_ref()
        .and_then(|s| s.password_env.as_deref())
        .map(|name| required(env, "notify.smtp.password_env", name, 1, r));
    let webhook = c
        .notify
        .webhook
        .iter()
        .enumerate()
        .map(|(i, w)| {
            let field = format!("notify.webhook[{i}].secret_env");
            let v = required(env, &field, &w.secret_env, MIN_WEBHOOK_SECRET_LEN, r);
            if !v.expose_secret().is_empty()
                && let Err(e) = crate::notify::webhook::key_from_secret(v.expose_secret())
            {
                r.error(format!("{field}: {e}"));
            }
            v
        })
        .collect();

    let keyring = load_keyring(c, env, r);

    if r.errors.len() > before {
        return None;
    }
    Some((
        Secrets {
            radius_token,
            oidc_client_secret,
            dae,
            smtp_password,
            webhook,
        },
        keyring?,
    ))
}

fn required(env: &EnvMap, field: &str, name: &str, min_len: usize, r: &mut Report) -> SecretString {
    if !is_valid_env_name(name) {
        // Already reported by validation.
        return SecretString::from(String::new());
    }
    match env.get(name) {
        None => {
            r.error(format!("{field}: environment variable {name} is not set"));
            SecretString::from(String::new())
        }
        Some(v) if v.chars().count() < min_len => {
            r.error(format!(
                "{field}: environment variable {name} must be at least {min_len} characters"
            ));
            SecretString::from(String::new())
        }
        Some(v) => SecretString::from(v.to_owned()),
    }
}

pub(crate) fn load_keyring(c: &Config, env: &EnvMap, r: &mut Report) -> Option<Keyring> {
    let mut entries: Vec<(String, String)> = Vec::new();
    if let Some(path) = &c.crypto.key_file {
        match read_key_file(path, r) {
            Ok(mut e) => entries.append(&mut e),
            Err(msg) => r.error(format!("crypto.key_file {}: {msg}", path.display())),
        }
    }
    if let Some(name) = &c.crypto.keys_env {
        match env.get(name) {
            None => r.error(format!("crypto.keys_env: environment variable {name} is not set")),
            Some(v) => {
                for item in v.split([',', ';', ' ', '\n']).filter(|s| !s.is_empty()) {
                    match item.split_once('=') {
                        Some((id, val)) => entries.push((id.trim().to_owned(), val.trim().to_owned())),
                        None => r.error(format!(
                            "crypto.keys_env {name}: expected id=base64:..., got an entry without '='"
                        )),
                    }
                }
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for (id, _) in &entries {
        if !seen.insert(id.clone()) {
            r.error(format!("crypto: key id {id:?} is defined more than once"));
        }
    }
    if c.crypto.key_file.is_none() && c.crypto.keys_env.is_none() {
        return None;
    }
    match Keyring::from_encoded(&c.crypto.primary, entries) {
        Ok(k) => Some(k),
        Err(e) => {
            r.error(format!("crypto: {e}"));
            None
        }
    }
}

fn read_key_file(path: &Path, r: &mut Report) -> Result<Vec<(String, String)>, String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o007 != 0 {
            return Err(format!("mode {mode:o} allows access by others; use 0400"));
        }
        if mode & 0o070 != 0 {
            r.warn(format!(
                "crypto.key_file {}: mode {mode:o} allows group access; 0400 is recommended",
                path.display()
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = (&meta, &r);
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).map_err(|e| e.to_string())?);
    let table: BTreeMap<String, String> = toml::from_str(&text)
        .map_err(|e| format!("not a TOML table of id = \"base64:...\": {}", e.message()))?;
    Ok(table.into_iter().collect())
}
