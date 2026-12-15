/*
 * chrono-ikepass
 * mod.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Configuration: TOML file plus `IKEPASS__SECTION__KEY` overrides (design §6.1).
//!
//! Secrets are never written in the file; `*_env` fields name environment
//! variables that are resolved at startup (see [`secrets`]).

mod schema;
pub mod secrets;
mod validate;

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use figment::Figment;
use figment::providers::{Format, Serialized, Toml};

pub use schema::*;
pub use secrets::Secrets;

use crate::crypto::Keyring;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/ikepass/config.toml";
pub const ENV_PREFIX: &str = "IKEPASS__";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config file {0} not found")]
    NotFound(PathBuf),
    #[error("config: {0}")]
    Parse(Box<figment::Error>),
    #[error("environment variable {0}: expected IKEPASS__<SECTION>__<KEY>")]
    BadEnvKey(String),
    #[error("invalid configuration:\n{}", .0.iter().map(|e| format!("  - {e}")).collect::<Vec<_>>().join("\n"))]
    Invalid(Vec<String>),
}

/// A snapshot of environment variables. Passed explicitly so tests do not
/// mutate the process environment. `Debug` prints names only.
#[derive(Clone, Default)]
pub struct EnvMap(BTreeMap<String, String>);

impl EnvMap {
    pub fn from_process() -> Self {
        Self(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
        )
    }

    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        Self(pairs.into_iter().map(|(k, v)| (k.into(), v.into())).collect())
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.0.insert(key.into(), value.into());
    }

    fn overrides(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0
            .iter()
            .filter_map(|(k, v)| Some((k.strip_prefix(ENV_PREFIX)?, v.as_str())))
    }
}

impl fmt::Debug for EnvMap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

/// Parses the file and applies env overrides. Does not validate.
pub fn load_raw(path: &Path, env: &EnvMap) -> Result<Config, ConfigError> {
    if !path.is_file() {
        return Err(ConfigError::NotFound(path.to_owned()));
    }
    let mut fig = Figment::from(Toml::file_exact(path));
    for (rest, value) in env.overrides() {
        let segments: Vec<String> = rest.split("__").map(str::to_ascii_lowercase).collect();
        if segments.iter().any(String::is_empty) {
            return Err(ConfigError::BadEnvKey(format!("{ENV_PREFIX}{rest}")));
        }
        // Arrays/tables keep their parsed shape; scalars stay strings so that
        // "12345" can still fill a string field. extract_lossy turns them into
        // numbers/bools where the schema asks for one.
        let parsed: figment::value::Value = match value.parse() {
            Ok(v) => v,
            Err(never) => match never {},
        };
        let value = match parsed {
            figment::value::Value::Array(..) | figment::value::Value::Dict(..) => parsed,
            _ => figment::value::Value::from(value.to_owned()),
        };
        fig = fig.merge(Serialized::default(&segments.join("."), value));
    }
    fig.extract_lossy().map_err(|e| ConfigError::Parse(Box::new(e)))
}

/// Loads only the data keys (for CLI tools that do not need the service's other secrets).
pub fn load_keyring(config: &Config, env: &EnvMap) -> Result<Keyring, ConfigError> {
    let mut report = validate::Report::default();
    let keyring = secrets::load_keyring(config, env, &mut report);
    match keyring {
        Some(k) if report.errors.is_empty() => Ok(k),
        _ => {
            if report.errors.is_empty() {
                report.errors.push("crypto: no key_file or keys_env".into());
            }
            Err(ConfigError::Invalid(report.errors))
        }
    }
}

/// Fully loaded configuration: validated, with secrets and keys resolved.
#[derive(Debug)]
pub struct Settings {
    pub config: Config,
    pub secrets: Secrets,
    pub keyring: Arc<Keyring>,
    pub warnings: Vec<String>,
}

impl Settings {
    pub fn load(path: &Path, env: &EnvMap) -> Result<Self, ConfigError> {
        let config = load_raw(path, env)?;
        Self::from_config(config, env)
    }

    pub fn from_config(config: Config, env: &EnvMap) -> Result<Self, ConfigError> {
        let mut report = validate::Report::default();
        validate::validate(&config, &mut report);
        let resolved = secrets::resolve(&config, env, &mut report);
        // `resolve` returns Some exactly when it reported no error.
        let Some((secrets, keyring)) = resolved.filter(|_| report.errors.is_empty()) else {
            return Err(ConfigError::Invalid(report.errors));
        };
        Ok(Self {
            config,
            secrets,
            keyring: Arc::new(keyring),
            warnings: report.warnings,
        })
    }
}

/// Picks the config path: CLI flag, then `IKEPASS_CONFIG`, then the default.
pub fn config_path(cli: Option<&Path>, env: &EnvMap) -> PathBuf {
    cli.map(Path::to_path_buf)
        .or_else(|| env.get("IKEPASS_CONFIG").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH))
}

#[cfg(test)]
mod tests;
