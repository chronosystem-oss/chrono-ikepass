/*
 * chrono-ikepass
 * readiness.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Readiness checks (design §8.2).

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::crypto::Keyring;
use crate::oidc::OidcClient;
use crate::storage;
use crate::telemetry::names;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Check {
    Ok,
    Fail,
    /// Not configured (`[oidc]` absent); does not affect readiness.
    NotConfigured,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub database: Check,
    pub crypto: Check,
    pub oidc: Check,
}

impl Report {
    pub fn is_ready(&self) -> bool {
        self.database == Check::Ok && self.crypto == Check::Ok && self.oidc != Check::Fail
    }
}

/// Last readiness result, shared with the internal API gate.
#[derive(Debug)]
pub struct Readiness {
    ready: AtomicBool,
    last: Mutex<Option<(Instant, Report)>>,
}

impl Default for Readiness {
    fn default() -> Self {
        Self {
            ready: AtomicBool::new(false),
            last: Mutex::new(None),
        }
    }
}

impl Readiness {
    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    pub fn last(&self) -> Option<Report> {
        self.last
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(_, r)| r.clone()))
    }

    /// Returns a result no older than `max_age`, so an unauthenticated `/readyz`
    /// cannot turn into a stream of database writes.
    pub async fn current(
        &self,
        pool: &SqlitePool,
        keyring: &Keyring,
        oidc: Option<&OidcClient>,
        max_age: Duration,
    ) -> Report {
        let cached = self.last.lock().ok().and_then(|g| {
            g.as_ref()
                .filter(|(at, _)| at.elapsed() < max_age)
                .map(|(_, r)| r.clone())
        });
        match cached {
            Some(r) => r,
            None => self.refresh(pool, keyring, oidc).await,
        }
    }

    /// Overrides readiness (tests and shutdown).
    pub fn force(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
        metrics::gauge!(names::READY).set(if ready { 1.0 } else { 0.0 });
    }

    pub async fn refresh(&self, pool: &SqlitePool, keyring: &Keyring, oidc: Option<&OidcClient>) -> Report {
        let report = run_checks(pool, keyring, oidc).await;
        let ready = report.is_ready();
        let was = self.ready.swap(ready, Ordering::AcqRel);
        if was != ready {
            if ready {
                tracing::info!(?report, "ready");
            } else {
                tracing::warn!(?report, "not ready");
            }
        }
        metrics::gauge!(names::READY).set(if ready { 1.0 } else { 0.0 });
        if let Ok(mut g) = self.last.lock() {
            *g = Some((Instant::now(), report.clone()));
        }
        report
    }
}

async fn run_checks(pool: &SqlitePool, keyring: &Keyring, oidc: Option<&OidcClient>) -> Report {
    let database = match storage::probe_write(pool).await {
        Ok(()) => Check::Ok,
        Err(e) => {
            tracing::warn!(error = %e, "readiness: database write failed");
            Check::Fail
        }
    };
    let crypto = match crypto_self_test(keyring) {
        Ok(()) => Check::Ok,
        Err(e) => {
            tracing::warn!(error = %e, "readiness: crypto self-test failed");
            Check::Fail
        }
    };
    // Design §8.2: discovery and JWKS fetched at least once. A later refresh failure
    // keeps the cached copy and stays ready.
    let oidc = match oidc {
        None => Check::NotConfigured,
        Some(o) => match o.refresh().await {
            Ok(()) => Check::Ok,
            Err(e) => {
                tracing::warn!(error = %e, "readiness: OIDC discovery failed");
                Check::Fail
            }
        },
    };
    Report {
        database,
        crypto,
        oidc,
    }
}

fn crypto_self_test(keyring: &Keyring) -> Result<(), crate::crypto::CryptoError> {
    let id = Uuid::nil();
    let sealed = keyring.seal(id, "readyz", b"probe")?;
    let opened = keyring.open(id, "readyz", &sealed)?;
    if opened.as_slice() == b"probe" {
        Ok(())
    } else {
        Err(crate::crypto::CryptoError::Decrypt)
    }
}
