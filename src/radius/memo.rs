/*
 * chrono-ikepass
 * memo.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! In-process memory between the calls of one EAP conversation.
//!
//! authorize and post-auth decide why a login is refused, but the reject is recorded by
//! post-auth-reject, which `FreeRADIUS` calls afterwards without that reason. The reason is
//! kept here briefly so the single `radius.reject` audit row carries it. It also counts
//! failures per login name for the design §4.6 warning (10 in 10 minutes, no lockout), and
//! accepts per login name to stop reauthentication loops (see [`ACCEPT_BURST`]).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::Reason;

const REASON_TTL: Duration = Duration::from_secs(30);
const FAILURE_WINDOW: Duration = Duration::from_secs(600);
pub const FAILURE_WARN_AT: u32 = 10;
/// More accepts than this for one login within [`ACCEPT_WINDOW`] are refused. A client
/// whose reauthentication margin is longer than the `AUTH_LIFETIME` it receives reauthenticates
/// at once, again and again (strongSwan as a client: 428 times in 6 s in the M3 IKE test).
/// Refusing the reauthentication keeps the current `IKE_SA` until the gateway ends it at
/// Session-Timeout, which is the approval end anyway.
pub const ACCEPT_BURST: u32 = 10;
pub const ACCEPT_WINDOW: Duration = Duration::from_secs(60);
/// Bound on remembered login names; attackers choose the names.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Default)]
pub struct Memo {
    reasons: Mutex<HashMap<String, (Reason, Instant)>>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
    accepts: Mutex<HashMap<String, (u32, Instant)>>,
}

/// Fixed-window counter shared by failures and accepts.
fn bump(map: &Mutex<HashMap<String, (u32, Instant)>>, login: &str, window: Duration) -> u32 {
    let Ok(mut m) = map.lock() else {
        return 0;
    };
    let now = Instant::now();
    if m.len() >= MAX_ENTRIES && !m.contains_key(login) {
        m.retain(|_, (_, start)| now.duration_since(*start) < window);
        if m.len() >= MAX_ENTRIES {
            m.clear();
        }
    }
    let e = m.entry(login.to_owned()).or_insert((0, now));
    if now.duration_since(e.1) >= window {
        *e = (0, now);
    }
    e.0 = e.0.saturating_add(1);
    e.0
}

impl Memo {
    pub fn remember(&self, login: &str, reason: Reason) {
        if let Ok(mut m) = self.reasons.lock() {
            let now = Instant::now();
            if m.len() >= MAX_ENTRIES {
                m.retain(|_, (_, at)| now.duration_since(*at) < REASON_TTL);
                if m.len() >= MAX_ENTRIES {
                    m.clear();
                }
            }
            m.insert(login.to_owned(), (reason, now));
        }
    }

    pub fn take(&self, login: &str) -> Option<Reason> {
        let mut m = self.reasons.lock().ok()?;
        let (reason, at) = m.remove(login)?;
        (at.elapsed() < REASON_TTL).then_some(reason)
    }

    pub fn forget(&self, login: &str) {
        if let Ok(mut m) = self.reasons.lock() {
            m.remove(login);
        }
    }

    /// Counts a failed login; returns the count within the current window.
    pub fn count_failure(&self, login: &str) -> u32 {
        bump(&self.failures, login, FAILURE_WINDOW)
    }

    /// Counts an accept about to happen; false once the login is over [`ACCEPT_BURST`].
    pub fn allow_accept(&self, login: &str) -> bool {
        bump(&self.accepts, login, ACCEPT_WINDOW) <= ACCEPT_BURST
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_taken_once() {
        let m = Memo::default();
        m.remember("a", Reason::NoApproval);
        assert_eq!(m.take("a"), Some(Reason::NoApproval));
        assert_eq!(m.take("a"), None);
        m.remember("b", Reason::Revoked);
        m.forget("b");
        assert_eq!(m.take("b"), None);
    }

    #[test]
    fn failures_count_per_login() {
        let m = Memo::default();
        for i in 1..=FAILURE_WARN_AT {
            assert_eq!(m.count_failure("a"), i);
        }
        assert_eq!(m.count_failure("b"), 1);
    }

    #[test]
    fn accept_bursts_are_cut() {
        let m = Memo::default();
        for _ in 0..ACCEPT_BURST {
            assert!(m.allow_accept("a"));
        }
        assert!(!m.allow_accept("a"));
        assert!(m.allow_accept("b"));
    }

    #[test]
    fn bounded() {
        let m = Memo::default();
        for i in 0..(MAX_ENTRIES + 5) {
            m.remember(&format!("u{i}"), Reason::Unknown);
            m.count_failure(&format!("u{i}"));
        }
        assert!(m.reasons.lock().unwrap().len() <= MAX_ENTRIES);
        assert!(m.failures.lock().unwrap().len() <= MAX_ENTRIES);
    }
}
