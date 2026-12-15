/*
 * chrono-ikepass
 * coalesce.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! Coalescing of repeated `radius.reject` audit rows (design §8.3).
//!
//! A device whose approval ended keeps retrying IKE on its own (iOS every few seconds), and
//! every attempt is one post-auth-reject. Identical rejects (same login name, reason and NAS)
//! within `[radius] reject_audit_window_secs` are counted here instead of written:
//!
//! - the first reject is written as usual and opens a window
//! - further identical rejects inside the window are only counted
//! - the next one after the window, a scheduler pass that sees an expired window, or the
//!   shutdown writes one row with `repeated` (the attempts that row stands for, at least 1),
//!   `first_at` and `last_at` (Unix ms). Summing `repeated` (1 for a plain row) over the rows
//!   gives the number of attempts, which `ikepass_radius_rejects_total` counts as well.
//!
//! At most [`MAX_KEYS`] keys are tracked (attackers choose the login names). When full, the
//! reject is written as a plain row and not tracked: nothing is lost, only not merged.
//! The counts live in this process. Several instances against one database each coalesce
//! their own rejects (later work, like the scheduler).

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use super::Reason;

/// Bound on tracked (login name, reason, NAS) keys.
pub const MAX_KEYS: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Key {
    pub login: Option<String>,
    pub reason: Reason,
    pub nas: Option<String>,
}

/// Attempts one row stands for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Repeated {
    pub count: u64,
    pub first_at: i64,
    pub last_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Write a row; `Some` when it stands for several attempts.
    Write(Option<Repeated>),
    /// Counted; no row now.
    Suppress,
}

/// A count to be written by the scheduler or at shutdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pending {
    pub key: Key,
    pub repeated: Repeated,
    pub calling_station: Option<String>,
}

#[derive(Debug)]
struct Window {
    start: i64,
    count: u64,
    first_at: i64,
    last_at: i64,
    calling_station: Option<String>,
}

#[derive(Debug)]
pub struct Coalescer {
    window_ms: i64,
    open: Mutex<HashMap<Key, Window>>,
    full: AtomicBool,
}

impl Coalescer {
    /// `window_secs = 0` writes every reject.
    pub fn new(window_secs: u32) -> Self {
        Self {
            window_ms: i64::from(window_secs) * 1000,
            open: Mutex::new(HashMap::new()),
            full: AtomicBool::new(false),
        }
    }

    pub fn observe(&self, key: &Key, calling_station: Option<&str>, now: i64) -> Decision {
        if self.window_ms == 0 {
            return Decision::Write(None);
        }
        let Ok(mut m) = self.open.lock() else {
            return Decision::Write(None);
        };
        if let Some(w) = m.get_mut(key) {
            if now - w.start < self.window_ms {
                if w.count == 0 {
                    w.first_at = now;
                }
                w.count += 1;
                w.last_at = now;
                w.calling_station = calling_station.map(str::to_owned);
                return Decision::Suppress;
            }
            let rep = (w.count > 0).then(|| Repeated {
                count: w.count + 1,
                first_at: w.first_at,
                last_at: now,
            });
            *w = Window::opened(now);
            return Decision::Write(rep);
        }
        if m.len() >= MAX_KEYS {
            let window = self.window_ms;
            m.retain(|_, w| w.count > 0 || now - w.start < window);
            if m.len() >= MAX_KEYS {
                if !self.full.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        keys = MAX_KEYS,
                        "too many distinct RADIUS rejects to coalesce; writing each one"
                    );
                }
                return Decision::Write(None);
            }
        }
        self.full.store(false, Ordering::Relaxed);
        m.insert(key.clone(), Window::opened(now));
        Decision::Write(None)
    }

    /// Drops the window of a row that could not be written, so the next reject writes again.
    pub fn forget(&self, key: &Key) {
        if let Ok(mut m) = self.open.lock() {
            m.remove(key);
        }
    }

    /// Scheduler: counts of windows that ended. Their windows start again at `now`, so a
    /// device still retrying gets about one row per window; idle keys are dropped.
    pub fn due(&self, now: i64) -> Vec<Pending> {
        let Ok(mut m) = self.open.lock() else {
            return Vec::new();
        };
        let window = self.window_ms;
        let mut out = Vec::new();
        m.retain(|k, w| {
            if now - w.start < window {
                return true;
            }
            if w.count == 0 {
                return false;
            }
            out.push(w.pending(k));
            *w = Window::opened(now);
            true
        });
        out
    }

    /// Shutdown: every count not yet written.
    pub fn drain(&self) -> Vec<Pending> {
        let Ok(mut m) = self.open.lock() else {
            return Vec::new();
        };
        m.drain()
            .filter(|(_, w)| w.count > 0)
            .map(|(k, w)| w.pending(&k))
            .collect()
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.open.lock().map_or(0, |m| m.len())
    }
}

impl Window {
    fn opened(now: i64) -> Self {
        Self {
            start: now,
            count: 0,
            first_at: now,
            last_at: now,
            calling_station: None,
        }
    }

    fn pending(&self, key: &Key) -> Pending {
        Pending {
            key: key.clone(),
            repeated: Repeated {
                count: self.count,
                first_at: self.first_at,
                last_at: self.last_at,
            },
            calling_station: self.calling_station.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: i64 = 1000;

    fn key(login: &str, reason: Reason, nas: &str) -> Key {
        Key {
            login: Some(login.into()),
            reason,
            nas: Some(nas.into()),
        }
    }

    #[test]
    fn first_is_written_repeats_are_counted() {
        let c = Coalescer::new(60);
        let k = key("a", Reason::NoApproval, "gw1");
        assert_eq!(c.observe(&k, None, 0), Decision::Write(None));
        for i in 1..=11 {
            assert_eq!(c.observe(&k, Some("x"), i * 5 * S), Decision::Suppress);
        }
        // After the window: one row for the 11 counted and this one.
        assert_eq!(
            c.observe(&k, None, 61 * S),
            Decision::Write(Some(Repeated {
                count: 12,
                first_at: 5 * S,
                last_at: 61 * S
            }))
        );
        // A new window opened at 61 s.
        assert_eq!(c.observe(&k, None, 62 * S), Decision::Suppress);
    }

    #[test]
    fn quiet_key_after_the_window_is_a_plain_row() {
        let c = Coalescer::new(60);
        let k = key("a", Reason::NoApproval, "gw1");
        assert_eq!(c.observe(&k, None, 0), Decision::Write(None));
        assert_eq!(c.observe(&k, None, 60 * S), Decision::Write(None));
    }

    #[test]
    fn different_keys_are_not_merged() {
        let c = Coalescer::new(60);
        let keys = [
            key("a", Reason::NoApproval, "gw1"),
            key("a", Reason::Revoked, "gw1"),
            key("a", Reason::NoApproval, "gw2"),
            key("b", Reason::NoApproval, "gw1"),
            Key {
                login: None,
                reason: Reason::MissingUserName,
                nas: Some("gw1".into()),
            },
        ];
        for k in &keys {
            assert_eq!(c.observe(k, None, S), Decision::Write(None));
        }
        for k in &keys {
            assert_eq!(c.observe(k, None, 2 * S), Decision::Suppress);
        }
    }

    #[test]
    fn unknown_names_are_keyed_by_the_name() {
        let c = Coalescer::new(60);
        let k = key("nobody+zzzz", Reason::Unknown, "gw1");
        assert_eq!(c.observe(&k, None, 0), Decision::Write(None));
        assert_eq!(c.observe(&k, None, S), Decision::Suppress);
        let other = key("nobody+yyyy", Reason::Unknown, "gw1");
        assert_eq!(c.observe(&other, None, S), Decision::Write(None));
    }

    #[test]
    fn window_zero_writes_everything() {
        let c = Coalescer::new(0);
        let k = key("a", Reason::NoApproval, "gw1");
        for i in 0..5 {
            assert_eq!(c.observe(&k, None, i), Decision::Write(None));
        }
        assert_eq!(c.len(), 0);
        assert!(c.due(i64::MAX / 2).is_empty());
        assert!(c.drain().is_empty());
    }

    #[test]
    fn full_map_writes_plain_rows() {
        let c = Coalescer::new(60);
        for i in 0..MAX_KEYS {
            let k = key(&format!("u{i}"), Reason::Unknown, "gw1");
            c.observe(&k, None, 0);
            // Every key has something to flush, so none can be dropped.
            c.observe(&k, None, S);
        }
        let extra = key("extra", Reason::Unknown, "gw1");
        assert_eq!(c.observe(&extra, None, 2 * S), Decision::Write(None));
        assert_eq!(c.observe(&extra, None, 3 * S), Decision::Write(None));
        assert_eq!(c.len(), MAX_KEYS);
        // Idle keys past their window make room again.
        let c = Coalescer::new(60);
        for i in 0..MAX_KEYS {
            c.observe(&key(&format!("u{i}"), Reason::Unknown, "gw1"), None, 0);
        }
        assert_eq!(c.observe(&extra, None, 61 * S), Decision::Write(None));
        assert_eq!(c.observe(&extra, None, 62 * S), Decision::Suppress);
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn scheduler_flushes_expired_windows() {
        let c = Coalescer::new(60);
        let busy = key("a", Reason::NoApproval, "gw1");
        let idle = key("b", Reason::NoApproval, "gw1");
        let young = key("c", Reason::NoApproval, "gw1");
        c.observe(&busy, None, 0);
        c.observe(&busy, Some("198.51.100.1[4500]"), 10 * S);
        c.observe(&busy, Some("198.51.100.1[4501]"), 20 * S);
        c.observe(&idle, None, 0);
        c.observe(&young, None, 30 * S);
        c.observe(&young, None, 31 * S);
        let due = c.due(65 * S);
        assert_eq!(
            due,
            vec![Pending {
                key: busy.clone(),
                repeated: Repeated {
                    count: 2,
                    first_at: 10 * S,
                    last_at: 20 * S
                },
                calling_station: Some("198.51.100.1[4501]".into()),
            }]
        );
        // idle dropped; busy reopened at 65 s; young untouched.
        assert_eq!(c.len(), 2);
        assert_eq!(c.observe(&busy, None, 70 * S), Decision::Suppress);
        assert_eq!(c.observe(&idle, None, 70 * S), Decision::Write(None));
        assert!(c.due(66 * S).is_empty());
    }

    #[test]
    fn shutdown_drains_every_count() {
        let c = Coalescer::new(60);
        let a = key("a", Reason::NoApproval, "gw1");
        let b = key("b", Reason::NoApproval, "gw1");
        c.observe(&a, None, 0);
        c.observe(&a, None, S);
        c.observe(&a, None, 2 * S);
        c.observe(&b, None, 0);
        let d = c.drain();
        assert_eq!(d.len(), 1);
        assert_eq!(
            d[0].repeated,
            Repeated {
                count: 2,
                first_at: S,
                last_at: 2 * S
            }
        );
        assert_eq!(c.len(), 0);
    }
}
