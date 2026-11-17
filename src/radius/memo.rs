//! In-process memory between the calls of one EAP conversation.
//!
//! authorize and post-auth decide why a login is refused, but the reject is recorded by
//! post-auth-reject, which FreeRADIUS calls afterwards without that reason. The reason is
//! kept here briefly so the single `radius.reject` audit row carries it. It also counts
//! failures per login name for the design §4.6 warning (10 in 10 minutes, no lockout).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::Reason;

const REASON_TTL: Duration = Duration::from_secs(30);
const FAILURE_WINDOW: Duration = Duration::from_secs(600);
pub const FAILURE_WARN_AT: u32 = 10;
/// Bound on remembered login names; attackers choose the names.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Default)]
pub struct Memo {
    reasons: Mutex<HashMap<String, (Reason, Instant)>>,
    failures: Mutex<HashMap<String, (u32, Instant)>>,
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
        let Ok(mut m) = self.failures.lock() else {
            return 0;
        };
        let now = Instant::now();
        if m.len() >= MAX_ENTRIES && !m.contains_key(login) {
            m.retain(|_, (_, start)| now.duration_since(*start) < FAILURE_WINDOW);
            if m.len() >= MAX_ENTRIES {
                m.clear();
            }
        }
        let e = m.entry(login.to_owned()).or_insert((0, now));
        if now.duration_since(e.1) >= FAILURE_WINDOW {
            *e = (0, now);
        }
        e.0 += 1;
        e.0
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
