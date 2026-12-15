/*
 * chrono-ikepass
 * ratelimit.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

//! In-memory fixed-window rate limits (design §4.6).
//!
//! Per process: a second ikepass instance behind a load balancer has its own counters.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const PRUNE_ABOVE: usize = 10_000;

#[derive(Debug)]
pub struct Limiter {
    max: u32,
    window: Duration,
    buckets: Mutex<HashMap<String, (Instant, u32)>>,
}

impl Limiter {
    pub fn new(max: u32, window: Duration) -> Self {
        Self {
            max,
            window,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one hit for `key`. Over the limit returns the seconds until the window resets.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let Ok(mut map) = self.buckets.lock() else {
            return Ok(());
        };
        if map.len() > PRUNE_ABOVE {
            map.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let entry = map.entry(key.to_owned()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.max {
            let left = self.window.saturating_sub(now.duration_since(entry.0));
            return Err(left.as_secs().max(1));
        }
        entry.1 += 1;
        Ok(())
    }
}

/// The limits of design §4.6.
#[derive(Debug)]
pub struct RateLimits {
    /// `/login` and `/oidc/callback`, per client IP.
    pub login: Limiter,
    /// `POST /devices` (and rotate), per user.
    pub issue: Limiter,
    /// `GET /p/{token}`, per client IP.
    pub pickup: Limiter,
    /// `POST /devices/{id}/approve`, per user.
    pub approve: Limiter,
    /// Admin API, per token (or per client IP before a token is known).
    pub api: Limiter,
}

impl Default for RateLimits {
    fn default() -> Self {
        Self {
            login: Limiter::new(20, Duration::from_secs(60)),
            issue: Limiter::new(5, Duration::from_secs(3600)),
            pickup: Limiter::new(10, Duration::from_secs(60)),
            approve: Limiter::new(30, Duration::from_secs(3600)),
            api: Limiter::new(120, Duration::from_secs(60)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limits_per_key_and_resets() {
        let l = Limiter::new(2, Duration::from_millis(50));
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_ok());
        assert!(l.check("a").is_err());
        assert!(l.check("b").is_ok());
        std::thread::sleep(Duration::from_millis(60));
        assert!(l.check("a").is_ok());
    }
}
