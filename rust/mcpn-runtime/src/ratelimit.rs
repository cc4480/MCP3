//! Per-caller token-bucket rate limiting.
//!
//! Buckets are keyed by caller (the auth layer uses `cid` + scope) and bounded
//! by [`RATE_LIMITER_MAX_ENTRIES`] with idle-longest eviction.
//!
//! The limiter never fails open. An earlier version used `try_lock` and let a
//! request through whenever the lock was contended, which meant that the busier
//! the server (an attack, say), the less the limiter limited. The critical
//! section is a handful of arithmetic operations behind a plain mutex, so
//! waiting for it is cheap.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

/// Upper bound on distinct rate-limit buckets (LRU-ish eviction past this).
pub const RATE_LIMITER_MAX_ENTRIES: usize = 10_000;

struct Bucket {
    tokens: f64,
    last: f64,
}

pub struct RateLimiter {
    rate: f64,
    burst: f64,
    max_entries: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl RateLimiter {
    pub fn new(rate: f64, burst: f64) -> Self {
        RateLimiter {
            rate,
            burst,
            max_entries: RATE_LIMITER_MAX_ENTRIES,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// A poisoned lock only means another thread panicked mid-update of a few
    /// floats; the map is still usable, so keep limiting rather than panic.
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Bucket>> {
        self.buckets.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// True when `key` may proceed at time `now` (seconds). A non-positive
    /// rate disables limiting.
    pub fn allow(&self, key: &str, now: f64) -> bool {
        if self.rate <= 0.0 {
            return true;
        }
        let mut buckets = self.lock();
        if !buckets.contains_key(key) && buckets.len() >= self.max_entries {
            // LRU-ish eviction: drop the bucket idle the longest.
            if let Some(victim) = buckets
                .iter()
                .min_by(|a, b| a.1.last.partial_cmp(&b.1.last).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(k, _)| k.clone())
            {
                buckets.remove(&victim);
            }
        }
        let bucket = buckets.entry(key.to_string()).or_insert(Bucket {
            tokens: self.burst,
            last: now,
        });
        let elapsed = (now - bucket.last).max(0.0);
        bucket.tokens = (bucket.tokens + elapsed * self.rate).min(self.burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Seconds until `key` regains a token (0 when currently allowed).
    /// Returned alongside 429s as `Retry-After`.
    pub fn retry_after_secs(&self, key: &str, now: f64) -> u64 {
        if self.rate <= 0.0 {
            return 0;
        }
        let buckets = self.lock();
        match buckets.get(key) {
            None => 0,
            Some(b) => {
                let elapsed = (now - b.last).max(0.0);
                let tokens = (b.tokens + elapsed * self.rate).min(self.burst);
                if tokens >= 1.0 {
                    0
                } else {
                    ((1.0 - tokens) / self.rate).ceil().max(1.0) as u64
                }
            }
        }
    }

    pub fn bucket_count(&self) -> usize {
        self.lock().len()
    }
}

#[cfg(test)]
mod tests {
    use super::RateLimiter;
    use std::sync::Arc;

    #[test]
    fn burst_then_denied_then_refill() {
        let rl = RateLimiter::new(1.0, 2.0);
        assert!(rl.allow("a", 100.0));
        assert!(rl.allow("a", 100.0));
        assert!(!rl.allow("a", 100.0));
        assert_eq!(rl.retry_after_secs("a", 100.0), 1);
        assert!(rl.allow("a", 101.0));
        // A different caller has its own bucket.
        assert!(rl.allow("b", 100.0));
    }

    #[test]
    fn nonpositive_rate_always_allows() {
        let rl = RateLimiter::new(0.0, 0.0);
        assert!(rl.allow("a", 0.0));
        assert_eq!(rl.retry_after_secs("a", 0.0), 0);
    }

    /// Regression: under contention `try_lock` failed and the request was let
    /// through, so concurrent callers could exceed the burst. With the clock
    /// frozen there is no refill, so exactly `burst` requests may ever pass.
    #[test]
    fn concurrent_callers_never_exceed_the_burst() {
        let rl = Arc::new(RateLimiter::new(0.001, 10.0));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let rl = Arc::clone(&rl);
                std::thread::spawn(move || (0..200).filter(|_| rl.allow("shared", 100.0)).count())
            })
            .collect();
        let allowed: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(allowed, 10, "limiter must not fail open under contention");
    }

    #[test]
    fn evicts_the_idlest_bucket_past_the_cap() {
        let mut rl = RateLimiter::new(1.0, 1.0);
        rl.max_entries = 3;
        for (i, k) in ["a", "b", "c"].iter().enumerate() {
            assert!(rl.allow(k, 100.0 + i as f64));
        }
        assert!(rl.allow("d", 110.0)); // evicts "a", the idlest
        assert_eq!(rl.bucket_count(), 3);
        // "a" starts over with a full bucket rather than keeping stale state.
        assert!(rl.allow("a", 110.0));
    }
}
