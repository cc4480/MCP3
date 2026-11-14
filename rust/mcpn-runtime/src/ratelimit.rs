//! Per-caller token-bucket rate limiting.
//!
//! Extracted from `ops.rs` (Step 2 of the MCP3 gap-audit build order,
//! 2026-11-14) so the limiter lives in its own small module; behaviour is
//! unchanged. Buckets are keyed by caller (the auth layer uses
//! `cid` + scope), bounded by [`RATE_LIMITER_MAX_ENTRIES`] with
//! idle-longest eviction, and the limiter fails open under lock
//! contention (the caller audits that case).

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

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
    contention: AtomicU64,
}

impl RateLimiter {
    pub fn new(rate: f64, burst: f64) -> Self {
        RateLimiter {
            rate,
            burst,
            max_entries: RATE_LIMITER_MAX_ENTRIES,
            buckets: Mutex::new(HashMap::new()),
            contention: AtomicU64::new(0),
        }
    }

    /// Outcome of a rate check that also reports lock contention.
    pub fn allow_detailed(&self, key: &str, now: f64) -> AllowOutcome {
        if self.rate <= 0.0 {
            return AllowOutcome {
                allowed: true,
                contended: false,
            };
        }
        let mut buckets = match self.buckets.try_lock() {
            Ok(g) => g,
            Err(_) => {
                self.contention.fetch_add(1, Ordering::Relaxed);
                // Fail open: never block a worker on limiter contention.
                return AllowOutcome {
                    allowed: true,
                    contended: true,
                };
            }
        };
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
            AllowOutcome {
                allowed: true,
                contended: false,
            }
        } else {
            AllowOutcome {
                allowed: false,
                contended: false,
            }
        }
    }

    pub fn allow(&self, key: &str, now: f64) -> bool {
        self.allow_detailed(key, now).allowed
    }

    /// Seconds until `key` regains a token (0 when currently allowed).
    /// Returned alongside 429s as `Retry-After`.
    pub fn retry_after_secs(&self, key: &str, now: f64) -> u64 {
        if self.rate <= 0.0 {
            return 0;
        }
        let buckets = match self.buckets.try_lock() {
            Ok(g) => g,
            Err(_) => return 1,
        };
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

    /// Number of times `allow` failed open due to lock contention.
    pub fn contention_count(&self) -> u64 {
        self.contention.load(Ordering::Relaxed)
    }

    pub fn bucket_count(&self) -> usize {
        self.buckets.try_lock().map(|g| g.len()).unwrap_or(0)
    }
}

pub struct AllowOutcome {
    pub allowed: bool,
    /// True when the limiter was contended and failed open (audit it).
    pub contended: bool,
}

#[cfg(test)]
mod tests {
    use super::RateLimiter;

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
}
