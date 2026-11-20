//! Minimal Prometheus-style counters (ROADMAP OPS-1 lite).
//! No extra dependencies: plain-text exposition on `/metrics`.

use std::sync::atomic::{AtomicU64, Ordering};

pub struct Metrics {
    pub requests: AtomicU64,
    pub allow: AtomicU64,
    pub deny_unauthorized: AtomicU64,
    pub deny_scope: AtomicU64,
    pub deny_rate: AtomicU64,
    pub deny_malformed: AtomicU64,
    pub deny_budget: AtomicU64,
    pub deny_pinned: AtomicU64,
}

impl Metrics {
    pub fn new() -> Self {
        Self {
            requests: AtomicU64::new(0),
            allow: AtomicU64::new(0),
            deny_unauthorized: AtomicU64::new(0),
            deny_scope: AtomicU64::new(0),
            deny_rate: AtomicU64::new(0),
            deny_malformed: AtomicU64::new(0),
            deny_budget: AtomicU64::new(0),
            deny_pinned: AtomicU64::new(0),
        }
    }

    pub fn record(&self, event: &str) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        match event {
            "allow" => self.allow.fetch_add(1, Ordering::Relaxed),
            "deny_unauthorized" => self.deny_unauthorized.fetch_add(1, Ordering::Relaxed),
            "deny_scope" => self.deny_scope.fetch_add(1, Ordering::Relaxed),
            "deny_rate" => self.deny_rate.fetch_add(1, Ordering::Relaxed),
            "deny_malformed" => self.deny_malformed.fetch_add(1, Ordering::Relaxed),
            "deny_budget" => self.deny_budget.fetch_add(1, Ordering::Relaxed),
            "deny_pinned" => self.deny_pinned.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }

    pub fn render(&self) -> String {
        format!(
            "# HELP mcpn_requests_total Total requests seen\n\
             # TYPE mcpn_requests_total counter\n\
             mcpn_requests_total {}\n\
             mcpn_allow_total {}\n\
             mcpn_deny_unauthorized_total {}\n\
             mcpn_deny_scope_total {}\n\
             mcpn_deny_rate_total {}\n\
             mcpn_deny_malformed_total {}\n\
             mcpn_deny_budget_total {}\n\
             mcpn_deny_pinned_total {}\n",
            self.requests.load(Ordering::Relaxed),
            self.allow.load(Ordering::Relaxed),
            self.deny_unauthorized.load(Ordering::Relaxed),
            self.deny_scope.load(Ordering::Relaxed),
            self.deny_rate.load(Ordering::Relaxed),
            self.deny_malformed.load(Ordering::Relaxed),
            self.deny_budget.load(Ordering::Relaxed),
            self.deny_pinned.load(Ordering::Relaxed),
        )
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}
