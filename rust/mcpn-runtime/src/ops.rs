//! Shared operational support: per-caller rate limiting and JSON audit logging.
//!
//! Audit path: [`Ops::audit`] never blocks a worker. It stamps the record and
//! hands it to a bounded queue drained by a dedicated background writer
//! thread, which appends hash-chained JSONL (`prev` links each record to the
//! previous record's SHA-256; see [`crate::audit::verify_chain`]) and rotates
//! the file by size without ever deleting one. The queue keeps headroom for
//! deny/upstream_error records; anything that cannot be queued or written is
//! counted and exported, never silent. See the `audit` module for details.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit::{is_critical_event, AuditMsg, AuditSink};
use crate::timefmt::rfc3339_utc;
pub use crate::audit::{AUDIT_MAX_BYTES, AUDIT_QUEUE_CAP};
pub use crate::ratelimit::{RateLimiter, RATE_LIMITER_MAX_ENTRIES};

pub const EVENT_ALLOW: &str = "allow";
pub const EVENT_DENY_UNAUTHORIZED: &str = "deny_unauthorized";
pub const EVENT_DENY_SCOPE: &str = "deny_scope";
pub const EVENT_DENY_RATE: &str = "deny_rate";
pub const EVENT_DENY_HEADERS: &str = "deny_headers";
/// Body is not strict single-document JSON (or a `tools/call` without a string
/// tool name). Rejected rather than mapped to the default scope.
pub const EVENT_DENY_MALFORMED: &str = "deny_malformed";
/// `Origin` header present but not in `allowed_origins` (MCP spec: servers
/// MUST validate it, to stop DNS-rebinding and cross-site requests).
pub const EVENT_DENY_ORIGIN: &str = "deny_origin";
/// `Host` header not in `allowed_hosts` (the other half of DNS-rebinding
/// protection: a rebound request still carries the attacker's hostname).
pub const EVENT_DENY_HOST: &str = "deny_host";
/// A call was refused because its cost budget is exhausted (`on_budget_exhaust = "block"`).
pub const EVENT_DENY_BUDGET: &str = "deny_budget";
/// A budgeted call could not be recorded (journal not writable), so it was not made.
/// Distinct from `deny_budget`, which means the budget itself said no.
pub const EVENT_BUDGET_UNAVAILABLE: &str = "budget_unavailable";
/// A call went ahead although its cost budget is exhausted (`on_budget_exhaust = "warn"`).
pub const EVENT_BUDGET_WARN: &str = "budget_warn";
/// A `tools/call` for a tool that is not in the lockfile, has drifted from its pinned
/// definition, or cannot be checked yet (no manifest seen). HARDENED_PROFILE section 4.
pub const EVENT_DENY_PINNED: &str = "deny_pinned";
/// Request path not in `allowed_paths`.
pub const EVENT_DENY_PATH: &str = "deny_path";
/// HTTP method other than GET, POST or DELETE.
pub const EVENT_DENY_METHOD: &str = "deny_method";
/// `Mcp-Session-Id` that belongs to a different caller.
pub const EVENT_DENY_SESSION: &str = "deny_session";
pub const EVENT_UPSTREAM_ERROR: &str = "upstream_error";

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub struct Ops {
    pub limiter: RateLimiter,
    pub audit_log: Option<PathBuf>,
    pub server: String,
    sink: Option<AuditSink>,
}

impl Ops {
    /// Like [`Ops::try_new`] but panics if the audit log cannot be opened.
    /// Servers should use `try_new` and refuse to start with a clear message.
    pub fn new(
        rate: f64,
        burst: f64,
        audit_log: Option<PathBuf>,
        server: impl Into<String>,
    ) -> Self {
        Self::try_new(rate, burst, audit_log, server).unwrap_or_else(|e| panic!("{}", e))
    }

    /// Build the shared ops state. An audit log that cannot be opened is an
    /// error here, at startup, rather than a writer thread that dies later and
    /// leaves the server running with no audit trail.
    pub fn try_new(
        rate: f64,
        burst: f64,
        audit_log: Option<PathBuf>,
        server: impl Into<String>,
    ) -> Result<Self, String> {
        let sink = match audit_log.clone() {
            Some(path) => Some(AuditSink::spawn(path)?),
            None => None,
        };
        Ok(Ops {
            limiter: RateLimiter::new(rate, burst),
            audit_log,
            server: server.into(),
            sink,
        })
    }

    /// Non-blocking: stamp the record and hand it to the background writer.
    /// Signature unchanged; queue-full drops are counted, never silent.
    pub fn audit(
        &self,
        event: &str,
        cid: Option<&str>,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
    ) {
        self.audit_with_tool(event, cid, method, path, status, latency_ms, None);
    }

    /// [`Ops::audit`] plus the tool name for `tools/call` records. Step 1
    /// (gap-audit build order): emitted records carry `tool`, a
    /// `decision` field mirroring `event`, and an RFC 3339 `ts`.
    pub fn audit_with_tool(
        &self,
        event: &str,
        cid: Option<&str>,
        method: &str,
        path: &str,
        status: u16,
        latency_ms: u64,
        tool: Option<&str>,
    ) {
        let record = serde_json::json!({
            "ts": rfc3339_utc(now_secs()),
            "event": event,
            "decision": event,
            "cid": cid,
            "method": method,
            "path": path,
            "tool": tool,
            "status": status,
            "latency_ms": latency_ms,
            "server": &self.server,
        });
        eprintln!("{}", record);
        if let Some(sink) = &self.sink {
            sink.push(
                AuditMsg {
                    ts: now_secs(),
                    event: event.to_string(),
                    cid: cid.map(|s| s.to_string()),
                    method: method.to_string(),
                    path: path.to_string(),
                    tool: tool.map(|s| s.to_string()),
                    status,
                    latency_ms,
                    server: self.server.clone(),
                    flush: None,
                },
                is_critical_event(event),
            );
        }
    }
    /// Records dropped because the audit queue was full.
    pub fn audit_dropped(&self) -> u64 {
        self.sink
            .as_ref()
            .map(|s| s.shared.dropped.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Critical (deny/upstream_error) records dropped because the queue was
    /// completely full. Never silent: this is exported on `/metrics`.
    pub fn audit_critical_dropped(&self) -> u64 {
        self.sink
            .as_ref()
            .map(|s| s.shared.critical_dropped.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Check, now, whether the audit log can be opened for writing, and set the
    /// sink's health flag to match (readiness; see `BudgetStore::probe`).
    pub fn probe_audit(&self) -> bool {
        let (Some(path), Some(sink)) = (&self.audit_log, &self.sink) else { return true };
        let ok = crate::storage_writable(path);
        sink.shared.unhealthy.store(!ok, Ordering::Relaxed);
        ok
    }

    /// Audit records that could not be written to disk.
    pub fn audit_write_errors(&self) -> u64 {
        self.sink
            .as_ref()
            .map(|s| s.shared.write_errors.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// False while the audit log is failing to accept writes (disk full,
    /// permissions, rotation failure). Always true when no log is configured.
    /// Readiness probes should report this.
    pub fn audit_healthy(&self) -> bool {
        self.sink
            .as_ref()
            .map(|s| !s.shared.unhealthy.load(Ordering::Relaxed))
            .unwrap_or(true)
    }

    /// Prometheus text lines for the audit pipeline (empty when no log is
    /// configured).
    pub fn render_audit_metrics(&self) -> String {
        if self.sink.is_none() {
            return String::new();
        }
        format!(
            "mcpn_audit_dropped_total {}\n\
             mcpn_audit_critical_dropped_total {}\n\
             mcpn_audit_write_errors_total {}\n\
             mcpn_audit_healthy {}\n",
            self.audit_dropped(),
            self.audit_critical_dropped(),
            self.audit_write_errors(),
            if self.audit_healthy() { 1 } else { 0 },
        )
    }

    /// Block (bounded) until queued audit records are durable.
    pub fn flush_audit(&self) -> bool {
        match &self.sink {
            Some(s) => s.flush_timeout(Duration::from_secs(5)),
            None => true,
        }
    }
}

pub fn pathbuf(p: impl Into<PathBuf>) -> PathBuf {
    p.into()
}

pub fn as_path(p: &PathBuf) -> &Path {
    p.as_path()
}
