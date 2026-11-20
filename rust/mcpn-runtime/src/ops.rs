//! Shared operational support: per-caller rate limiting and JSON audit logging.
//!
//! Audit path: [`Ops::audit`] never blocks a worker. It stamps the record and
//! hands it to a bounded queue drained by a dedicated background writer
//! thread, which appends hash-chained JSONL (`prev` links each record to the
//! previous line's SHA-256) and rotates the file by size. If the queue is
//! full the record is counted in a drop counter; deny/upstream_error records
//! are additionally retried with a bounded blocking send and counted
//! separately, so they are never *silently* dropped.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::audit::{is_critical_event, AuditMsg, AuditSink};
use crate::timefmt::rfc3339_utc;
pub use crate::audit::{AUDIT_MAX_BYTES, AUDIT_QUEUE_CAP};
pub use crate::ratelimit::{AllowOutcome, RateLimiter, RATE_LIMITER_MAX_ENTRIES};

pub const EVENT_ALLOW: &str = "allow";
pub const EVENT_DENY_UNAUTHORIZED: &str = "deny_unauthorized";
pub const EVENT_DENY_SCOPE: &str = "deny_scope";
pub const EVENT_DENY_RATE: &str = "deny_rate";
pub const EVENT_DENY_HEADERS: &str = "deny_headers";
/// Body is not strict single-document JSON (or a `tools/call` without a string
/// tool name). Rejected rather than mapped to the default scope.
pub const EVENT_DENY_MALFORMED: &str = "deny_malformed";
pub const EVENT_UPSTREAM_ERROR: &str = "upstream_error";
/// Emitted when the rate limiter was contended and failed open.
pub const EVENT_LIMITER_CONTENTION: &str = "limiter_contention";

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
    pub fn new(
        rate: f64,
        burst: f64,
        audit_log: Option<PathBuf>,
        server: impl Into<String>,
    ) -> Self {
        let sink = audit_log.clone().map(AuditSink::spawn);
        Ops {
            limiter: RateLimiter::new(rate, burst),
            audit_log,
            server: server.into(),
            sink,
        }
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
            .map(|s| s.dropped.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    /// Critical (deny/upstream_error) records lost despite bounded retry.
    pub fn audit_critical_dropped(&self) -> u64 {
        self.sink
            .as_ref()
            .map(|s| s.critical_dropped.load(Ordering::Relaxed))
            .unwrap_or(0)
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
