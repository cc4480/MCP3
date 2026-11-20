//! Structured JSON audit logging: hash-chained JSONL records written by a
//! dedicated background writer thread.
//!
//! Records carry `ts` as RFC 3339 UTC, a `decision` field (mirroring the legacy
//! `event` value, which is kept for existing readers), and an optional `tool`
//! name. Each record's `prev` is the previous record's `hash`
//! (`sha256` of the record without its `hash` field, keys sorted), so any edit,
//! deletion or reordering inside the log is detectable with [`verify_chain`].
//!
//! Guarantees the hot path relies on:
//! * The log is opened *synchronously* at startup; an unwritable path is an
//!   error the caller can refuse to start on, not a writer thread that panics
//!   later and leaves the server running with no audit trail.
//! * `push` never blocks a request worker. Non-critical records are shed first
//!   (the queue keeps headroom for deny/upstream_error records); anything
//!   dropped is counted, never silent.
//! * The chain continues across restarts and rotations: the head hash is
//!   recovered from the existing file, and rotation renames the old file to a
//!   timestamped name (nothing is ever deleted) and opens the new one with a
//!   marker record that links to the old head.
//! * Write failures are counted and flip `healthy` so readiness can say so.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::receipt::sha256_hex;
use crate::timefmt::rfc3339_utc;

use crate::ops::{
    now_secs, EVENT_BUDGET_UNAVAILABLE, EVENT_DENY_BUDGET, EVENT_DENY_PINNED, EVENT_DENY_HEADERS, EVENT_DENY_HOST, EVENT_DENY_MALFORMED,
    EVENT_DENY_METHOD,
    EVENT_DENY_ORIGIN,
    EVENT_DENY_PATH, EVENT_DENY_RATE, EVENT_DENY_SCOPE, EVENT_DENY_SESSION,
    EVENT_DENY_UNAUTHORIZED, EVENT_UPSTREAM_ERROR,
};

/// Bounded queue depth for the background audit writer.
pub const AUDIT_QUEUE_CAP: usize = 1024;
/// Non-critical records are shed once the queue is this full, keeping the rest
/// as headroom for critical ones.
const NONCRITICAL_LIMIT: usize = AUDIT_QUEUE_CAP * 3 / 4;
/// Rotate the audit log once it exceeds this many bytes (10 MiB).
pub const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// `prev` of the very first record ever written.
pub const GENESIS: &str = "GENESIS";
/// Event name of the record that opens a fresh file after rotation.
pub const EVENT_AUDIT_ROTATED: &str = "audit_rotated";

pub(crate) fn is_critical_event(event: &str) -> bool {
    matches!(
        event,
        EVENT_DENY_UNAUTHORIZED
            | EVENT_DENY_SCOPE
            | EVENT_DENY_RATE
            | EVENT_DENY_HEADERS
            | EVENT_DENY_MALFORMED
            | EVENT_DENY_ORIGIN
            | EVENT_DENY_HOST
            | EVENT_DENY_BUDGET
            | EVENT_DENY_PINNED
            | EVENT_BUDGET_UNAVAILABLE
            | EVENT_DENY_PATH
            | EVENT_DENY_METHOD
            | EVENT_DENY_SESSION
            | EVENT_UPSTREAM_ERROR
    )
}

pub(crate) struct AuditMsg {
    pub(crate) ts: f64,
    pub(crate) event: String,
    pub(crate) cid: Option<String>,
    pub(crate) method: String,
    pub(crate) path: String,
    pub(crate) tool: Option<String>,
    pub(crate) status: u16,
    pub(crate) latency_ms: u64,
    pub(crate) server: String,
    pub(crate) flush: Option<mpsc::SyncSender<()>>,
}

/// Counters shared between the sink handle and the writer thread.
#[derive(Default)]
pub(crate) struct SinkShared {
    pub(crate) pending: AtomicUsize,
    pub(crate) dropped: AtomicU64,
    pub(crate) critical_dropped: AtomicU64,
    pub(crate) write_errors: AtomicU64,
    /// False while the most recent write or rotation failed.
    pub(crate) unhealthy: AtomicBool,
}

pub(crate) struct AuditSink {
    tx: mpsc::SyncSender<AuditMsg>,
    pub(crate) shared: Arc<SinkShared>,
}

impl AuditSink {
    pub(crate) fn spawn(path: PathBuf) -> Result<Self, String> {
        Self::spawn_with_max(path, AUDIT_MAX_BYTES)
    }

    pub(crate) fn spawn_with_max(path: PathBuf, max_bytes: u64) -> Result<Self, String> {
        let out = open_append(&path)
            .map_err(|e| format!("cannot open audit log {}: {}", path.display(), e))?;
        let head = recover_head(&path);
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAP);
        let shared = Arc::new(SinkShared::default());
        let writer_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("mcpn-audit-writer".into())
            .spawn(move || audit_writer_loop(path, out, head, max_bytes, rx, writer_shared))
            .map_err(|e| format!("cannot start audit writer: {}", e))?;
        Ok(AuditSink { tx, shared })
    }

    /// Never blocks. Critical records may use the whole queue; non-critical
    /// ones stop at `NONCRITICAL_LIMIT`. A record that cannot be queued is
    /// counted in `dropped` (and `critical_dropped` for critical ones).
    pub(crate) fn push(&self, msg: AuditMsg, critical: bool) {
        let s = &self.shared;
        if !critical && s.pending.load(Ordering::Relaxed) >= NONCRITICAL_LIMIT {
            s.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        s.pending.fetch_add(1, Ordering::Relaxed);
        if self.tx.try_send(msg).is_err() {
            s.pending.fetch_sub(1, Ordering::Relaxed);
            s.dropped.fetch_add(1, Ordering::Relaxed);
            if critical {
                s.critical_dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Block until all records sent so far are durable (bounded wait). Only
    /// called at shutdown and from tests, never on the request path.
    pub fn flush_timeout(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(0);
        let msg = AuditMsg {
            ts: now_secs(),
            event: String::new(),
            cid: None,
            method: String::new(),
            path: String::new(),
            tool: None,
            status: 0,
            latency_ms: 0,
            server: String::new(),
            flush: Some(ack_tx),
        };
        if !send_with_timeout(&self.tx, msg, timeout) {
            return false;
        }
        ack_rx.recv_timeout(timeout).is_ok()
    }
}

impl Drop for AuditSink {
    fn drop(&mut self) {
        // Flush on shutdown: drain what is queued before the writer exits.
        let _ = self.flush_timeout(Duration::from_secs(2));
    }
}

/// Bounded send by polling `try_send`. Used only for the flush barrier.
fn send_with_timeout(tx: &mpsc::SyncSender<AuditMsg>, mut msg: AuditMsg, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Disconnected(_)) => return false,
            Err(mpsc::TrySendError::Full(m)) => {
                msg = m;
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

struct Writer {
    path: PathBuf,
    out: File,
    bytes: u64,
    prev_hash: String,
    max_bytes: u64,
    /// After a failed rotation, do not retry until the file has grown this big.
    rotate_retry_at: u64,
    shared: Arc<SinkShared>,
}

impl Writer {
    fn fail(&self) {
        self.shared.write_errors.fetch_add(1, Ordering::Relaxed);
        self.shared.unhealthy.store(true, Ordering::Relaxed);
    }

    /// Append one record, chaining it to the previous one. On failure the chain
    /// head is *not* advanced, so the file stays verifiable.
    fn append(&mut self, msg: &AuditMsg) {
        use std::io::Write;
        let line = chained_record(msg, &self.prev_hash);
        let hash = sha256_hex(line.as_bytes());
        let record = format!("{}\n", line_with_hash(&line, &hash));

        let mut wrote = self.out.write_all(record.as_bytes()).is_ok();
        if !wrote {
            // Reopen once (e.g. the file was moved or a handle went stale).
            if let Ok(f) = open_append(&self.path) {
                self.out = f;
                wrote = self.out.write_all(record.as_bytes()).is_ok();
            }
        }
        if !wrote {
            self.fail();
            return;
        }
        let _ = self.out.flush();
        self.prev_hash = hash;
        self.bytes += record.len() as u64;
        self.shared.unhealthy.store(false, Ordering::Relaxed);
    }

    fn maybe_rotate(&mut self, next_len: usize) {
        if self.bytes == 0
            || self.bytes + next_len as u64 <= self.max_bytes
            || self.bytes < self.rotate_retry_at
        {
            return;
        }
        match rotate(&self.path) {
            Ok(_) => match open_append(&self.path) {
                Ok(f) => {
                    self.out = f;
                    self.bytes = 0;
                    self.rotate_retry_at = 0;
                    // Link the new file to the old head so the chain survives a
                    // restart that happens before the next real record.
                    let marker = AuditMsg {
                        ts: now_secs(),
                        event: EVENT_AUDIT_ROTATED.to_string(),
                        cid: None,
                        method: String::new(),
                        path: String::new(),
                        tool: None,
                        status: 0,
                        latency_ms: 0,
                        server: String::new(),
                        flush: None,
                    };
                    self.append(&marker);
                }
                Err(_) => {
                    self.fail();
                    self.rotate_retry_at = self.bytes + 1024 * 1024;
                }
            },
            Err(_) => {
                self.fail();
                self.rotate_retry_at = self.bytes + 1024 * 1024;
            }
        }
    }
}

fn audit_writer_loop(
    path: PathBuf,
    out: File,
    head: String,
    max_bytes: u64,
    rx: mpsc::Receiver<AuditMsg>,
    shared: Arc<SinkShared>,
) {
    let mut w = Writer {
        bytes: current_len(&path),
        path,
        out,
        prev_hash: head,
        max_bytes,
        rotate_retry_at: 0,
        shared,
    };
    for msg in rx {
        if let Some(ack) = msg.flush {
            use std::io::Write;
            let _ = w.out.flush();
            let _ = ack.send(());
            continue;
        }
        w.shared.pending.fetch_sub(1, Ordering::Relaxed);
        // Cheap upper bound on the record size for the rotation check.
        w.maybe_rotate(256 + msg.path.len() + msg.event.len());
        w.append(&msg);
    }
    use std::io::Write;
    let _ = w.out.flush();
}

fn chained_record(msg: &AuditMsg, prev: &str) -> String {
    serde_json::json!({
        "ts": rfc3339_utc(msg.ts),
        "event": msg.event,
        "decision": msg.event,
        "cid": msg.cid,
        "method": msg.method,
        "path": msg.path,
        "tool": msg.tool,
        "status": msg.status,
        "latency_ms": msg.latency_ms,
        "server": msg.server,
        "prev": prev,
    })
    .to_string()
}

fn line_with_hash(line: &str, hash: &str) -> String {
    let mut v: Value = serde_json::from_str(line).unwrap_or(Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert("hash".to_string(), Value::String(hash.to_string()));
    }
    v.to_string()
}

fn current_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn open_append(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new().create(true).append(true).open(path)
}

/// Head hash of an existing log (the `hash` of its last record), or
/// [`GENESIS`] for a new or empty file. An unreadable last line also yields
/// GENESIS, with a warning: the break then shows up in [`verify_chain`].
fn recover_head(path: &Path) -> String {
    let Ok(bytes) = std::fs::read(path) else {
        return GENESIS.to_string();
    };
    let text = String::from_utf8_lossy(&bytes);
    let Some(last) = text.lines().rev().find(|l| !l.trim().is_empty()) else {
        return GENESIS.to_string();
    };
    match serde_json::from_str::<Value>(last)
        .ok()
        .and_then(|v| v.get("hash").and_then(|h| h.as_str().map(|s| s.to_string())))
    {
        Some(h) => h,
        None => {
            eprintln!(
                "mcpn: warning: last record of audit log {} is unreadable; starting a new chain",
                path.display()
            );
            GENESIS.to_string()
        }
    }
}

/// Rename the current file to `<stem>.<unix-ms>-<NNN>.log` (the counter makes
/// the name unique even for two rotations in one millisecond, and keeps the
/// names sorting chronologically). Never overwrites or deletes anything.
fn rotate(path: &Path) -> std::io::Result<PathBuf> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    for n in 0..1000u32 {
        let candidate = path.with_extension(format!("{}-{:03}.log", ms, n));
        if !candidate.exists() {
            std::fs::rename(path, &candidate)?;
            return Ok(candidate);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "no free rotated-file name",
    ))
}

/// Result of [`verify_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSummary {
    pub records: usize,
    /// `prev` of the first record (GENESIS for a log verified from the start).
    pub first_prev: Option<String>,
    /// `hash` of the last record: pass it as `expect_prev` for the next file.
    pub head: Option<String>,
}

/// Verify one audit-log file (or any concatenation of consecutive files).
///
/// Every record must carry a `hash` equal to the SHA-256 of the record without
/// it (keys sorted), and a `prev` equal to the previous record's hash. When
/// `expect_prev` is given the first record must chain from it; otherwise its
/// `prev` is accepted as the starting point. Errors name the offending line.
pub fn verify_chain(text: &str, expect_prev: Option<&str>) -> Result<ChainSummary, String> {
    let mut prev: Option<String> = expect_prev.map(|s| s.to_string());
    let mut first_prev = None;
    let mut records = 0usize;
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let mut v: Value = serde_json::from_str(line).map_err(|e| format!("line {}: not JSON: {}", n, e))?;
        let obj = v.as_object_mut().ok_or_else(|| format!("line {}: not an object", n))?;
        let hash = match obj.remove("hash") {
            Some(Value::String(h)) => h,
            _ => return Err(format!("line {}: missing hash", n)),
        };
        let rec_prev = match obj.get("prev") {
            Some(Value::String(p)) => p.clone(),
            _ => return Err(format!("line {}: missing prev", n)),
        };
        if let Some(expected) = &prev {
            if &rec_prev != expected {
                return Err(format!(
                    "line {}: chain broken (prev {} does not match previous hash {})",
                    n, rec_prev, expected
                ));
            }
        }
        let recomputed = sha256_hex(v.to_string().as_bytes());
        if recomputed != hash {
            return Err(format!("line {}: record was modified (hash mismatch)", n));
        }
        if first_prev.is_none() {
            first_prev = Some(rec_prev);
        }
        prev = Some(hash);
        records += 1;
    }
    Ok(ChainSummary { records, first_prev, head: prev })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("mcpn-audit-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn msg(event: &str, n: u64) -> AuditMsg {
        AuditMsg {
            ts: 1_700_000_000.0 + n as f64,
            event: event.to_string(),
            cid: Some("alice".to_string()),
            method: "POST".to_string(),
            path: "/mcp".to_string(),
            tool: Some("echo".to_string()),
            status: 200,
            latency_ms: n,
            server: "test".to_string(),
            flush: None,
        }
    }

    fn write(sink: &AuditSink, n: u64) {
        for i in 0..n {
            sink.push(msg("allow", i), false);
        }
        assert!(sink.flush_timeout(Duration::from_secs(5)));
    }

    #[test]
    fn sha256_matches_the_reference_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn written_log_verifies_and_edits_are_detected() {
        let dir = temp_dir("verify");
        let path = dir.join("audit.log");
        let sink = AuditSink::spawn(path.clone()).unwrap();
        write(&sink, 5);
        let text = std::fs::read_to_string(&path).unwrap();
        let s = verify_chain(&text, None).expect("fresh log verifies");
        assert_eq!((s.records, s.first_prev.as_deref()), (5, Some(GENESIS)));

        // Edit a field.
        let edited = text.replacen("\"status\":200", "\"status\":403", 1);
        assert!(verify_chain(&edited, None).unwrap_err().contains("hash mismatch"));
        // Delete a record from the middle.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(2);
        let err = verify_chain(&lines.join("\n"), None).unwrap_err();
        assert!(err.contains("chain broken"), "{}", err);
        // Reorder.
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 3);
        assert!(verify_chain(&lines.join("\n"), None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: the chain restarted at GENESIS on every process start.
    #[test]
    fn chain_continues_across_restarts() {
        let dir = temp_dir("restart");
        let path = dir.join("audit.log");
        {
            let sink = AuditSink::spawn(path.clone()).unwrap();
            write(&sink, 3);
        }
        {
            let sink = AuditSink::spawn(path.clone()).unwrap();
            write(&sink, 2);
        }
        let s = verify_chain(&std::fs::read_to_string(&path).unwrap(), None).expect("one chain");
        assert_eq!((s.records, s.first_prev.as_deref()), (5, Some(GENESIS)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: rotation deleted the previous rotated file, so only two
    /// generations ever existed. Now every file is kept and the chain spans them.
    #[test]
    fn rotation_keeps_every_file_and_the_chain() {
        let dir = temp_dir("rotate");
        let path = dir.join("audit.log");
        {
            let sink = AuditSink::spawn_with_max(path.clone(), 700).unwrap();
            write(&sink, 40);
        }
        let mut rotated: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p != &path)
            .collect();
        rotated.sort();
        assert!(rotated.len() >= 3, "expected several rotated files, got {:?}", rotated);

        let mut prev: Option<String> = None;
        let mut total = 0;
        for f in rotated.iter().chain(std::iter::once(&path)) {
            let s = verify_chain(&std::fs::read_to_string(f).unwrap(), prev.as_deref())
                .unwrap_or_else(|e| panic!("{}: {}", f.display(), e));
            total += s.records;
            prev = s.head;
        }
        let markers = rotated.len();
        assert_eq!(total, 40 + markers, "no record lost across rotation (+1 marker per rotation)");

        // A restart right after a rotation still continues the chain.
        let sink = AuditSink::spawn_with_max(path.clone(), 700).unwrap();
        write(&sink, 1);
        verify_chain(&std::fs::read_to_string(&path).unwrap(), prev.as_deref()).expect("restart links to old head");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: an unwritable audit path panicked inside the writer thread
    /// and the server kept running with no audit trail.
    #[test]
    fn an_unopenable_log_is_an_error_not_a_dead_thread() {
        let dir = temp_dir("badpath");
        let err = AuditSink::spawn(dir.join("no-such-dir").join("audit.log"))
            .err()
            .expect("must fail");
        assert!(err.contains("cannot open audit log"), "{}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: a full queue made every critical record sleep-poll for up to
    /// 500 ms on the request worker. With nobody draining the queue, pushing
    /// far more than its capacity must still return immediately and count the
    /// overflow.
    #[test]
    fn a_full_queue_never_blocks_the_caller() {
        let (tx, _rx_kept_but_never_read) = mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAP);
        let sink = AuditSink { tx, shared: Arc::new(SinkShared::default()) };
        let started = std::time::Instant::now();
        let extra = 500u64;
        for i in 0..(AUDIT_QUEUE_CAP as u64 + extra) {
            sink.push(msg("deny_scope", i), true);
        }
        assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
        assert_eq!(sink.shared.critical_dropped.load(Ordering::Relaxed), extra);
        assert_eq!(sink.shared.dropped.load(Ordering::Relaxed), extra);
        // Non-critical records are shed before critical ones: the queue is full
        // here, so every one of these is dropped and counted.
        for i in 0..10 {
            sink.push(msg("allow", i), false);
        }
        assert_eq!(sink.shared.dropped.load(Ordering::Relaxed), extra + 10);
        // Don't let Drop wait on a writer that does not exist.
        std::mem::forget(sink);
    }

    #[test]
    fn noncritical_records_are_shed_first_leaving_room_for_critical_ones() {
        let (tx, _rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAP);
        let sink = AuditSink { tx, shared: Arc::new(SinkShared::default()) };
        for i in 0..AUDIT_QUEUE_CAP as u64 {
            sink.push(msg("allow", i), false);
        }
        assert_eq!(sink.shared.pending.load(Ordering::Relaxed), NONCRITICAL_LIMIT);
        sink.push(msg("deny_scope", 0), true);
        assert_eq!(sink.shared.critical_dropped.load(Ordering::Relaxed), 0, "headroom kept for critical records");
        std::mem::forget(sink);
    }
}
