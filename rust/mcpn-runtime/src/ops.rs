//! Shared operational support: per-caller rate limiting and JSON audit logging.
//!
//! Audit path: [`Ops::audit`] never blocks a worker. It stamps the record and
//! hands it to a bounded queue drained by a dedicated background writer
//! thread, which appends hash-chained JSONL (`prev` links each record to the
//! previous line's SHA-256) and rotates the file by size. If the queue is
//! full the record is counted in a drop counter; deny/upstream_error records
//! are additionally retried with a bounded blocking send and counted
//! separately, so they are never *silently* dropped.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const EVENT_ALLOW: &str = "allow";
pub const EVENT_DENY_UNAUTHORIZED: &str = "deny_unauthorized";
pub const EVENT_DENY_SCOPE: &str = "deny_scope";
pub const EVENT_DENY_RATE: &str = "deny_rate";
pub const EVENT_DENY_HEADERS: &str = "deny_headers";
pub const EVENT_UPSTREAM_ERROR: &str = "upstream_error";
/// Emitted when the rate limiter was contended and failed open.
pub const EVENT_LIMITER_CONTENTION: &str = "limiter_contention";

/// Bounded queue depth for the background audit writer.
pub const AUDIT_QUEUE_CAP: usize = 1024;
/// Rotate the audit log once it exceeds this many bytes (10 MiB).
pub const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;
/// Upper bound on distinct rate-limit buckets (LRU-ish eviction past this).
pub const RATE_LIMITER_MAX_ENTRIES: usize = 10_000;

pub fn now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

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

fn is_critical_event(event: &str) -> bool {
    matches!(
        event,
        EVENT_DENY_UNAUTHORIZED
            | EVENT_DENY_SCOPE
            | EVENT_DENY_RATE
            | EVENT_DENY_HEADERS
            | EVENT_UPSTREAM_ERROR
    )
}

struct AuditMsg {
    ts: f64,
    event: String,
    cid: Option<String>,
    method: String,
    path: String,
    status: u16,
    latency_ms: u64,
    server: String,
    flush: Option<mpsc::SyncSender<()>>,
}

struct AuditSink {
    tx: mpsc::SyncSender<AuditMsg>,
    dropped: Arc<AtomicU64>,
    critical_dropped: Arc<AtomicU64>,
}

impl AuditSink {
    fn spawn(path: PathBuf) -> Self {
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_QUEUE_CAP);
        let dropped = Arc::new(AtomicU64::new(0));
        let critical_dropped = Arc::new(AtomicU64::new(0));
        let crit = Arc::clone(&critical_dropped);
        std::thread::Builder::new()
            .name("mcpn-audit-writer".into())
            .spawn(move || audit_writer_loop(path, rx, crit))
            .expect("spawn audit writer thread");
        AuditSink {
            tx,
            dropped,
            critical_dropped,
        }
    }

    fn push(&self, msg: AuditMsg, critical: bool) {
        if critical {
            // Deny/upstream_error records are never silently dropped: bounded
            // retry first, counters as the last resort.
            if !send_with_timeout(&self.tx, msg, Duration::from_millis(500)) {
                self.dropped.fetch_add(1, Ordering::Relaxed);
                self.critical_dropped.fetch_add(1, Ordering::Relaxed);
            }
        } else if self.tx.try_send(msg).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Block until all records sent so far are durable (bounded wait).
    pub fn flush_timeout(&self, timeout: Duration) -> bool {
        let (ack_tx, ack_rx) = mpsc::sync_channel::<()>(0);
        let msg = AuditMsg {
            ts: now_secs(),
            event: String::new(),
            cid: None,
            method: String::new(),
            path: String::new(),
            status: 0,
            latency_ms: 0,
            server: String::new(),
            flush: Some(ack_tx),
        };
        // Barrier must reach the writer even under load: bounded retry send.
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

/// Stable-Rust bounded send: poll `try_send` until `timeout` elapses.
/// (`SyncSender::send_timeout` is still unstable on this toolchain.)
fn send_with_timeout(
    tx: &mpsc::SyncSender<AuditMsg>,
    mut msg: AuditMsg,
    timeout: Duration,
) -> bool {
    let deadline = SystemTime::now() + timeout;
    loop {
        match tx.try_send(msg) {
            Ok(()) => return true,
            Err(mpsc::TrySendError::Disconnected(m)) => {
                let _ = m;
                return false;
            }
            Err(mpsc::TrySendError::Full(m)) => {
                msg = m;
                if SystemTime::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

fn audit_writer_loop(
    path: PathBuf,
    rx: mpsc::Receiver<AuditMsg>,
    critical_dropped: Arc<AtomicU64>,
) {
    let _ = &critical_dropped;
    let mut prev_hash = String::from("GENESIS");
    let mut bytes: u64 = current_len(&path);
    let mut out = open_append(&path);
    for msg in rx {
        if let Some(ack) = msg.flush {
            flush_out(&mut out);
            let _ = ack.send(());
            continue;
        }
        let line = chained_record(&msg, &prev_hash);
        prev_hash = sha256_hex(line.as_bytes());
        let record = format!("{}\n", line_with_hash(&line, &prev_hash));
        if bytes + record.len() as u64 > AUDIT_MAX_BYTES {
            rotate(&path);
            bytes = 0;
            out = open_append(&path);
        }
        use std::io::Write;
        if out.write_all(record.as_bytes()).is_err() {
            out = open_append(&path);
            let _ = out.write_all(record.as_bytes());
        }
        let _ = out.flush();
        bytes += record.len() as u64;
    }
    flush_out(&mut out);
}

fn chained_record(msg: &AuditMsg, prev: &str) -> String {
    serde_json::json!({
        "ts": msg.ts,
        "event": msg.event,
        "cid": msg.cid,
        "method": msg.method,
        "path": msg.path,
        "status": msg.status,
        "latency_ms": msg.latency_ms,
        "server": msg.server,
        "prev": prev,
    })
    .to_string()
}

fn line_with_hash(line: &str, hash: &str) -> String {
    let mut v: serde_json::Value =
        serde_json::from_str(line).unwrap_or(serde_json::Value::Null);
    if let Some(obj) = v.as_object_mut() {
        obj.insert(
            "hash".to_string(),
            serde_json::Value::String(hash.to_string()),
        );
    }
    v.to_string()
}

fn current_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn open_append(path: &Path) -> std::fs::File {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .expect("open audit log")
}

fn flush_out(out: &mut std::fs::File) {
    use std::io::Write;
    let _ = out.flush();
}

fn rotate(path: &Path) {
    let rotated = path.with_extension("1.log");
    let _ = std::fs::remove_file(&rotated);
    let _ = std::fs::rename(path, &rotated);
}

/// Self-contained SHA-256 (FIPS 180-4) so the audit hash chain needs no new
/// dependency. Returns lowercase hex of the digest.
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{:08x}", word));
    }
    out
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
        let record = serde_json::json!({
            "ts": now_secs(),
            "event": event,
            "cid": cid,
            "method": method,
            "path": path,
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
