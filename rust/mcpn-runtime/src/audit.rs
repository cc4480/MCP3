//! Structured JSON audit logging: hash-chained JSONL records written by a
//! dedicated background writer thread.
//!
//! Extracted from `ops.rs` (Step 1 of the MCP3 gap-audit build order,
//! 2026-11-14) so the audit path lives in its own small module. Records
//! carry `ts` as RFC 3339 UTC, a `decision` field (mirroring the legacy
//! `event` value, which is kept for existing readers), and an optional
//! `tool` name, on top of the original fields. The write path never
//! blocks a worker: records are stamped and handed to a bounded queue;
//! deny/upstream_error records get a bounded blocking retry so they are
//! never silently dropped. Queue-full drops are counted, never silent.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, SystemTime};

use crate::timefmt::rfc3339_utc;

use crate::ops::{
    now_secs, EVENT_DENY_HEADERS, EVENT_DENY_MALFORMED, EVENT_DENY_RATE, EVENT_DENY_SCOPE,
    EVENT_DENY_UNAUTHORIZED, EVENT_UPSTREAM_ERROR,
};

/// Bounded queue depth for the background audit writer.
pub const AUDIT_QUEUE_CAP: usize = 1024;
/// Rotate the audit log once it exceeds this many bytes (10 MiB).
pub const AUDIT_MAX_BYTES: u64 = 10 * 1024 * 1024;

pub(crate) fn is_critical_event(event: &str) -> bool {
    matches!(
        event,
        EVENT_DENY_UNAUTHORIZED
            | EVENT_DENY_SCOPE
            | EVENT_DENY_RATE
            | EVENT_DENY_HEADERS
            | EVENT_DENY_MALFORMED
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

pub(crate) struct AuditSink {
    pub(crate) tx: mpsc::SyncSender<AuditMsg>,
    pub(crate) dropped: Arc<AtomicU64>,
    pub(crate) critical_dropped: Arc<AtomicU64>,
}

impl AuditSink {
    pub(crate) fn spawn(path: PathBuf) -> Self {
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

    pub(crate) fn push(&self, msg: AuditMsg, critical: bool) {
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
            tool: None,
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
