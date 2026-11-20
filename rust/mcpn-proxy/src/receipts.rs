//! Receipt emission for every tool call through the proxy.
//!
//! The default path, not an opt-in: when the proxy is configured with
//! `issuer_key`, each `tools/call` (allowed or denied) appends a signed
//! receipt to the caller's chain, and `GET /seal` returns that caller's
//! Merkle-sealed session. Any upstream (Python, TS, Rust) gets receipts with
//! zero changes on its side.
//!
//! Two storage modes:
//!
//! * **Durable** (`receipts_dir` set). Every receipt is appended to a per-caller
//!   JSONL file and the chain head is recovered from that file after a restart,
//!   so a chain runs unbroken from `GENESIS` across restarts and nothing is ever
//!   truncated or rolled over. Memory holds only the head hash. Verify a file
//!   offline with `mcpn receipts-verify`. If a receipt cannot be written the
//!   chain head is not advanced (the file stays verifiable), the failure is
//!   counted and readiness reports it. A crash that leaves a half-written last
//!   line is repaired on the next start by dropping just that fragment.
//! * **Memory** (no `receipts_dir`). Receipts live in RAM and are lost on
//!   restart. Each caller's chain is bounded: on overflow a new epoch starts
//!   (`prev_hash` restarts at `GENESIS:epoch-N`, which the verifier accepts) and
//!   the older receipts are gone. Good for development, not for audit.
//!
//! Chains are keyed by *verified* caller id. Denials of a verified caller (scope,
//! rate, session) go on that caller's chain; only requests that failed
//! authentication, or were refused before authentication, share `unknown`.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mcpn_runtime::receipt::{self, ReceiptFields, SessionSeal};
use mcpn_runtime::{now_secs, SigningKey};

/// Receipts kept in memory per caller (memory mode) before a new epoch starts.
pub const MAX_RECEIPTS_PER_CID: usize = 50_000;
/// Largest chain `/seal` will seal in one response. Longer chains are read from
/// the file with `mcpn receipts-verify`.
pub const MAX_SEAL_RECEIPTS: usize = 50_000;

/// Hash used when there is nothing to hash (unknown tool/args/result).
pub fn empty_hash() -> String {
    format!("sha256:{}", receipt::sha256_hex(b"{}"))
}

struct Chain {
    /// Hash of the newest receipt (`GENESIS` before the first).
    last: String,
    count: usize,
    epoch: u64,
    /// Receipts held in RAM (memory mode only).
    mem: Vec<serde_json::Value>,
    /// Durable mode: the head has been recovered from the file.
    loaded: bool,
}

impl Chain {
    fn new() -> Self {
        Chain { last: "GENESIS".to_string(), count: 0, epoch: 0, mem: Vec::new(), loaded: false }
    }
}

/// Why `/seal` could not return a sealed session.
#[derive(Debug)]
pub enum SealError {
    /// Receipts are disabled, or this caller has none yet.
    NoReceipts,
    /// The chain has this many receipts, more than one response may carry.
    TooLong(usize),
    /// The stored chain could not be read or sealed.
    Unavailable,
}

pub struct ReceiptLedger {
    inner: Mutex<HashMap<String, Arc<Mutex<Chain>>>>,
    sk: Option<SigningKey>,
    policy_version: String,
    dir: Option<PathBuf>,
    mem_cap: usize,
    seal_limit: usize,
    write_errors: AtomicU64,
    unhealthy: AtomicBool,
}

impl ReceiptLedger {
    /// Verify-only mode: the proxy still enforces auth, but emits nothing.
    pub fn disabled() -> Self {
        Self::build(None, String::new())
    }

    /// In-memory ledger. Add [`with_dir`](Self::with_dir) for durability.
    pub fn new(sk: SigningKey, policy_version: String) -> Self {
        Self::build(Some(sk), policy_version)
    }

    fn build(sk: Option<SigningKey>, policy_version: String) -> Self {
        ReceiptLedger {
            inner: Mutex::new(HashMap::new()),
            sk,
            policy_version,
            dir: None,
            mem_cap: MAX_RECEIPTS_PER_CID,
            seal_limit: MAX_SEAL_RECEIPTS,
            write_errors: AtomicU64::new(0),
            unhealthy: AtomicBool::new(false),
        }
    }

    /// Persist every receipt under `dir` (created if needed, and checked to be
    /// writable now, so a bad path stops startup instead of the first call).
    pub fn with_dir(mut self, dir: PathBuf) -> Result<Self, String> {
        std::fs::create_dir_all(&dir)
            .map_err(|e| format!("cannot create receipts_dir {}: {}", dir.display(), e))?;
        let probe = dir.join(".write-test");
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&probe)
            .map_err(|e| format!("receipts_dir {} is not writable: {}", dir.display(), e))?;
        let _ = std::fs::remove_file(&probe);
        self.dir = Some(dir);
        Ok(self)
    }

    #[cfg(test)]
    pub fn with_memory_cap(mut self, cap: usize) -> Self {
        self.mem_cap = cap;
        self
    }

    #[cfg(test)]
    pub fn with_seal_limit(mut self, limit: usize) -> Self {
        self.seal_limit = limit;
        self
    }

    /// False while the most recent receipt write failed.
    pub fn healthy(&self) -> bool {
        !self.unhealthy.load(Ordering::Relaxed)
    }

    /// Check, now, whether the receipts directory can be written, and set the
    /// health flag to match (see `BudgetStore::probe`: readiness must not stay
    /// degraded after the disk recovers when no call arrives to clear it). A failed
    /// receipt never advanced a chain, so clearing a stale failure hides nothing.
    pub fn probe(&self) -> bool {
        let Some(dir) = &self.dir else { return true };
        let ok = mcpn_runtime::storage_writable(&dir.join("chain"));
        self.unhealthy.store(!ok, Ordering::Relaxed);
        ok
    }

    pub fn write_errors(&self) -> u64 {
        self.write_errors.load(Ordering::Relaxed)
    }

    /// Prometheus lines for durable mode (empty otherwise).
    pub fn render_metrics(&self) -> String {
        if self.dir.is_none() {
            return String::new();
        }
        format!(
            "mcpn_receipt_write_errors_total {}\nmcpn_receipts_healthy {}\n",
            self.write_errors(),
            if self.healthy() { 1 } else { 0 }
        )
    }

    fn now_ms() -> u64 {
        (now_secs() * 1000.0) as u64
    }

    fn fail(&self) {
        self.write_errors.fetch_add(1, Ordering::Relaxed);
        self.unhealthy.store(true, Ordering::Relaxed);
    }

    fn chain_for(&self, cid: &str) -> Option<Arc<Mutex<Chain>>> {
        let mut map = self.inner.lock().ok()?;
        Some(Arc::clone(
            map.entry(cid.to_string()).or_insert_with(|| Arc::new(Mutex::new(Chain::new()))),
        ))
    }

    /// Append a signed receipt to `cid`'s chain. Returns the receipt JSON, or
    /// None when the ledger is disabled or the receipt could not be stored.
    /// Never panics and never blocks the request on a failure: the audit log
    /// stays the system of record for the decision itself, and readiness
    /// reports the failed write.
    pub fn emit(
        &self,
        cid: &str,
        tool: &str,
        args_hash: String,
        result_hash: String,
        decision: &str,
        cost: Option<String>,
    ) -> Option<serde_json::Value> {
        self.emit_act(cid, &[], tool, args_hash, result_hash, decision, cost)
    }

    /// [`emit`](Self::emit) for a call made under a delegated token: `act` is the
    /// token's actor chain (outermost first), recorded in the receipt so an audit
    /// can see who stood behind the call (HARDENED_PROFILE section 5).
    pub fn emit_act(
        &self,
        cid: &str,
        act: &[String],
        tool: &str,
        args_hash: String,
        result_hash: String,
        decision: &str,
        cost: Option<String>,
    ) -> Option<serde_json::Value> {
        let sk = self.sk.as_ref()?;
        let chain = self.chain_for(cid)?;
        let mut c = chain.lock().ok()?;

        let path = self.dir.as_ref().map(|d| file_for(d, cid));
        if let Some(p) = &path {
            if !c.loaded {
                match recover(p) {
                    Ok((last, count)) => {
                        c.last = last;
                        c.count = count;
                        c.loaded = true;
                    }
                    Err(e) => {
                        eprintln!("mcpn-proxy: receipts: {}", e);
                        self.fail();
                        return None;
                    }
                }
            }
        } else if c.mem.len() >= self.mem_cap {
            c.epoch += 1;
            c.mem.clear();
            c.last = format!("GENESIS:epoch-{}", c.epoch);
        }

        let fields = ReceiptFields {
            ts_ms: Self::now_ms(),
            cid: cid.to_string(),
            act: act.to_vec(),
            tool: tool.to_string(),
            args_hash,
            result_hash,
            decision: decision.to_string(),
            policy_version: self.policy_version.clone(),
            cost,
            prev_hash: c.last.clone(),
        };
        let r = receipt::sign_receipt(sk, fields);
        let json = receipt::receipt_json(&r);

        match &path {
            Some(p) => {
                if let Err(e) = append_line(p, &json) {
                    // The head is NOT advanced, so the file stays a valid chain.
                    eprintln!("mcpn-proxy: receipts: cannot write {}: {}", p.display(), e);
                    self.fail();
                    return None;
                }
                self.unhealthy.store(false, Ordering::Relaxed);
            }
            None => c.mem.push(json.clone()),
        }
        c.last = r.hash.clone();
        c.count += 1;
        Some(json)
    }

    /// Seal `cid`'s chain into a session. In durable mode this reads the
    /// stored chain, so it also works for a caller with no calls since the
    /// last restart.
    pub fn seal_for(&self, cid: &str) -> Result<SessionSeal, SealError> {
        let sk = self.sk.as_ref().ok_or(SealError::NoReceipts)?;
        match &self.dir {
            Some(dir) => {
                // Hold the caller's chain lock so no append lands mid-read.
                let chain = self.chain_for(cid).ok_or(SealError::Unavailable)?;
                let _guard = chain.lock().map_err(|_| SealError::Unavailable)?;
                let text = match std::fs::read_to_string(file_for(dir, cid)) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(SealError::NoReceipts),
                    Err(_) => return Err(SealError::Unavailable),
                };
                let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
                if lines.is_empty() {
                    return Err(SealError::NoReceipts);
                }
                if lines.len() > self.seal_limit {
                    return Err(SealError::TooLong(lines.len()));
                }
                let mut receipts = Vec::with_capacity(lines.len());
                for l in lines {
                    receipts.push(serde_json::from_str(l).map_err(|_| SealError::Unavailable)?);
                }
                receipt::seal_session(&receipts, sk).map_err(|_| SealError::Unavailable)
            }
            None => {
                let chain = {
                    let map = self.inner.lock().map_err(|_| SealError::Unavailable)?;
                    map.get(cid).cloned().ok_or(SealError::NoReceipts)?
                };
                let c = chain.lock().map_err(|_| SealError::Unavailable)?;
                if c.mem.is_empty() {
                    return Err(SealError::NoReceipts);
                }
                receipt::seal_session(&c.mem, sk).map_err(|_| SealError::Unavailable)
            }
        }
    }

    #[cfg(test)]
    pub fn receipt_count(&self, cid: &str) -> usize {
        self.chain_for(cid).and_then(|c| c.lock().ok().map(|c| c.count)).unwrap_or(0)
    }
}

/// File holding one caller's chain. The name is derived from a hash of the
/// caller id, so no id (however odd: `../x`, very long, non-ASCII) can name a
/// path outside `dir`. Each receipt carries its `cid` for readers.
fn file_for(dir: &Path, cid: &str) -> PathBuf {
    dir.join(format!("{}.jsonl", &receipt::sha256_hex(cid.as_bytes())[..32]))
}

fn append_line(path: &Path, receipt: &serde_json::Value) -> std::io::Result<()> {
    let mut line = receipt.to_string();
    line.push('\n');
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    f.write_all(line.as_bytes())?;
    f.flush()
}

/// `(head hash, receipt count)` of a stored chain; `("GENESIS", 0)` for a
/// caller with no file. A crash can leave a half-written final line (no
/// trailing newline); that fragment was never a complete receipt, so it is
/// dropped. Anything else unreadable is an error: starting a new chain on top
/// of damaged evidence would hide the damage.
fn recover(path: &Path) -> Result<(String, usize), String> {
    let mut bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(("GENESIS".to_string(), 0)),
        Err(e) => return Err(format!("cannot read {}: {}", path.display(), e)),
    };
    if !bytes.is_empty() && bytes.last() != Some(&b'\n') {
        let keep = bytes.iter().rposition(|b| *b == b'\n').map(|i| i + 1).unwrap_or(0);
        eprintln!(
            "mcpn-proxy: warning: receipt file {} ended mid-record (crash?); dropping the partial record",
            path.display()
        );
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| format!("cannot repair {}: {}", path.display(), e))?;
        f.set_len(keep as u64)
            .map_err(|e| format!("cannot repair {}: {}", path.display(), e))?;
        bytes.truncate(keep);
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut count = 0usize;
    let mut last_line = None;
    for l in text.lines().filter(|l| !l.trim().is_empty()) {
        count += 1;
        last_line = Some(l);
    }
    let Some(last) = last_line else {
        return Ok(("GENESIS".to_string(), 0));
    };
    let head = serde_json::from_str::<serde_json::Value>(last)
        .ok()
        .and_then(|v| v.get("hash").and_then(|h| h.as_str().map(|s| s.to_string())))
        .ok_or_else(|| format!("last receipt in {} is unreadable; refusing to extend a damaged chain", path.display()))?;
    Ok((head, count))
}

/// Extract `(tool_name, args_hash)` from a message the strict classifier has
/// already accepted. Returns None for anything that is not a `tools/call`
/// (lists, reads, prompts, responses).
pub fn tool_call_parts_of(msg: &serde_json::Value) -> Option<(String, String)> {
    let tool = mcpn_runtime::tool_of(msg)?.to_string();
    let args = msg.get("params").and_then(|p| p.get("arguments")).cloned().unwrap_or(serde_json::Value::Null);
    Some((tool, format!("sha256:{}", receipt::sha256_hex(&receipt::canonical_bytes(&args)))))
}

/// Hash an upstream response body for `result_hash`. JSON bodies are hashed
/// in canonical form (whitespace-independent); anything else is hashed raw.
pub fn result_hash_of(body: &[u8]) -> String {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(v) => format!("sha256:{}", receipt::sha256_hex(&receipt::canonical_bytes(&v))),
        Err(_) => format!("sha256:{}", receipt::sha256_hex(body)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpn_runtime::receipt::{verify_receipt_chain, verify_session};

    fn parts(body: &[u8]) -> Option<(String, String)> {
        match mcpn_runtime::classify_body(body) {
            mcpn_runtime::BodyKind::Message(v) => tool_call_parts_of(&v),
            _ => None,
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7u8; 32])
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("mcpn-receipts-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn emit(l: &ReceiptLedger, cid: &str, decision: &str) -> Option<serde_json::Value> {
        l.emit(cid, "echo", empty_hash(), empty_hash(), decision, None)
    }

    #[test]
    fn parts_reject_non_calls() {
        assert!(parts(b"[]").is_none());
        assert!(parts(br#"{"method":"tools/list","params":{}}"#).is_none());
        assert!(parts(b"not json").is_none());
        let (tool, _) = parts(br#"{"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}"#).unwrap();
        assert_eq!(tool, "echo");
    }

    #[test]
    fn result_hash_stable_across_whitespace() {
        let a = result_hash_of(br#"{"sum": 8, "ok": true}"#);
        let b = result_hash_of(br#"{"ok":true,"sum":8}"#);
        assert_eq!(a, b);
        assert_ne!(a, result_hash_of(b"not json at all"));
    }

    #[test]
    fn ledger_chains_and_seals() {
        let ledger = ReceiptLedger::new(key(), "test-1".into());
        emit(&ledger, "cid", "allow");
        emit(&ledger, "cid", "deny_scope");
        assert_eq!(ledger.receipt_count("cid"), 2);
        let seal = ledger.seal_for("cid").expect("seal");
        let json = mcpn_runtime::receipt::seal_json(&seal);
        assert_eq!(verify_session(&json).expect("verify"), 2);
        assert!(matches!(ledger.seal_for("nobody"), Err(SealError::NoReceipts)));
        assert!(ReceiptLedger::disabled().emit("c", "t", empty_hash(), empty_hash(), "allow", None).is_none());
        assert!(matches!(ReceiptLedger::disabled().seal_for("c"), Err(SealError::NoReceipts)));
    }

    /// Regression: an in-memory chain that rolled over started at
    /// `GENESIS:epoch-N`, which no verifier accepted, so its seal never verified.
    #[test]
    fn a_rolled_over_memory_chain_still_verifies() {
        let ledger = ReceiptLedger::new(key(), "t".into()).with_memory_cap(3);
        for _ in 0..7 {
            emit(&ledger, "cid", "allow");
        }
        let seal = ledger.seal_for("cid").unwrap();
        assert_eq!(seal.receipts.len(), 1);
        assert!(seal.receipts[0]["prev_hash"].as_str().unwrap().starts_with("GENESIS:epoch-"));
        assert_eq!(verify_session(&mcpn_runtime::receipt::seal_json(&seal)).unwrap(), 1);
    }

    /// Regression: receipts lived only in RAM, so a restart erased the record.
    #[test]
    fn durable_chains_survive_a_restart_unbroken() {
        let dir = temp_dir("restart");
        {
            let l = ReceiptLedger::new(key(), "p1".into()).with_dir(dir.clone()).unwrap();
            for _ in 0..3 {
                assert!(emit(&l, "alice", "allow").is_some());
            }
            assert!(emit(&l, "bob", "allow").is_some());
        }
        // A new process: same key, same directory.
        let l = ReceiptLedger::new(key(), "p1".into()).with_dir(dir.clone()).unwrap();
        // Sealing works for a caller that has made no call since the restart.
        assert_eq!(l.seal_for("alice").unwrap().receipts.len(), 3);
        assert!(emit(&l, "alice", "deny_scope").is_some());
        assert_eq!(l.receipt_count("alice"), 4, "count recovered from the file");

        let file = file_for(&dir, "alice");
        let vk = key().verifying_key();
        let s = verify_receipt_chain(&std::fs::read_to_string(&file).unwrap(), &vk, Some("GENESIS"))
            .expect("one unbroken chain from GENESIS across the restart");
        assert_eq!(s.receipts, 4);
        let seal = l.seal_for("alice").unwrap();
        assert_eq!(verify_session(&mcpn_runtime::receipt::seal_json(&seal)).unwrap(), 4);
        assert_eq!(seal.merkle_root, s.merkle_root.unwrap());
        // Callers have independent chains.
        assert_eq!(l.seal_for("bob").unwrap().receipts.len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_half_written_last_line_is_dropped_not_chained_onto() {
        let dir = temp_dir("torn");
        {
            let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
            emit(&l, "alice", "allow");
            emit(&l, "alice", "allow");
        }
        let file = file_for(&dir, "alice");
        {
            // Simulate a crash mid-write: a fragment with no newline.
            let mut f = std::fs::OpenOptions::new().append(true).open(&file).unwrap();
            f.write_all(br#"{"act":[],"args_hash":"sha256:ab"#).unwrap();
        }
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        assert!(emit(&l, "alice", "allow").is_some());
        let s = verify_receipt_chain(&std::fs::read_to_string(&file).unwrap(), &key().verifying_key(), Some("GENESIS"))
            .expect("fragment removed, chain intact");
        assert_eq!(s.receipts, 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_damaged_chain_is_not_extended() {
        let dir = temp_dir("damaged");
        let file = file_for(&dir, "alice");
        std::fs::write(&file, "this is not a receipt\n").unwrap();
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        assert!(emit(&l, "alice", "allow").is_none(), "must not start a new chain on top of damage");
        assert!(!l.healthy());
        assert_eq!(l.write_errors(), 1);
        // Other callers are unaffected.
        assert!(emit(&l, "bob", "allow").is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_failed_write_is_reported_and_does_not_advance_the_chain() {
        let dir = temp_dir("failwrite");
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        assert!(emit(&l, "alice", "allow").is_some());
        assert!(l.healthy());
        let before = l.receipt_count("alice");

        std::fs::remove_dir_all(&dir).unwrap(); // the disk "goes away"
        assert!(emit(&l, "alice", "allow").is_none());
        assert!(!l.healthy());
        assert!(l.render_metrics().contains("mcpn_receipts_healthy 0"));
        assert_eq!(l.receipt_count("alice"), before, "head not advanced past an unwritten receipt");

        std::fs::create_dir_all(&dir).unwrap(); // and comes back
        assert!(emit(&l, "alice", "allow").is_some());
        assert!(l.healthy());
        assert!(l.render_metrics().contains("mcpn_receipts_healthy 1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression: readiness stayed degraded after the receipts directory recovered.
    #[test]
    fn a_readiness_probe_clears_a_stale_failure() {
        let dir = temp_dir("probe");
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        l.fail();
        assert!(!l.healthy());
        assert!(l.probe(), "the directory is writable");
        assert!(l.healthy(), "no receipt was needed to recover");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unwritable_receipts_dir_is_refused_at_startup() {
        let dir = temp_dir("badstart");
        let blocker = dir.join("a-file");
        std::fs::write(&blocker, "x").unwrap();
        // A path *under a regular file* can be neither created nor written.
        let err = ReceiptLedger::new(key(), "p".into()).with_dir(blocker.join("receipts")).err().expect("must fail");
        assert!(err.contains("receipts_dir"), "{}", err);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn caller_ids_cannot_escape_the_receipts_dir() {
        let dir = temp_dir("names");
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        for cid in ["../../etc/passwd", "a/b\\c", &"x".repeat(5000), "ünïcode", "", "unknown"] {
            assert!(emit(&l, cid, "allow").is_some(), "{:?}", cid);
        }
        let names: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(names.len(), 6);
        for n in &names {
            assert!(
                n.len() == 38 && n.ends_with(".jsonl") && n[..32].chars().all(|c| c.is_ascii_hexdigit()),
                "{}",
                n
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_chain_too_long_to_seal_says_so() {
        let dir = temp_dir("toolong");
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap().with_seal_limit(3);
        for _ in 0..4 {
            emit(&l, "alice", "allow");
        }
        assert!(matches!(l.seal_for("alice"), Err(SealError::TooLong(4))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_chain_verifier_catches_tampering_reordering_and_deletion() {
        let dir = temp_dir("verify");
        let l = ReceiptLedger::new(key(), "p".into()).with_dir(dir.clone()).unwrap();
        for d in ["allow", "deny_scope", "allow", "upstream_error"] {
            emit(&l, "alice", d);
        }
        let text = std::fs::read_to_string(file_for(&dir, "alice")).unwrap();
        let vk = key().verifying_key();
        assert!(verify_receipt_chain(&text, &vk, Some("GENESIS")).is_ok());

        let tampered = text.replacen("\"decision\":\"deny_scope\"", "\"decision\":\"allow\"", 1);
        assert!(verify_receipt_chain(&tampered, &vk, None).is_err());
        let mut lines: Vec<&str> = text.lines().collect();
        lines.swap(1, 2);
        assert!(verify_receipt_chain(&lines.join("\n"), &vk, None).unwrap_err().contains("chain broken"));
        let mut lines: Vec<&str> = text.lines().collect();
        lines.remove(1);
        assert!(verify_receipt_chain(&lines.join("\n"), &vk, None).unwrap_err().contains("chain broken"));
        // Truncating the head is caught when GENESIS is demanded.
        let tail: Vec<&str> = text.lines().skip(2).collect();
        assert!(verify_receipt_chain(&tail.join("\n"), &vk, Some("GENESIS")).is_err());
        assert!(verify_receipt_chain(&tail.join("\n"), &vk, None).is_ok(), "a suffix verifies on its own terms");
        // Wrong key.
        let other = SigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(verify_receipt_chain(&text, &other, None).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
