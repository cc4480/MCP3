//! Receipt emission for every tool call through the proxy.
//!
//! The default path, not an opt-in: when the proxy is configured with
//! `issuer_key`, each `tools/call` (allowed or denied) appends a signed
//! receipt to the caller's chain, and `GET /seal` returns that caller's
//! Merkle-sealed session file. Any upstream — Python, TS, Rust — gets
//! receipts with zero changes on its side.
//!
//! Chains are per-caller-id and bounded (`MAX_RECEIPTS_PER_CID`); on overflow
//! a new epoch starts (`prev_hash` restarts at `GENESIS:epoch-N`, recorded in
//! the receipt). Epochs keep memory bounded without silently breaking the
//! chain math: a verifier flags any receipt whose `prev_hash` matches neither
//! its predecessor nor a GENESIS marker.

use std::collections::HashMap;
use std::sync::Mutex;

use mcpn_runtime::receipt::{self, ReceiptFields, SessionSeal};
use mcpn_runtime::{now_secs, SigningKey};

/// Bound on receipts kept per caller before a new epoch starts.
pub const MAX_RECEIPTS_PER_CID: usize = 50_000;

/// Hash used when there is nothing to hash (unknown tool/args/result).
pub fn empty_hash() -> String {
    format!("sha256:{}", receipt::sha256_hex(b"{}"))
}

struct Chain {
    receipts: Vec<serde_json::Value>,
    last: String,
    epoch: u64,
}

impl Chain {
    fn new() -> Self {
        Chain { receipts: Vec::new(), last: "GENESIS".to_string(), epoch: 0 }
    }
}

pub struct ReceiptLedger {
    inner: Mutex<HashMap<String, Chain>>,
    sk: Option<SigningKey>,
    policy_version: String,
}

impl ReceiptLedger {
    /// Verify-only mode: the proxy still enforces auth, but emits nothing.
    pub fn disabled() -> Self {
        ReceiptLedger { inner: Mutex::new(HashMap::new()), sk: None, policy_version: String::new() }
    }

    pub fn new(sk: SigningKey, policy_version: String) -> Self {
        ReceiptLedger { inner: Mutex::new(HashMap::new()), sk: Some(sk), policy_version }
    }

    fn now_ms() -> u64 {
        (now_secs() * 1000.0) as u64
    }

    /// Append a signed receipt to `cid`'s chain. Returns the receipt JSON.
    /// Returns None when the ledger is disabled. Never panics: a poisoned
    /// or contended lock degrades to "no receipt", never to a dropped request
    /// (the audit log remains the system of record for the decision itself).
    pub fn emit(
        &self,
        cid: &str,
        tool: &str,
        args_hash: String,
        result_hash: String,
        decision: &str,
        cost: Option<String>,
    ) -> Option<serde_json::Value> {
        let sk = self.sk.clone()?;
        let mut guard = self.inner.lock().ok()?;
        let chain = guard.entry(cid.to_string()).or_insert_with(Chain::new);
        if chain.receipts.len() >= MAX_RECEIPTS_PER_CID {
            chain.epoch += 1;
            chain.receipts.clear();
            chain.last = format!("GENESIS:epoch-{}", chain.epoch);
        }
        let fields = ReceiptFields {
            ts_ms: Self::now_ms(),
            cid: cid.to_string(),
            act: Vec::new(),
            tool: tool.to_string(),
            args_hash,
            result_hash,
            decision: decision.to_string(),
            policy_version: self.policy_version.clone(),
            cost,
            prev_hash: chain.last.clone(),
        };
        let r = receipt::sign_receipt(&sk, fields);
        chain.last = r.hash.clone();
        let json = receipt::receipt_json(&r);
        chain.receipts.push(json.clone());
        Some(json)
    }

    /// Seal `cid`'s current chain into a session file. None when disabled
    /// or when the caller has no receipts yet.
    pub fn seal_for(&self, cid: &str) -> Option<SessionSeal> {
        let sk = self.sk.clone()?;
        let guard = self.inner.lock().ok()?;
        let chain = guard.get(cid)?;
        if chain.receipts.is_empty() {
            return None;
        }
        receipt::seal_session(&chain.receipts, &sk).ok()
    }

    #[cfg(test)]
    pub fn receipt_count(&self, cid: &str) -> usize {
        self.inner.lock().ok().and_then(|g| g.get(cid).map(|c| c.receipts.len())).unwrap_or(0)
    }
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

    fn parts(body: &[u8]) -> Option<(String, String)> {
        match mcpn_runtime::classify_body(body) {
            mcpn_runtime::BodyKind::Message(v) => tool_call_parts_of(&v),
            _ => None,
        }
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
        use mcpn_runtime::receipt::verify_session;
        let sk = mcpn_runtime::SigningKey::from_bytes(&[7u8; 32]);
        let ledger = ReceiptLedger::new(sk, "test-1".into());
        ledger.emit("cid", "echo", empty_hash(), empty_hash(), "allow", None);
        ledger.emit("cid", "echo", empty_hash(), empty_hash(), "deny_scope", None);
        assert_eq!(ledger.receipt_count("cid"), 2);
        let seal = ledger.seal_for("cid").expect("seal");
        let json = mcpn_runtime::receipt::seal_json(&seal);
        assert_eq!(verify_session(&json).expect("verify"), 2);
        assert!(ledger.seal_for("nobody").is_none());
        assert!(ReceiptLedger::disabled().emit("c", "t", empty_hash(), empty_hash(), "allow", None).is_none());
    }
}
