//! Signed execution receipts + session seals + manifest lockfiles.
//!
//! This is the provability layer on top of the hash-chained audit log in
//! [`crate::ops`]: every record additionally carries an Ed25519 signature
//! from the issuer key, sessions close with a Merkle root over all receipts,
//! and upstream tool sets are pinned in a signed `mcp3.lock`.
//!
//! Wire format (deliberately boring so non-Rust tools can verify it):
//!
//! * Canonical JSON: keys sorted alphabetically, separators `,`/`:` with no
//!   whitespace, UTF-8, non-ASCII emitted raw. In Rust this is
//!   `serde_json::to_string` over a `BTreeMap`; in Python it is
//!   `json.dumps(obj, sort_keys=True, separators=(",", ":"),
//!   ensure_ascii=False)`. Signed payloads avoid floats entirely
//!   (millis timestamps, decimal strings) so both sides hash identical bytes.
//! * `hash` fields are `sha256:<64 lowercase hex>` of the canonical bytes.
//! * `sig` fields are base64url-no-pad Ed25519 signatures over the raw
//!   32-byte digest (NOT over the hex string).
//! * Public keys are base64url-no-pad of the raw 32-byte Ed25519 key.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, Verifier};
use serde_json::Value;

use mcpn_auth::{SigningKey as AuthSigningKey, VerifyingKey as AuthVerifyingKey};

pub const RECEIPT_V1: &str = "execution.receipt.v1";
pub const SESSION_V1: &str = "session.mcp3r.v1";
pub const LOCK_V1: &str = "mcp3.lock.v1";

#[derive(Debug, thiserror::Error)]
pub enum ReceiptError {
    #[error("bad shape: {0}")]
    Shape(String),
    #[error("hash mismatch")]
    HashMismatch,
    #[error("bad signature")]
    BadSignature,
    #[error("chain broken at index {0}")]
    ChainBroken(usize),
    #[error("merkle root mismatch")]
    RootMismatch,
    #[error("base64: {0}")]
    Base64(#[from] base64::DecodeError),
    #[error("key: bad length")]
    BadKey,
}

pub type ReceiptResult<T> = Result<T, ReceiptError>;

/// SHA-256, lowercase hex. Same algorithm as the audit hash chain.
pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex_of(&Sha256::digest(data))
}

fn hex_of(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

fn b64u(data: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    URL_SAFE_NO_PAD.encode(data)
}

fn b64u_decode(s: &str) -> Result<Vec<u8>, ReceiptError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    Ok(URL_SAFE_NO_PAD.decode(s)?)
}

/// Canonical JSON bytes for a map of fields.
pub fn canonical(fields: &BTreeMap<String, Value>) -> Vec<u8> {
    serde_json::to_vec(fields).expect("canonical json")
}

/// Digest of canonical fields, raw 32 bytes.
pub fn digest(fields: &BTreeMap<String, Value>) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let out = Sha256::digest(canonical(fields));
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn parse_key(raw: &[u8]) -> Result<AuthVerifyingKey, ReceiptError> {
    AuthVerifyingKey::from_bytes(raw.try_into().map_err(|_| ReceiptError::BadKey)?)
        .map_err(|_| ReceiptError::BadKey)
}

fn key_from_vec(raw: Vec<u8>) -> Result<AuthVerifyingKey, ReceiptError> {
    let arr: [u8; 32] = raw.try_into().map_err(|_| ReceiptError::BadKey)?;
    AuthVerifyingKey::from_bytes(&arr).map_err(|_| ReceiptError::BadKey)
}

/// Load an Ed25519 signing key from a file. Accepted forms, tried in order:
/// raw 32-byte seed (as written by `mcpn keygen --format raw`), base64url
/// text of the seed, or PKCS8 PEM (`mcpn keygen` default). Errors are plain
/// strings so CLIs can print them without a dependency on this error type.
pub fn load_signing_key_file(path: &str) -> Result<AuthSigningKey, String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| format!("cannot read key {}: {}", path, e))?;
    let mut raw = Vec::new();
    f.read_to_end(&mut raw).map_err(|e| format!("cannot read key {}: {}", path, e))?;
    if raw.len() == 32 {
        let arr: [u8; 32] = raw.try_into().map_err(|_| "bad key".to_string())?;
        return Ok(AuthSigningKey::from_bytes(&arr));
    }
    let text = String::from_utf8(raw).map_err(|_| format!("key {} is not raw bytes, base64url, or PEM", path))?;
    let t = text.trim();
    // PKCS8 PEM: `-----BEGIN PRIVATE KEY----- ...`. Ed25519 PKCS8 DER is a
    // fixed 16-byte header followed by the 32-byte seed.
    if t.contains("PRIVATE KEY") {
        let b64: String = t.lines().filter(|l| !l.starts_with("-----")).collect();
        // PEM armor is STANDARD base64 (may contain + and /), not base64url.
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        let der = STANDARD.decode(b64.trim()).map_err(|_| format!("bad PEM base64 in {}", path))?;
        const PREFIX: [u8; 16] = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
        // 16-byte header + 32-byte seed = 48 bytes. (The header's own length
        // byte, 0x2e, counts the 46 bytes *after* the 2-byte SEQUENCE tag.)
        if der.len() == 48 && der[..16] == PREFIX {
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&der[16..]);
            return Ok(AuthSigningKey::from_bytes(&seed));
        }
        return Err(format!("key {} is not an Ed25519 PKCS8 PEM", path));
    }
    let seed = b64u_decode(t).map_err(|_| format!("key {} is not raw bytes, base64url, or PEM", path))?;
    let arr: [u8; 32] = seed.try_into().map_err(|_| format!("key {} must decode to 32 bytes", path))?;
    Ok(AuthSigningKey::from_bytes(&arr))
}

/// Fields every receipt carries (before `hash`/`sig` are attached).
#[derive(Debug, Clone, Default)]
pub struct ReceiptFields {
    pub ts_ms: u64,
    pub cid: String,
    pub act: Vec<String>,
    pub tool: String,
    pub args_hash: String,
    pub result_hash: String,
    pub decision: String,
    pub policy_version: String,
    pub cost: Option<String>,
    pub prev_hash: String,
}

impl ReceiptFields {
    fn into_map(mut self) -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("act".into(), Value::Array(self.act.drain(..).map(Value::String).collect()));
        m.insert("args_hash".into(), Value::String(self.args_hash));
        m.insert("cid".into(), Value::String(self.cid));
        if let Some(c) = self.cost {
            m.insert("cost".into(), Value::String(c));
        }
        m.insert("decision".into(), Value::String(self.decision));
        m.insert("policy_version".into(), Value::String(self.policy_version));
        m.insert("prev_hash".into(), Value::String(self.prev_hash));
        m.insert("result_hash".into(), Value::String(self.result_hash));
        m.insert("tool".into(), Value::String(self.tool));
        m.insert("ts_ms".into(), Value::Number(self.ts_ms.into()));
        m.insert("v".into(), Value::String(RECEIPT_V1.to_string()));
        m
    }
}

/// A signed receipt: canonical fields + `hash` + `sig`.
#[derive(Debug, Clone)]
pub struct Receipt {
    pub fields: BTreeMap<String, Value>,
    pub hash: String,
    pub sig: String,
}

pub fn sign_receipt(sk: &AuthSigningKey, f: ReceiptFields) -> Receipt {
    let fields = f.into_map();
    let d = digest(&fields);
    let sig = sk.sign(&d);
    Receipt {
        fields,
        hash: format!("sha256:{}", hex_of(&d)),
        sig: b64u(&sig.to_bytes()),
    }
}

pub fn receipt_json(r: &Receipt) -> Value {
    let mut m = r.fields.clone();
    m.insert("hash".into(), Value::String(r.hash.clone()));
    m.insert("sig".into(), Value::String(r.sig.clone()));
    Value::Object(m.into_iter().collect())
}

/// Verify a receipt object: shape, hash, signature. Returns the field map.
pub fn verify_receipt(v: &Value, vk: &AuthVerifyingKey) -> ReceiptResult<BTreeMap<String, Value>> {
    let obj = v.as_object().ok_or_else(|| ReceiptError::Shape("not an object".into()))?;
    let mut fields: BTreeMap<String, Value> = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let hash = fields.remove("hash").and_then(|x| x.as_str().map(|s| s.to_string()));
    let sig = fields.remove("sig").and_then(|x| x.as_str().map(|s| s.to_string()));
    let (hash, sig) = match (hash, sig) {
        (Some(h), Some(s)) => (h, s),
        _ => return Err(ReceiptError::Shape("missing hash/sig".into())),
    };
    if fields.get("v").and_then(|x| x.as_str()) != Some(RECEIPT_V1) {
        return Err(ReceiptError::Shape("bad v".into()));
    }
    let d = digest(&fields);
    if hash != format!("sha256:{}", hex_of(&d)) {
        return Err(ReceiptError::HashMismatch);
    }
    let sig_bytes = b64u_decode(&sig)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ReceiptError::BadSignature)?;
    let vk2 = parse_key(vk.as_bytes())?;
    vk2.verify(&d, &Signature::from_bytes(&sig_arr)).map_err(|_| ReceiptError::BadSignature)?;
    Ok(fields)
}

/// Merkle root over receipt-hash digests (hex `sha256:…` strings).
pub fn merkle_root(hashes: &[String]) -> Result<String, ReceiptError> {
    if hashes.is_empty() {
        return Err(ReceiptError::Shape("no receipts".into()));
    }
    let mut level: Vec<[u8; 32]> = hashes
        .iter()
        .map(|h| {
            h.strip_prefix("sha256:")
                .and_then(|x| unhex(x))
                .ok_or(ReceiptError::Shape("bad leaf hash".into()))
        })
        .collect::<Result<_, _>>()?;
    use sha2::{Digest, Sha256};
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let l = level[i];
            let r = level.get(i + 1).copied().unwrap_or(l);
            let mut h = Sha256::new();
            h.update(l);
            h.update(r);
            let out = h.finalize();
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&out);
            next.push(arr);
            i += 2;
        }
        level = next;
    }
    Ok(format!("sha256:{}", hex_of(&level[0])))
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut arr = [0u8; 32];
    for (i, c) in arr.iter_mut().enumerate() {
        *c = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(arr)
}

/// A sealed session: receipts + Merkle root + issuer key + seal signature.
#[derive(Debug, Clone)]
pub struct SessionSeal {
    pub receipts: Vec<Value>,
    pub merkle_root: String,
    pub issuer_pub_b64u: String,
    pub sig: String,
}

pub fn seal_session(receipts: &[Value], sk: &AuthSigningKey) -> ReceiptResult<SessionSeal> {
    let hashes: Vec<String> = receipts
        .iter()
        .map(|r| {
            r.get("hash").and_then(|x| x.as_str().map(|s| s.to_string())).ok_or_else(|| {
                ReceiptError::Shape("receipt without hash".into())
            })
        })
        .collect::<Result<_, _>>()?;
    let root = merkle_root(&hashes)?;
    let vk = sk.verifying_key();
    let issuer_pub_b64u = b64u(vk.as_bytes());
    let mut m = BTreeMap::new();
    m.insert("issuer_pub".into(), Value::String(issuer_pub_b64u.clone()));
    m.insert("merkle_root".into(), Value::String(root.clone()));
    m.insert(
        "receipts".into(),
        Value::Array(receipts.to_vec()),
    );
    m.insert("v".into(), Value::String(SESSION_V1.to_string()));
    let d = digest(&m);
    Ok(SessionSeal {
        receipts: receipts.to_vec(),
        merkle_root: root,
        issuer_pub_b64u,
        sig: b64u(&sk.sign(&d).to_bytes()),
    })
}

pub fn seal_json(s: &SessionSeal) -> Value {
    let mut m = BTreeMap::new();
    m.insert("issuer_pub".into(), Value::String(s.issuer_pub_b64u.clone()));
    m.insert("merkle_root".into(), Value::String(s.merkle_root.clone()));
    m.insert("receipts".into(), Value::Array(s.receipts.clone()));
    m.insert("sig".into(), Value::String(s.sig.clone()));
    m.insert("v".into(), Value::String(SESSION_V1.to_string()));
    Value::Object(m.into_iter().collect())
}

/// Full offline verification: every receipt (hash + sig + chain), the root,
/// and the seal signature. Returns the receipt count.
pub fn verify_session(seal: &Value) -> ReceiptResult<usize> {
    let obj = seal.as_object().ok_or_else(|| ReceiptError::Shape("not an object".into()))?;
    if obj.get("v").and_then(|x| x.as_str()) != Some(SESSION_V1) {
        return Err(ReceiptError::Shape("bad v".into()));
    }
    let issuer_pub = obj
        .get("issuer_pub")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ReceiptError::Shape("missing issuer_pub".into()))?;
    let vk = key_from_vec(b64u_decode(issuer_pub)?)?;
    let receipts = obj
        .get("receipts")
        .and_then(|x| x.as_array())
        .ok_or_else(|| ReceiptError::Shape("missing receipts".into()))?;
    let mut prev = "GENESIS".to_string();
    let mut hashes = Vec::with_capacity(receipts.len());
    for (i, r) in receipts.iter().enumerate() {
        let fields = verify_receipt(r, &vk)?;
        let got_prev = fields
            .get("prev_hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| ReceiptError::Shape("missing prev_hash".into()))?;
        // The first receipt starts the chain: `GENESIS`, or `GENESIS:epoch-N`
        // when an in-memory ledger rolled over (see the proxy's ledger). Every
        // later receipt must chain from the one before it. Before this accepted
        // the epoch marker, a sealed session that had ever rolled over could
        // never verify.
        let starts_chain = i == 0 && (got_prev == "GENESIS" || got_prev.starts_with("GENESIS:epoch-"));
        if got_prev != prev && !starts_chain {
            return Err(ReceiptError::ChainBroken(i));
        }
        let h = r
            .get("hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| ReceiptError::Shape("missing hash".into()))?;
        prev = h.to_string();
        hashes.push(prev.clone());
    }
    let root = merkle_root(&hashes)?;
    let want_root = obj
        .get("merkle_root")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ReceiptError::Shape("missing merkle_root".into()))?;
    if root != want_root {
        return Err(ReceiptError::RootMismatch);
    }
    // Seal signature covers canonical {issuer_pub, merkle_root, receipts, v}.
    let mut m: BTreeMap<String, Value> = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let sig = m.remove("sig").and_then(|x| x.as_str().map(|s| s.to_string()));
    let sig = sig.ok_or_else(|| ReceiptError::Shape("missing sig".into()))?;
    let d = digest(&m);
    let sig_bytes = b64u_decode(&sig)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ReceiptError::BadSignature)?;
    let vk2 = parse_key(vk.as_bytes())?;
    vk2.verify(&d, &Signature::from_bytes(&sig_arr)).map_err(|_| ReceiptError::BadSignature)?;
    Ok(receipts.len())
}

/// Result of [`verify_receipt_chain`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiptChainSummary {
    pub receipts: usize,
    /// `prev_hash` of the first receipt (`GENESIS` for a chain verified from its start).
    pub first_prev: Option<String>,
    /// `hash` of the last receipt: the `expect_prev` for the next file.
    pub head: Option<String>,
    /// Merkle root over every receipt hash, as a seal would carry it.
    pub merkle_root: Option<String>,
}

/// Verify a persisted receipt chain: one receipt JSON object per line, as a
/// durable ledger writes them. Each receipt must verify (hash and signature
/// under `vk`) and chain from the one before it. When `expect_prev` is given
/// the first receipt must chain from it (`Some("GENESIS")` demands a chain
/// verified from its very start); otherwise its `prev_hash` is accepted and
/// reported. Errors name the offending line.
pub fn verify_receipt_chain(
    text: &str,
    vk: &AuthVerifyingKey,
    expect_prev: Option<&str>,
) -> Result<ReceiptChainSummary, String> {
    let mut prev: Option<String> = expect_prev.map(|s| s.to_string());
    let mut first_prev = None;
    let mut hashes: Vec<String> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let n = i + 1;
        let v: Value = serde_json::from_str(line).map_err(|e| format!("line {}: not JSON: {}", n, e))?;
        let fields = verify_receipt(&v, vk).map_err(|e| format!("line {}: {}", n, e))?;
        let got_prev = fields
            .get("prev_hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("line {}: missing prev_hash", n))?
            .to_string();
        if let Some(expected) = &prev {
            if &got_prev != expected {
                return Err(format!(
                    "line {}: chain broken (prev_hash {} does not match previous hash {})",
                    n, got_prev, expected
                ));
            }
        }
        if first_prev.is_none() {
            first_prev = Some(got_prev);
        }
        let hash = v
            .get("hash")
            .and_then(|x| x.as_str())
            .ok_or_else(|| format!("line {}: missing hash", n))?
            .to_string();
        prev = Some(hash.clone());
        hashes.push(hash);
    }
    let merkle_root = if hashes.is_empty() {
        None
    } else {
        Some(merkle_root(&hashes).map_err(|e| e.to_string())?)
    };
    Ok(ReceiptChainSummary { receipts: hashes.len(), first_prev, head: prev, merkle_root })
}

/// One pinned tool entry.
#[derive(Debug, Clone)]
pub struct PinnedTool {
    pub name: String,
    pub description_sha256: String,
    pub input_schema_sha256: String,
}

pub fn tool_entry(name: &str, description: &str, input_schema: &Value) -> PinnedTool {
    PinnedTool {
        name: name.to_string(),
        description_sha256: format!("sha256:{}", sha256_hex(description.as_bytes())),
        input_schema_sha256: format!("sha256:{}", sha256_hex(&canonical_schema(input_schema))),
    }
}

/// Canonical bytes for ANY JSON value: keys sorted recursively, compact
/// separators, UTF-8. This is the byte rule third-party verifiers implement.
/// Floats MUST NOT appear in signed content (use integer millis and decimal
/// strings); integers and strings round-trip identically in Rust/Python/TS.
pub fn canonical_bytes(v: &Value) -> Vec<u8> {
    serde_json::to_vec(&sort_value(v)).expect("canonical json")
}

fn canonical_schema(v: &Value) -> Vec<u8> {
    // Schemas are already key-sorted by construction in rmcp/schemars output;
    // re-sort so locks are stable regardless of upstream key order.
    canonical_bytes(v)
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), sort_value(x))).collect()),
        Value::Array(a) => Value::Array(a.iter().map(sort_value).collect()),
        _ => v.clone(),
    }
}

/// Build a signed lockfile body (without `sig`).
pub fn lock_body(server_name: &str, server_fingerprint: &str, tools: &[PinnedTool], generated_at_ms: u64) -> BTreeMap<String, Value> {
    let mut m = BTreeMap::new();
    let mut s = BTreeMap::new();
    s.insert("fingerprint".into(), Value::String(server_fingerprint.to_string()));
    s.insert("name".into(), Value::String(server_name.to_string()));
    m.insert("generated_at_ms".into(), Value::Number(generated_at_ms.into()));
    m.insert(
        "server".into(),
        Value::Object(s.into_iter().collect()),
    );
    m.insert(
        "tools".into(),
        Value::Array(
            tools
                .iter()
                .map(|t| {
                    let mut e = BTreeMap::new();
                    e.insert("description_sha256".into(), Value::String(t.description_sha256.clone()));
                    e.insert("input_schema_sha256".into(), Value::String(t.input_schema_sha256.clone()));
                    e.insert("name".into(), Value::String(t.name.clone()));
                    Value::Object(e.into_iter().collect())
                })
                .collect(),
        ),
    );
    m.insert("v".into(), Value::String(LOCK_V1.to_string()));
    m
}

pub fn sign_lock(body: &BTreeMap<String, Value>, sk: &AuthSigningKey) -> (Value, String) {
    let d = digest(body);
    let sig = b64u(&sk.sign(&d).to_bytes());
    let mut m = body.clone();
    m.insert("issuer_pub".into(), Value::String(b64u(sk.verifying_key().as_bytes())));
    m.insert("sig".into(), Value::String(sig.clone()));
    (Value::Object(m.into_iter().collect()), sig)
}

pub fn verify_lock(lock: &Value) -> ReceiptResult<BTreeMap<String, Value>> {
    let obj = lock.as_object().ok_or_else(|| ReceiptError::Shape("not an object".into()))?;
    let mut body: BTreeMap<String, Value> = obj.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let sig = body.remove("sig").and_then(|x| x.as_str().map(|s| s.to_string()));
    let issuer_pub = body
        .remove("issuer_pub")
        .and_then(|x| x.as_str().map(|s| s.to_string()));
    let (sig, issuer_pub) = match (sig, issuer_pub) {
        (Some(s), Some(k)) => (s, k),
        _ => return Err(ReceiptError::Shape("missing sig/issuer_pub".into())),
    };
    if body.get("v").and_then(|x| x.as_str()) != Some(LOCK_V1) {
        return Err(ReceiptError::Shape("bad v".into()));
    }
    let d = digest(&body);
    let sig_bytes = b64u_decode(&sig)?;
    let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|_| ReceiptError::BadSignature)?;
    let vk = key_from_vec(b64u_decode(&issuer_pub)?)?;
    let vk2 = parse_key(vk.as_bytes())?;
    vk2.verify(&d, &Signature::from_bytes(&sig_arr)).map_err(|_| ReceiptError::BadSignature)?;
    Ok(body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Drift {
    Added(String),
    Removed(String),
    Changed(String),
}

/// Diff live tools against a verified lock body. Empty = no drift.
pub fn diff_lock(tools: &[Value], live: &[PinnedTool]) -> Vec<Drift> {
    use std::collections::HashMap;
    let pinned: HashMap<&str, &Value> = tools
        .iter()
        .filter_map(|t| {
            let o = t.as_object()?;
            Some((o.get("name")?.as_str()?, t))
        })
        .collect();
    let mut out = Vec::new();
    for l in live {
        match pinned.get(l.name.as_str()) {
            None => out.push(Drift::Added(l.name.clone())),
            Some(p) => {
                let o = p.as_object().unwrap();
                let same_desc = o.get("description_sha256").and_then(|x| x.as_str()) == Some(l.description_sha256.as_str());
                let same_schema = o.get("input_schema_sha256").and_then(|x| x.as_str()) == Some(l.input_schema_sha256.as_str());
                if !same_desc || !same_schema {
                    out.push(Drift::Changed(l.name.clone()));
                }
            }
        }
    }
    for name in pinned.keys() {
        if !live.iter().any(|l| &l.name == name) {
            out.push(Drift::Removed(name.to_string()));
        }
    }
    out.sort_by(|a, b| format!("{:?}", a).cmp(&format!("{:?}", b)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixed test seed so fixtures are reproducible. NEVER use in production.
    const TEST_SEED: [u8; 32] = *b"mcp3-receipt-test-seed-000000001";

    fn test_key() -> AuthSigningKey {
        AuthSigningKey::from_bytes(&TEST_SEED)
    }

    fn sample_fields(prev: &str) -> ReceiptFields {
        ReceiptFields {
            ts_ms: 1_791_234_567_890,
            cid: "cli-demo".into(),
            act: vec!["user:alice".into(), "agent:planner".into()],
            tool: "search".into(),
            args_hash: format!("sha256:{}", "aa".repeat(32)),
            result_hash: format!("sha256:{}", "bb".repeat(32)),
            decision: "allow".into(),
            policy_version: "2026-11-14.1".into(),
            cost: Some("0.01".into()),
            prev_hash: prev.into(),
        }
    }

    #[test]
    fn roundtrip_two_receipts_chain() {
        let sk = test_key();
        let vk = sk.verifying_key();
        let r1 = sign_receipt(&sk, sample_fields("GENESIS"));
        let h1 = r1.hash.clone();
        let v1 = verify_receipt(&receipt_json(&r1), &vk).expect("r1 verifies");
        assert_eq!(v1.get("tool").and_then(|x| x.as_str()), Some("search"));
        let r2 = sign_receipt(&sk, sample_fields(&h1));
        verify_receipt(&receipt_json(&r2), &vk).expect("r2 verifies");
        let seal = seal_session(&[receipt_json(&r1), receipt_json(&r2)], &sk).expect("seal");
        assert_eq!(verify_session(&seal_json(&seal)).expect("session verifies"), 2);
    }

    #[test]
    fn tamper_reorder_missing_sig_fail() {
        let sk = test_key();
        let vk = sk.verifying_key();
        let r1 = sign_receipt(&sk, sample_fields("GENESIS"));
        let r2 = sign_receipt(&sk, sample_fields(&r1.hash));
        // Tampered decision.
        let mut bad = receipt_json(&r1);
        bad["decision"] = Value::String("deny_scope".into());
        assert!(verify_receipt(&bad, &vk).is_err());
        // Reordered chain.
        let seal = seal_session(&[receipt_json(&r2), receipt_json(&r1)], &sk).expect("seal");
        assert!(matches!(verify_session(&seal_json(&seal)), Err(ReceiptError::ChainBroken(0))));
        // Missing signature.
        let mut nosig = receipt_json(&r1);
        nosig.as_object_mut().unwrap().remove("sig");
        assert!(verify_receipt(&nosig, &vk).is_err());
    }

    #[test]
    fn wrong_key_fails() {
        let sk = test_key();
        let other = AuthSigningKey::from_bytes(b"mcp3-receipt-test-seed-000000002");
        let r1 = sign_receipt(&sk, sample_fields("GENESIS"));
        assert!(verify_receipt(&receipt_json(&r1), &other.verifying_key()).is_err());
    }

    #[test]
    fn lock_sign_verify_and_drift() {
        let sk = test_key();
        let schema: Value = serde_json::json!({"type": "object", "properties": {"q": {"type": "string"}}});
        let tools = vec![tool_entry("search", "Search the web", &schema)];
        let body = lock_body("tavily-prod", "sha256:abc123", &tools, 1_791_234_567_890);
        let (lock, _) = sign_lock(&body, &sk);
        let vbody = verify_lock(&lock).expect("lock verifies");
        let arr = vbody.get("tools").and_then(|x| x.as_array()).unwrap().clone();
        assert!(diff_lock(&arr, &tools).is_empty());
        // Drifted description.
        let drifted = vec![tool_entry("search", "Search the web (updated)", &schema)];
        assert_eq!(diff_lock(&arr, &drifted), vec![Drift::Changed("search".into())]);
        // Added + removed.
        let added = vec![
            tool_entry("search", "Search the web", &schema),
            tool_entry("scrape", "Scrape a page", &schema),
        ];
        assert!(diff_lock(&arr, &added).contains(&Drift::Added("scrape".into())));
        assert_eq!(diff_lock(&arr, &[]), vec![Drift::Removed("search".into())]);
        // Tampered lock fails.
        let mut bad = lock.clone();
        bad["server"]["name"] = Value::String("evil".into());
        assert!(verify_lock(&bad).is_err());
    }

    /// Golden vector: the exact canonical bytes, hash, and signature for a
    /// fixed receipt. This is the interop contract — any implementation
    /// (Rust, Python, TS) that produces these bytes from these fields is
    /// byte-compatible with MCP3 receipts. If this test breaks, the wire
    /// format changed: update the spec, not just the constants.
    const GOLDEN_SEED: [u8; 32] = *b"mcp3-golden-vector-seed-00000001";
    const GOLDEN_BYTES: &str = r#"{"act":["user:alice"],"args_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","cid":"golden","decision":"allow","policy_version":"1","prev_hash":"GENESIS","result_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","tool":"search","ts_ms":1700000000000,"v":"execution.receipt.v1"}"#;
    const GOLDEN_HASH: &str = "sha256:4340dc7c4bb4d41e149c99ce3d1c8cc2f399207fa9b8e4c1382e25a345cc7be8";
    const GOLDEN_SIG: &str = "bUNBvsNCBI6xo_Y9mdbSbzNiDR6prnrxT6squDDMf_OTNOyD2oJn2NG1tQH5uh-uTkUM0sBoNMeWfNZlJ1XFCQ";

    fn golden_fields() -> ReceiptFields {
        ReceiptFields {
            ts_ms: 1_700_000_000_000,
            cid: "golden".into(),
            act: vec!["user:alice".into()],
            tool: "search".into(),
            args_hash: format!("sha256:{}", sha256_hex(b"{}")),
            result_hash: format!("sha256:{}", sha256_hex(b"{}")),
            decision: "allow".into(),
            policy_version: "1".into(),
            cost: None,
            prev_hash: "GENESIS".into(),
        }
    }

    #[test]
    fn golden_vector_pinned_bytes() {
        let sk = AuthSigningKey::from_bytes(&GOLDEN_SEED);
        let r = sign_receipt(&sk, golden_fields());
        let j = receipt_json(&r);
        let mut m: BTreeMap<String, Value> = j
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        m.remove("hash");
        m.remove("sig");
        assert_eq!(String::from_utf8(canonical(&m)).unwrap(), GOLDEN_BYTES);
        assert_eq!(r.hash, GOLDEN_HASH);
        assert_eq!(r.sig, GOLDEN_SIG);
        // And it verifies.
        let vk = sk.verifying_key();
        verify_receipt(&j, &vk).expect("golden verifies");
    }

    /// Export a stable interop fixture for the Python verifier
    /// (verify_mcp3.py). Writes only when MCP3_FIXTURE_OUT is set.
    #[test]
    fn export_interop_fixture() {
        let sk = test_key();
        let r1 = sign_receipt(&sk, sample_fields("GENESIS"));
        let h1 = r1.hash.clone();
        let r2 = sign_receipt(&sk, sample_fields(&h1));
        let seal = seal_session(&[receipt_json(&r1), receipt_json(&r2)], &sk).expect("seal");
        let schema: Value = serde_json::json!({"type": "object"});
        let tools = vec![tool_entry("echo", "Echo back the input message", &schema)];
        let body = lock_body("fixture-server", "sha256:fixture", &tools, 1_791_234_567_890);
        let (lock, _) = sign_lock(&body, &sk);
        if let Ok(dir) = std::env::var("MCP3_FIXTURE_OUT") {
            std::fs::create_dir_all(&dir).expect("fixture dir");
            std::fs::write(format!("{}/session-test.mcp3r", dir), seal_json(&seal).to_string())
                .expect("write session");
            std::fs::write(format!("{}/session-test.lock", dir), lock.to_string()).expect("write lock");
            std::fs::write(format!("{}/session-test.pub", dir), b64u(sk.verifying_key().as_bytes()))
                .expect("write pub");
        }
        // Fixture must always self-verify, export or not.
        assert_eq!(verify_session(&seal_json(&seal)).expect("self"), 2);
    }
}
