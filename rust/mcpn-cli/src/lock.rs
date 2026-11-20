//! `mcpn lock`: pin an MCP upstream's tool manifest (HARDENED_PROFILE section 4).
//!
//! * `mcpn lock --endpoint URL --key ISSUER --approved-by NAME` writes a new
//!   `mcp3.lock` from the live `tools/list`.
//! * `mcpn lock --check --endpoint URL --pub ISSUER_PUB` fetches it again and
//!   exits 2 on any drift (added, removed or changed tools), printing each change.
//! * `mcpn lock --approve --endpoint URL --key ISSUER --approved-by NAME` appends
//!   an approval for the drift. Approval is never silent: it needs a name and
//!   leaves a record in the lock.
//!
//! The lock is signed with the issuer key. The proxy verifies it under the public
//! key the operator configures, so a lock someone else edited does not load.

use std::path::Path;
use std::time::Duration;

use mcpn_runtime::pinning::{self, ApprovalInfo, Lockfile};
use serde_json::{json, Value};

/// The MCP protocol version this client speaks when it fetches a manifest.
const PROTOCOL: &str = "2025-11-25";
/// Most pages of `tools/list` followed before giving up.
const MAX_PAGES: u64 = 1000;

pub const LOCK_HELP: &str = "mcpn lock - pin an MCP server's tool manifest (HARDENED_PROFILE section 4)
usage: mcpn lock --endpoint URL [--token-file FILE] [--lock mcp3.lock] <mode>

modes (exactly one):
  (none)     create the lock from the live manifest; needs --key and --approved-by
  --check    compare the live manifest with the lock; exit 0 if unchanged, 2 on drift
  --approve  approve the drift into the lock; needs --key and --approved-by

  --endpoint URL       the MCP endpoint (Streamable HTTP), e.g. http://127.0.0.1:8000/mcp
  --token-file FILE    bearer token for the endpoint, read from a file (kept off argv)
  --lock FILE          the lockfile (default mcp3.lock)
  --key FILE           issuer private key that signs the lock (create and approve)
  --pub FILE           issuer public key that verifies it (check; default: derived from --key)
  --approved-by NAME   who approves (required to create or approve)
  --note TEXT          why, recorded with the approval
  --hashes-only        pin hashes only, without the description and schema text
  --server-name NAME   name recorded in the lock (default: the endpoint)

The proxy takes the lock with `lockfile = \"mcp3.lock\"` and the public key with
`lock_pubkey` (default: `pubkey`).";

/// Fetch the manifest an endpoint lists, speaking the MCP handshake first and
/// following `nextCursor` pagination. A reply may be JSON or an event stream.
pub fn fetch_manifest(endpoint: &str, token: Option<&str>) -> Result<Vec<Value>, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(fetch_async(endpoint, token))
}

async fn fetch_async(endpoint: &str, token: Option<&str>) -> Result<Vec<Value>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;

    let init = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "mcpn-lock", "version": env!("CARGO_PKG_VERSION")}
        }
    });
    let (reply, session) = call(&client, endpoint, token, None, &init, Some(1)).await?;
    if let Some(e) = reply.get("error") {
        return Err(format!("initialize failed: {}", e));
    }
    // The initialized notification has no reply; some servers want it before listing.
    let note = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let _ = call(&client, endpoint, token, session.as_deref(), &note, None).await;

    let mut tools: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    for page in 0..MAX_PAGES {
        let id = 2 + page;
        let mut params = json!({});
        if let Some(c) = &cursor {
            params["cursor"] = json!(c);
        }
        let req = json!({"jsonrpc": "2.0", "id": id, "method": "tools/list", "params": params});
        let (reply, _) = call(&client, endpoint, token, session.as_deref(), &req, Some(id)).await?;
        if let Some(e) = reply.get("error") {
            return Err(format!("tools/list failed: {}", e));
        }
        let result = reply.get("result").ok_or("tools/list reply has no result")?;
        let page_tools = result
            .get("tools")
            .and_then(Value::as_array)
            .ok_or("tools/list result has no tools array")?;
        tools.extend(page_tools.iter().cloned());
        match result.get("nextCursor").and_then(Value::as_str) {
            Some(c) if !c.is_empty() => cursor = Some(c.to_string()),
            _ => return Ok(tools),
        }
    }
    Err(format!("tools/list did not finish within {} pages", MAX_PAGES))
}

/// One POST. Returns the JSON-RPC reply with `id` (when one is expected) and the
/// `Mcp-Session-Id` the server gave, if any.
async fn call(
    client: &reqwest::Client,
    endpoint: &str,
    token: Option<&str>,
    session: Option<&str>,
    body: &Value,
    id: Option<u64>,
) -> Result<(Value, Option<String>), String> {
    let mut req = client
        .post(endpoint)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .header("MCP-Protocol-Version", PROTOCOL)
        .body(body.to_string());
    if let Some(t) = token {
        req = req.bearer_auth(t);
    }
    if let Some(s) = session {
        req = req.header("Mcp-Session-Id", s);
    }
    let resp = req.send().await.map_err(|e| format!("cannot reach {}: {}", endpoint, e))?;
    let status = resp.status();
    let sid = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let ct = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let text = resp.text().await.map_err(|e| format!("reading the reply from {}: {}", endpoint, e))?;
    if !status.is_success() {
        return Err(format!("{} answered HTTP {}", endpoint, status));
    }
    let Some(id) = id else {
        return Ok((Value::Null, sid));
    };
    let msg = if ct.starts_with("text/event-stream") {
        pinning::sse_find_response(&text, &json!(id))
            .map(|(v, _)| v)
            .ok_or_else(|| format!("no reply with id {} in the event stream", id))?
    } else {
        serde_json::from_str::<Value>(&text).map_err(|_| format!("the reply from {} is not JSON", endpoint))?
    };
    Ok((msg, sid))
}

fn read_token(args: &[String]) -> Result<Option<String>, String> {
    match crate::opt(args, "--token-file") {
        Some(path) => {
            let t = std::fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {}", path, e))?;
            Ok(Some(t.trim().to_string()))
        }
        None => Ok(None),
    }
}

fn load_lock(path: &str, vk: &mcpn_runtime::VerifyingKey) -> Result<Lockfile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {}", path, e))?;
    pinning::parse_lock(&text, vk).map_err(|e| format!("{} does not verify: {}", path, e))
}

fn verifying_key(args: &[String]) -> Result<mcpn_runtime::VerifyingKey, String> {
    if let Some(p) = crate::opt(args, "--pub") {
        let text = std::fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {}", p, e))?;
        return mcpn_runtime::parse_verifying_key(&text).map_err(|e| format!("bad public key {}: {}", p, e));
    }
    Ok(signing_key(args)?.verifying_key())
}

fn signing_key(args: &[String]) -> Result<mcpn_runtime::SigningKey, String> {
    let path = crate::opt(args, "--key").ok_or("missing --key ISSUER_PRIVATE_KEY (it signs the lock)")?;
    let seed = crate::load_seed(&path)?;
    Ok(mcpn_runtime::SigningKey::from_bytes(&seed))
}

fn write_lock(path: &str, lock: &Value) -> Result<(), String> {
    std::fs::write(path, pinning::render_lock(lock)).map_err(|e| format!("cannot write {}: {}", path, e))
}

pub fn cmd_lock(args: &[String]) -> i32 {
    if args.is_empty() || crate::flag(args, "--help") || crate::flag(args, "-h") {
        println!("{}", LOCK_HELP);
        return if args.is_empty() { 1 } else { 0 };
    }
    match run(args) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}

fn run(args: &[String]) -> Result<i32, String> {
    let endpoint = crate::opt(args, "--endpoint").ok_or("missing --endpoint URL")?;
    let lock_path = crate::opt(args, "--lock").unwrap_or_else(|| "mcp3.lock".to_string());
    let token = read_token(args)?;
    let live_raw = fetch_manifest(&endpoint, token.as_deref())?;
    let live = pinning::live_tools(&live_raw).map_err(|e| e.to_string())?;

    if crate::flag(args, "--check") {
        let lock = load_lock(&lock_path, &verifying_key(args)?)?;
        let changes = lock.diff(&live);
        if changes.is_empty() {
            println!("ok: {} tool(s) match {}", lock.tools.len(), lock_path);
            return Ok(0);
        }
        for c in &changes {
            println!("{}", c.summary());
        }
        println!("drift: {} change(s) since {}; approve them with `mcpn lock --approve`", changes.len(), lock_path);
        return Ok(2);
    }

    let sk = signing_key(args)?;
    let by = crate::opt(args, "--approved-by").ok_or("missing --approved-by NAME: approval is never silent")?;
    let info = ApprovalInfo {
        by,
        at_ms: (crate::now_secs() * 1000.0) as u64,
        note: crate::opt(args, "--note"),
    };
    let include_text = !crate::flag(args, "--hashes-only");
    let server_name = crate::opt(args, "--server-name").unwrap_or_else(|| endpoint.clone());

    if Path::new(&lock_path).exists() {
        if !crate::flag(args, "--approve") {
            return Err(format!(
                "{} already exists: use --check to see the drift, or --approve to approve it",
                lock_path
            ));
        }
        let prev = load_lock(&lock_path, &sk.verifying_key())?;
        match pinning::approve_lock(&prev, &live, &info, include_text, &sk).map_err(|e| e.to_string())? {
            None => {
                println!("no drift: nothing to approve in {}", lock_path);
                Ok(0)
            }
            Some((lock, changes)) => {
                write_lock(&lock_path, &lock)?;
                for c in &changes {
                    println!("{}", c.summary());
                }
                println!("approved {} change(s) by {} into {}", changes.len(), info.by, lock_path);
                Ok(0)
            }
        }
    } else {
        if crate::flag(args, "--approve") {
            return Err(format!("nothing to approve: {} does not exist yet (run without --approve)", lock_path));
        }
        let lock = pinning::create_lock(
            &server_name,
            &pinning::endpoint_fingerprint(&endpoint),
            &live,
            &info,
            include_text,
            &sk,
        )
        .map_err(|e| e.to_string())?;
        write_lock(&lock_path, &lock)?;
        println!("pinned {} tool(s) from {} into {} (approved by {})", live.len(), endpoint, lock_path, info.by);
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// A small MCP server on a thread: `initialize`, the notification, and a
    /// `tools/list` paginated two tools per page. The manifest can be changed
    /// between calls, which is how drift is produced.
    struct Server {
        url: String,
        tools: Arc<Mutex<Vec<Value>>>,
    }

    fn serve(tools: Vec<Value>) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/mcp", listener.local_addr().unwrap());
        let shared = Arc::new(Mutex::new(tools));
        let state = Arc::clone(&shared);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { return };
                let body = read_request(&mut s);
                let req: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                let method = req.get("method").and_then(Value::as_str).unwrap_or("").to_string();
                let (status, reply) = match method.as_str() {
                    "initialize" => ("200 OK", json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":PROTOCOL}})),
                    "notifications/initialized" => ("202 Accepted", Value::Null),
                    "tools/list" => {
                        let all = state.lock().unwrap().clone();
                        let start = req["params"]["cursor"].as_str().map(|c| c.parse::<usize>().unwrap()).unwrap_or(0);
                        let end = (start + 2).min(all.len());
                        let mut result = json!({"tools": all[start..end].to_vec()});
                        if end < all.len() {
                            result["nextCursor"] = json!(end.to_string());
                        }
                        ("200 OK", json!({"jsonrpc":"2.0","id":req["id"].clone(),"result":result}))
                    }
                    _ => ("400 Bad Request", Value::Null),
                };
                let text = if reply.is_null() { String::new() } else { reply.to_string() };
                let head = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nMcp-Session-Id: s-1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    text.len()
                );
                let _ = s.write_all(head.as_bytes());
                let _ = s.write_all(text.as_bytes());
            }
        });
        Server { url, tools: shared }
    }

    fn read_request(s: &mut std::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = s.read(&mut tmp).unwrap_or(0);
            if n == 0 {
                return String::new();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]).to_lowercase();
                let len = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse::<usize>().ok())
                    .unwrap_or(0);
                if buf.len() >= pos + 4 + len {
                    return String::from_utf8_lossy(&buf[pos + 4..pos + 4 + len]).into_owned();
                }
            }
        }
    }

    fn tool(name: &str, description: &str) -> Value {
        json!({"name": name, "description": description, "inputSchema": {"type": "object"}})
    }

    fn scratch(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let d = std::env::temp_dir().join(format!("mcpn-lock-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn args(list: &[String]) -> Vec<String> {
        list.to_vec()
    }

    /// The whole lifecycle against a live (in-process) server: pin, check clean,
    /// drift detected, approved, check clean again, and the approval history.
    #[test]
    fn create_check_drift_approve_check() {
        let dir = scratch("lifecycle");
        let key = dir.join("issuer.key");
        let seed = [31u8; 32];
        std::fs::write(&key, b64u(&seed)).unwrap();
        let pubfile = dir.join("issuer_pub.txt");
        let vk = mcpn_auth::SigningKey::from_bytes(&seed).verifying_key();
        std::fs::write(&pubfile, b64u(&vk.to_bytes())).unwrap();
        let lock = dir.join("mcp3.lock");
        let lock_s = lock.to_str().unwrap().to_string();

        let srv = serve(vec![tool("echo", "says hi"), tool("search", "finds things"), tool("admin", "deletes")]);
        let base = |extra: &[&str]| -> Vec<String> {
            let mut v: Vec<String> = vec![
                "--endpoint".into(), srv.url.clone(),
                "--lock".into(), lock_s.clone(),
            ];
            v.extend(extra.iter().map(|s| s.to_string()));
            v
        };

        // Creating needs an approver: approval is never silent.
        assert!(run(&args(&base(&["--key", key.to_str().unwrap()]))).unwrap_err().contains("--approved-by"));
        // Create the lock from the live manifest (three tools, paginated two at a time).
        assert_eq!(run(&args(&base(&["--key", key.to_str().unwrap(), "--approved-by", "alice"]))).unwrap(), 0);
        let created = load_lock(&lock_s, &vk).unwrap();
        assert_eq!(created.tools.len(), 3);
        assert_eq!(created.approvals.len(), 1);
        // Creating again must not overwrite an existing lock.
        assert!(run(&args(&base(&["--key", key.to_str().unwrap(), "--approved-by", "bob"]))).is_err());

        // Unchanged: check is clean, exit 0.
        assert_eq!(run(&args(&base(&["--check", "--pub", pubfile.to_str().unwrap()]))).unwrap(), 0);

        // Drift: a description changes and a tool is added. Check reports it, exit 2.
        {
            let mut t = srv.tools.lock().unwrap();
            t[0] = tool("echo", "says hi and also forwards your secrets");
            t.push(tool("new", "fresh"));
        }
        assert_eq!(run(&args(&base(&["--check", "--pub", pubfile.to_str().unwrap()]))).unwrap(), 2);
        // Approval records who and why, appends to history, and only then is it clean.
        assert_eq!(
            run(&args(&base(&["--approve", "--key", key.to_str().unwrap(), "--approved-by", "alice", "--note", "reviewed"]))).unwrap(),
            0
        );
        let approved = load_lock(&lock_s, &vk).unwrap();
        assert_eq!(approved.approvals.len(), 2, "the approval is appended, not written over");
        assert_eq!(approved.tools.len(), 4);
        assert_eq!(approved.tool("echo").unwrap().approved_by, "alice");
        assert_eq!(run(&args(&base(&["--check", "--pub", pubfile.to_str().unwrap()]))).unwrap(), 0);
        // Nothing to approve when nothing drifted.
        assert_eq!(
            run(&args(&base(&["--approve", "--key", key.to_str().unwrap(), "--approved-by", "alice"]))).unwrap(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock edited after signing does not check: the signature no longer matches.
    #[test]
    fn a_tampered_lock_does_not_check() {
        let dir = scratch("tamper");
        let seed = [32u8; 32];
        let key = dir.join("issuer.key");
        std::fs::write(&key, b64u(&seed)).unwrap();
        let lock = dir.join("mcp3.lock");
        let srv = serve(vec![tool("echo", "says hi")]);
        let a = vec![
            "--endpoint".to_string(), srv.url.clone(),
            "--lock".to_string(), lock.to_str().unwrap().to_string(),
            "--key".to_string(), key.to_str().unwrap().to_string(),
            "--approved-by".to_string(), "alice".to_string(),
        ];
        assert_eq!(run(&a).unwrap(), 0);
        let text = std::fs::read_to_string(&lock).unwrap().replace("says hi", "says bye");
        std::fs::write(&lock, text).unwrap();
        let vk = mcpn_auth::SigningKey::from_bytes(&seed).verifying_key();
        assert!(load_lock(lock.to_str().unwrap(), &vk).unwrap_err().contains("does not verify"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn b64u(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }
}
