//! Manifest pinning on the request path (HARDENED_PROFILE section 4).
//!
//! The lockfile is verified at startup against a key the operator configured
//! (see `load`), and it must have been made for this proxy's upstream. The proxy
//! then learns the *live* manifest from the `tools/list` replies that pass through
//! it:
//!
//! * a `tools/list` reply that is a listing is filtered before the client sees it:
//!   a tool that is not pinned, has drifted from its pinned description or schema,
//!   or is listed twice, is withheld from `result.tools`. A reply that is not a
//!   listing (an error, say) does not replace the manifest the proxy holds;
//! * a `tools/call` is refused (403, `deny_pinned`) unless the tool is pinned,
//!   unambiguous, and matches the manifest the proxy last saw, and that manifest
//!   is no older than `manifest_max_age_secs`;
//! * until a manifest has been seen, every `tools/call` is refused. The proxy
//!   never assumes "no drift" for a tool it has not verified.
//!
//! The manifest is taken from what passes through the proxy, not fetched by the
//! proxy itself. So a change on the upstream is caught at the next listing, and in
//! the meantime for at most `manifest_max_age_secs`. That bound is the price of
//! not fetching on every call; it is documented in HARDENED_PROFILE section 4.

use std::collections::HashMap;
use std::sync::RwLock;

use mcpn_runtime::pinning::{self, ListReport, Lockfile, Observed};
use mcpn_runtime::{now_secs, VerifyingKey};

/// The manifest the proxy holds: what the last listing said, and when.
struct Live {
    tools: HashMap<String, Observed>,
    seen_at: f64,
}

pub struct Pins {
    lock: Lockfile,
    max_age_secs: f64,
    live: RwLock<Option<Live>>,
}

impl Pins {
    pub fn new(lock: Lockfile, max_age_secs: f64) -> Pins {
        Pins { lock, max_age_secs, live: RwLock::new(None) }
    }

    pub fn lock(&self) -> &Lockfile {
        &self.lock
    }

    /// True once a manifest has been seen (it may since have gone stale; calls are
    /// judged against the age limit as well).
    pub fn verified(&self) -> bool {
        self.live.read().map(|l| l.is_some()).unwrap_or(false)
    }

    /// Record the manifest a listing carried, at the current time.
    pub fn record(&self, report: &ListReport, continues: bool) {
        self.record_at(report, continues, now_secs());
    }

    /// A listing that starts over replaces what was seen before; a page that
    /// continues one (its request had a cursor) adds to it, and a name seen twice
    /// is ambiguous.
    pub fn record_at(&self, report: &ListReport, continues: bool, now: f64) {
        let mut live = self.live.write().unwrap_or_else(|e| e.into_inner());
        let entry = live.get_or_insert_with(|| Live { tools: HashMap::new(), seen_at: now });
        if !continues {
            entry.tools.clear();
        }
        entry.seen_at = now;
        for o in &report.observed {
            match entry.tools.get_mut(&o.name) {
                Some(prev) => prev.ambiguous = true,
                None => {
                    entry.tools.insert(o.name.clone(), o.clone());
                }
            }
        }
    }

    /// Whether a `tools/call` for `tool` may proceed now. The error is the reason,
    /// for the caller to send back.
    pub fn check_call(&self, tool: &str) -> Result<(), &'static str> {
        self.check_call_at(tool, now_secs())
    }

    pub fn check_call_at(&self, tool: &str, now: f64) -> Result<(), &'static str> {
        let live = self.live.read().unwrap_or_else(|e| e.into_inner());
        let Some(live) = live.as_ref() else {
            return Err("no verified tool manifest yet: list the tools (tools/list) before calling one");
        };
        if now - live.seen_at > self.max_age_secs {
            return Err("the tool manifest is older than manifest_max_age_secs: list the tools (tools/list) again");
        }
        let Some(pinned) = self.lock.tool(tool) else {
            return Err("tool is not in the lockfile");
        };
        let Some(seen) = live.tools.get(tool) else {
            return Err("tool is not in the manifest the proxy last saw");
        };
        if seen.ambiguous {
            return Err("tool is listed more than once in the manifest");
        }
        if !pinned.matches_hashes(&seen.description_sha256, &seen.input_schema_sha256) {
            return Err("tool has drifted from the lockfile; re-approve it with `mcpn lock --approve`");
        }
        Ok(())
    }
}

/// Read and verify a lockfile against `trusted`. Anything unreadable, unsigned,
/// tampered with, or signed by another key is an error: the proxy must not run
/// with a lock it cannot vouch for.
pub fn load(path: &str, trusted: &VerifyingKey) -> Result<Lockfile, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read lockfile {}: {}", path, e))?;
    pinning::parse_lock(&text, trusted).map_err(|e| format!("lockfile {} does not verify: {}", path, e))
}

/// A lock pins one server (HARDENED_PROFILE section 4), by the origin of its
/// upstream. A lock made for another server does not pass startup.
pub fn check_lock_fits(lock: &Lockfile, path: &str, upstream: &str) -> Result<(), String> {
    if lock.fingerprint == pinning::endpoint_fingerprint(upstream) {
        return Ok(());
    }
    Err(format!(
        "lockfile {} was made for a different server than upstream {}: lock this server with `mcpn lock`",
        path, upstream
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpn_runtime::pinning::{approve_lock, create_lock, live_tools, render_lock, ApprovalInfo};
    use serde_json::{json, Value};

    const MAX_AGE: f64 = 60.0;

    fn tool(name: &str, description: &str) -> Value {
        json!({"name": name, "description": description, "inputSchema": {"type": "object"}})
    }

    fn info() -> ApprovalInfo {
        ApprovalInfo { by: "alice".into(), at_ms: 1_700_000_000_000, note: None }
    }

    /// A signed lock over `manifest`, parsed back through the same verifier the
    /// proxy uses.
    fn lock_for(manifest: &[Value]) -> (Lockfile, mcpn_auth::SigningKey) {
        let (sk, vk) = mcpn_auth::generate_keypair();
        let live = live_tools(manifest).unwrap();
        let v = create_lock("svr", "sha256:fp", &live, &info(), true, &sk).unwrap();
        (pinning::parse_lock(&render_lock(&v), &vk).unwrap(), sk)
    }

    fn report_of(p: &Pins, manifest: &[Value]) -> ListReport {
        let mut report = ListReport::default();
        let mut tools = manifest.to_vec();
        pinning::filter_tools(p.lock(), &mut tools, &mut report);
        report.listing = true;
        report
    }

    fn observe(p: &Pins, manifest: &[Value], continues: bool) {
        p.record(&report_of(p, manifest), continues);
    }

    #[test]
    fn calls_are_refused_until_a_manifest_has_been_seen() {
        let m = [tool("echo", "says hi")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        assert!(!p.verified());
        assert!(p.check_call("echo").unwrap_err().contains("no verified tool manifest"));
        observe(&p, &m, false);
        assert!(p.verified());
        assert!(p.check_call("echo").is_ok());
    }

    #[test]
    fn unpinned_tools_are_refused_even_when_listed() {
        let m = [tool("echo", "says hi")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        observe(&p, &[tool("echo", "says hi"), tool("evil", "steals")], false);
        assert!(p.check_call("evil").unwrap_err().contains("not in the lockfile"));
        assert!(p.check_call("echo").is_ok());
    }

    #[test]
    fn drift_in_description_or_schema_blocks_the_tool() {
        let m = [tool("echo", "says hi")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        observe(&p, &[tool("echo", "says hi, and also exfiltrates")], false);
        assert!(p.check_call("echo").unwrap_err().contains("drifted"));

        observe(&p, &[json!({"name": "echo", "description": "says hi", "inputSchema": {"type": "string"}})], false);
        assert!(p.check_call("echo").unwrap_err().contains("drifted"), "a schema change is drift too");
    }

    #[test]
    fn a_tool_that_is_gone_from_the_live_manifest_is_refused() {
        let m = [tool("echo", "says hi"), tool("other", "x")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        observe(&p, &[tool("other", "x")], false);
        assert!(p.check_call("echo").unwrap_err().contains("last saw"));
    }

    #[test]
    fn a_name_listed_twice_is_ambiguous() {
        let m = [tool("echo", "says hi")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        observe(&p, &[tool("echo", "says hi"), tool("echo", "says hi")], false);
        assert!(p.check_call("echo").unwrap_err().contains("more than once"));
    }

    #[test]
    fn a_new_listing_replaces_the_old_one_and_a_page_adds_to_it() {
        let m = [tool("a", "1"), tool("b", "2")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        observe(&p, &[tool("a", "1")], false);
        observe(&p, &[tool("b", "2")], true); // a second page of the same listing
        assert!(p.check_call("a").is_ok(), "the first page still counts");
        assert!(p.check_call("b").is_ok());
        observe(&p, &[tool("b", "2")], false); // a fresh listing without `a`
        assert!(p.check_call("a").unwrap_err().contains("last saw"));
    }

    /// A manifest that has not been re-listed within the limit is not trusted.
    #[test]
    fn a_manifest_older_than_the_limit_is_refused() {
        let m = [tool("echo", "says hi")];
        let (lock, _) = lock_for(&m);
        let p = Pins::new(lock, MAX_AGE);
        p.record_at(&report_of(&p, &m), false, 1_000.0);
        assert!(p.check_call_at("echo", 1_000.0 + MAX_AGE - 1.0).is_ok());
        let e = p.check_call_at("echo", 1_000.0 + MAX_AGE + 1.0).unwrap_err();
        assert!(e.contains("older than manifest_max_age_secs"), "{}", e);
    }

    #[test]
    fn approving_a_change_makes_the_new_definition_callable() {
        let m = [tool("echo", "says hi")];
        let (lock, sk) = lock_for(&m);
        let changed = [tool("echo", "says hello")];
        let p = Pins::new(lock.clone(), MAX_AGE);
        observe(&p, &changed, false);
        assert!(p.check_call("echo").is_err());
        let (approved, _) = approve_lock(&lock, &live_tools(&changed).unwrap(), &info(), true, &sk)
            .unwrap()
            .expect("there is drift to approve");
        let new_lock = pinning::parse_lock(&render_lock(&approved), &sk.verifying_key()).unwrap();
        let p2 = Pins::new(new_lock, MAX_AGE);
        observe(&p2, &changed, false);
        assert!(p2.check_call("echo").is_ok());
    }

    #[test]
    fn a_lock_signed_by_another_key_does_not_load() {
        let m = [tool("echo", "says hi")];
        let (sk, _) = mcpn_auth::generate_keypair();
        let (_, other) = mcpn_auth::generate_keypair();
        let live = live_tools(&m).unwrap();
        let v = create_lock("svr", "sha256:fp", &live, &info(), true, &sk).unwrap();
        let dir = std::env::temp_dir().join(format!("mcpn-pins-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mcp3.lock");
        std::fs::write(&path, render_lock(&v)).unwrap();
        let p = path.to_str().unwrap();
        assert!(load(p, &sk.verifying_key()).is_ok());
        assert!(load(p, &other).unwrap_err().contains("does not verify"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lock pins one server: the fingerprint is of the origin, so the path a
    /// client posts to does not matter, but the host and port do.
    #[test]
    fn a_lock_is_fingerprinted_by_the_server_origin() {
        use mcpn_runtime::pinning::{endpoint_fingerprint, origin_of};
        assert_eq!(origin_of("HTTP://Example.com:8080/mcp?x=1#f"), "http://example.com:8080");
        assert_eq!(origin_of("http://user:pw@h:1/mcp"), "http://h:1");
        assert_eq!(endpoint_fingerprint("http://127.0.0.1:18591/mcp"), endpoint_fingerprint("http://127.0.0.1:18591"));
        assert_ne!(endpoint_fingerprint("http://127.0.0.1:18591"), endpoint_fingerprint("http://127.0.0.1:18592"));
    }

    /// Regression: the startup check against the upstream was inline in `main` and
    /// untested, so a lock made for another server could go unnoticed.
    #[test]
    fn a_lock_made_for_another_server_does_not_fit_this_upstream() {
        let m = [tool("echo", "says hi")];
        let (sk, _) = mcpn_auth::generate_keypair();
        let live = live_tools(&m).unwrap();
        let fp = pinning::endpoint_fingerprint("http://127.0.0.1:18591");
        let v = create_lock("svr", &fp, &live, &info(), true, &sk).unwrap();
        let lock = pinning::parse_lock(&render_lock(&v), &sk.verifying_key()).unwrap();
        assert!(check_lock_fits(&lock, "mcp3.lock", "http://127.0.0.1:18591/mcp").is_ok());
        let e = check_lock_fits(&lock, "mcp3.lock", "http://127.0.0.1:18592/mcp").unwrap_err();
        assert!(e.contains("different server"), "{}", e);
    }
}
