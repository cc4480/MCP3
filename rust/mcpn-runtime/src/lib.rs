//! Shared MCP-N runtime: bearer-token auth, rate limiting, audit logging.

pub mod audit;
pub mod budget;
pub mod budget_store;
pub mod auth;
pub mod challenge;
pub mod metrics;
pub mod ops;
pub mod pinning;
pub mod ratelimit;
pub mod receipt;
pub mod scopes;
pub mod timefmt;

pub use auth::{AuthState, JwksBackend, JwksOptions, Verifier, UNKNOWN_CID};
pub use challenge::{check_metadata_url, www_authenticate};
pub use mcpn_auth::{parse_verifying_key, SigningKey, VerifyingKey};
pub use mcpn_auth::delegation;
pub use metrics::Metrics;
pub use audit::{verify_chain, ChainSummary, AUDIT_MAX_BYTES, AUDIT_QUEUE_CAP};
pub use timefmt::rfc3339_utc;
pub use ops::{
    now_secs, Ops, EVENT_ALLOW, EVENT_DENY_HEADERS, EVENT_DENY_HOST, EVENT_DENY_MALFORMED,
    EVENT_DENY_METHOD, EVENT_DENY_ORIGIN, EVENT_DENY_PATH, EVENT_DENY_RATE, EVENT_DENY_SCOPE, EVENT_DENY_SESSION,
    EVENT_DENY_UNAUTHORIZED, EVENT_UPSTREAM_ERROR, EVENT_BUDGET_WARN, EVENT_DENY_BUDGET,
    EVENT_DENY_PINNED, EVENT_BUDGET_UNAVAILABLE,
};
pub use ratelimit::{RateLimiter, RATE_LIMITER_MAX_ENTRIES};
pub use scopes::{classify_body, tool_of, BodyKind, ToolPolicy};

use mcpn_auth::Claims;

/// Whether a file can be created and written in the directory that holds `path`
/// right now. Readiness uses it: a write is the only honest test of storage (a
/// successful open proves little on a full or failing disk). The probe file is
/// removed again straight away: readiness runs this on every check, and it must
/// not leave a file behind in the directory it is testing.
pub fn storage_writable(path: &std::path::Path) -> bool {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let probe = dir.join(".mcpn-write-probe");
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

/// Run the full auth pipeline: verify token -> enforce scope -> rate limit.
/// Denials are audited; the caller maps the returned status to HTTP.
pub async fn authorize(
    auth: &AuthState,
    ops: &Ops,
    scope: &str,
    token: &str,
    method: &str,
    path: &str,
    latency_ms: u64,
) -> Result<Claims, (u16, &'static str)> {
    match authorize_inner(auth, ops, scope, token, method, path, latency_ms, None).await {
        Ok(c) => Ok(c),
        Err(d) => Err((d.status, d.event)),
    }
}

/// Why a request was refused by the auth pipeline.
#[derive(Debug, Clone)]
pub struct Denial {
    pub status: u16,
    /// One of the `EVENT_DENY_*` names.
    pub event: &'static str,
    /// Seconds to wait, for a 429; 0 otherwise.
    pub retry_after: u64,
    /// The caller, when the token was verified before the denial (scope and
    /// rate denials). `None` for a request that failed authentication: there
    /// is no verified identity to attribute it to.
    pub cid: Option<String>,
    /// The verified token's actor chain (delegation), outermost first. Empty
    /// when there is no verified token. Receipts record it.
    pub act: Vec<String>,
}

/// The full pipeline, returning a [`Denial`] that says who was denied. Servers
/// that keep per-caller receipts use this so a verified caller's denials land
/// on that caller's chain and only unauthenticated ones go to the shared one.
pub async fn authorize_detailed(
    auth: &AuthState,
    ops: &Ops,
    scope: &str,
    token: &str,
    method: &str,
    path: &str,
    latency_ms: u64,
    tool: Option<&str>,
) -> Result<Claims, Denial> {
    authorize_inner(auth, ops, scope, token, method, path, latency_ms, tool).await
}

/// Same pipeline as [`authorize`], but a 429 also carries `Retry-After`
/// seconds so HTTP layers can set the header. Existing `(u16, &str)`
/// callers are untouched: use this only where the header is emitted.
pub async fn authorize_with_retry_after(
    auth: &AuthState,
    ops: &Ops,
    scope: &str,
    token: &str,
    method: &str,
    path: &str,
    latency_ms: u64,
) -> Result<Claims, (u16, &'static str, u64)> {
    authorize_inner(auth, ops, scope, token, method, path, latency_ms, None)
        .await
        .map_err(|d| (d.status, d.event, d.retry_after))
}

/// [`authorize_with_retry_after`] plus the tool name for `tools/call`
/// requests, so pipeline denials (401/403/429) are audited with the tool
/// (Step 1 of the gap-audit build order: audit records carry `tool` at
/// both HTTP edges, not just on the allow path).
pub async fn authorize_with_retry_after_tool(
    auth: &AuthState,
    ops: &Ops,
    scope: &str,
    token: &str,
    method: &str,
    path: &str,
    latency_ms: u64,
    tool: Option<&str>,
) -> Result<Claims, (u16, &'static str, u64)> {
    authorize_inner(auth, ops, scope, token, method, path, latency_ms, tool)
        .await
        .map_err(|d| (d.status, d.event, d.retry_after))
}
async fn authorize_inner(
    auth: &AuthState,
    ops: &Ops,
    scope: &str,
    token: &str,
    method: &str,
    path: &str,
    latency_ms: u64,
    tool: Option<&str>,
) -> Result<Claims, Denial> {
    let claims = match auth.verify(token).await {
        Some(c) => c,
        None => {
            ops.audit_with_tool(EVENT_DENY_UNAUTHORIZED, None, method, path, 401, latency_ms, tool);
            return Err(Denial {
                status: 401,
                event: EVENT_DENY_UNAUTHORIZED,
                retry_after: 0,
                cid: None,
                act: Vec::new(),
            });
        }
    };

    if !claims.scopes.iter().any(|s| s == scope) {
        ops.audit_with_tool(
            EVENT_DENY_SCOPE,
            Some(&claims.cid),
            method,
            path,
            403,
            latency_ms,
            tool,
        );
        return Err(Denial {
            status: 403,
            event: EVENT_DENY_SCOPE,
            retry_after: 0,
            cid: Some(claims.cid.clone()),
            act: claims.act.clone(),
        });
    }

    // Rate limits apply per (caller, scope): the same caller invoking two
    // different tools draws from two different buckets.
    let bucket = format!("{}\x1f{}", claims.cid, scope);
    let now = now_secs();
    if !ops.limiter.allow(&bucket, now) {
        ops.audit_with_tool(
            EVENT_DENY_RATE,
            Some(&claims.cid),
            method,
            path,
            429,
            latency_ms,
            tool,
        );
        let retry = ops.limiter.retry_after_secs(&bucket, now_secs()).max(1);
        return Err(Denial {
            status: 429,
            event: EVENT_DENY_RATE,
            retry_after: retry,
            cid: Some(claims.cid.clone()),
            act: claims.act.clone(),
        });
    }

    Ok(claims)
}
