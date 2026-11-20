//! Shared MCP-N runtime: bearer-token auth, rate limiting, audit logging.

pub mod audit;
pub mod auth;
pub mod challenge;
pub mod metrics;
pub mod ops;
pub mod ratelimit;
pub mod receipt;
pub mod scopes;
pub mod timefmt;

pub use auth::{AuthState, JwksBackend, JwksOptions, Verifier, UNKNOWN_CID};
pub use challenge::{check_metadata_url, www_authenticate};
pub use mcpn_auth::{SigningKey, VerifyingKey};
pub use metrics::Metrics;
pub use audit::{AUDIT_MAX_BYTES, AUDIT_QUEUE_CAP};
pub use timefmt::rfc3339_utc;
pub use ops::{
    now_secs, Ops, EVENT_ALLOW, EVENT_DENY_HEADERS, EVENT_DENY_MALFORMED, EVENT_DENY_RATE,
    EVENT_DENY_SCOPE, EVENT_DENY_UNAUTHORIZED, EVENT_LIMITER_CONTENTION, EVENT_UPSTREAM_ERROR,
};
pub use ratelimit::{AllowOutcome, RateLimiter, RATE_LIMITER_MAX_ENTRIES};
pub use scopes::{classify_body, tool_of, BodyKind, ToolPolicy};

use mcpn_auth::Claims;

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
        Err((status, ev, _)) => Err((status, ev)),
    }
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
    authorize_inner(auth, ops, scope, token, method, path, latency_ms, None).await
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
    authorize_inner(auth, ops, scope, token, method, path, latency_ms, tool).await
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
) -> Result<Claims, (u16, &'static str, u64)> {
    let claims = match auth.verify(token).await {
        Some(c) => c,
        None => {
            ops.audit_with_tool(EVENT_DENY_UNAUTHORIZED, None, method, path, 401, latency_ms, tool);
            return Err((401, EVENT_DENY_UNAUTHORIZED, 0));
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
        return Err((403, EVENT_DENY_SCOPE, 0));
    }

    // Rate limits apply per (caller, scope): the same caller invoking two
    // different tools draws from two different buckets.
    let bucket = format!("{}\x1f{}", claims.cid, scope);
    let now = now_secs();
    let outcome = ops.limiter.allow_detailed(&bucket, now);
    if outcome.contended {
        ops.audit_with_tool(
            EVENT_LIMITER_CONTENTION,
            Some(&claims.cid),
            method,
            path,
            200,
            latency_ms,
            tool,
        );
    }
    if !outcome.allowed {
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
        return Err((429, EVENT_DENY_RATE, retry));
    }

    Ok(claims)
}
