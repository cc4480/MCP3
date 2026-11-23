//! mcpn-proxy: verify MCP-N Bearer [REDACTED] (Ed25519 or JWKS), then reverse-proxy
//! to an upstream MCP server. Hardened: rustls TLS, body/header limits, rate
//! limiting, health probes, SSRF egress guard, and a structured JSON audit log.

use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use mcpn_runtime::{
    authorize_detailed, authorize_with_retry_after, authorize_with_retry_after_tool, classify_body,
    AuthState, BodyKind,
    Metrics, Ops, ToolPolicy, EVENT_ALLOW, EVENT_DENY_HEADERS, EVENT_DENY_MALFORMED,
    EVENT_DENY_HOST, EVENT_DENY_METHOD, EVENT_DENY_ORIGIN, EVENT_DENY_PATH, EVENT_DENY_SESSION,
    EVENT_DENY_PINNED,
    EVENT_UPSTREAM_ERROR,
};

mod budgets;
mod pins;
mod receipts;
mod sessions;
mod upstream_auth;

use receipts::ReceiptLedger;

#[derive(Debug, Default, Deserialize)]
struct Config {
    listen: Option<String>,
    upstream: Option<String>,
    pubkey: Option<String>,
    scope: Option<String>,
    /// Per-tool scopes: `[tool_scopes] echo = "mcp:tools:invoke"`.
    #[serde(default)]
    tool_scopes: std::collections::HashMap<String, mcpn_runtime::budget::ToolSpec>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    max_body: Option<usize>,
    max_headers: Option<usize>,
    rate: Option<f64>,
    burst: Option<f64>,
    audit_log: Option<String>,
    jwks_url: Option<String>,
    jwt_issuer: Option<String>,
    /// The audience tokens must have been minted for. Checked for JWTs (`aud`)
    /// and for local tokens (`mcpn mint --aud`).
    jwt_audience: Option<String>,
    /// File of revoked token ids (one per line), appended to by `mcpn revoke`
    /// and re-read while the server runs.
    revoked_jtis_file: Option<String>,
    /// Longest delegation chain accepted (1 to 32, default 8).
    delegation_max_depth: Option<u32>,
    /// Cost-governance journal: per-tool spend, kept across restarts (HARDENED_PROFILE section 3).
    budget_file: Option<String>,
    /// Manifest pinning (HARDENED_PROFILE section 4): the signed lockfile of the
    /// upstream's tool definitions, and the key it must verify under (default: `pubkey`).
    lockfile: Option<String>,
    lock_pubkey: Option<String>,
    /// How long a verified tool manifest may go without a fresh listing (1 to 86400, default 60).
    manifest_max_age_secs: Option<u64>,
    /// RFC 9728 protected-resource metadata URL, advertised in the
    /// `WWW-Authenticate` challenge on 401/403. The document itself is hosted
    /// elsewhere; the proxy does not serve it.
    resource_metadata_url: Option<String>,
    // --- Request shape ---
    /// Origins allowed to call the proxy. The MCP spec requires servers to
    /// validate `Origin` (it stops DNS-rebinding and cross-site requests): a
    /// request that carries an `Origin` header not listed here is refused
    /// with 403. Requests with no `Origin` (non-browser clients) are
    /// unaffected. Default: empty, i.e. no browser origin is accepted.
    #[serde(default)]
    allowed_origins: Vec<String>,
    /// `Host` values the proxy answers to, e.g. `["mcp.example.com"]` or
    /// `["127.0.0.1:8090"]` (port included when the client sends one). Another
    /// Host gets 421. A DNS-rebinding page reaches the proxy under the
    /// attacker's hostname, so this stops it even when it sends no `Origin`.
    /// Default: empty, which accepts any Host.
    #[serde(default)]
    allowed_hosts: Vec<String>,
    /// Exact request paths to forward (query string ignored), e.g.
    /// `["/mcp"]`. Anything else gets 404. Default: empty, which forwards
    /// every path (a warning is printed).
    #[serde(default)]
    allowed_paths: Vec<String>,
    // --- SSRF egress guard ---
    /// Hostnames/IPs explicitly allowed as upstream (bypasses the
    /// private-address block). Default: empty.
    #[serde(default)]
    allowed_upstream_hosts: Vec<String>,
    /// Allow loopback / RFC1918 / link-local upstream addresses.
    /// Default false (fail-closed).
    #[serde(default)]
    allow_private_upstream: bool,
    /// If non-empty, the upstream port must be in this list.
    #[serde(default)]
    allowed_upstream_ports: Vec<u16>,
    /// If non-empty, upstream responses must have a Content-Type with one
    /// of these prefixes (parameters after `;` are ignored).
    #[serde(default)]
    allowed_response_content_types: Vec<String>,
    /// Cap on upstream response body bytes. Default 4 MiB.
    max_upstream_bytes: Option<usize>,
    // --- Execution receipts (the default path when set) ---
    /// Ed25519 issuer signing key for receipts: raw 32-byte seed, base64url
    /// seed, or PKCS8 PEM (`mcpn keygen` output). Absent = verify-only mode.
    issuer_key: Option<String>,
    /// File whose trimmed contents are the upstream's own bearer token
    /// (e.g. AlterEgo's session token), injected after the header strip
    /// step. Fail-closed: a configured-but-unreadable file aborts startup.
    upstream_auth_token_file: Option<String>,
    /// Directory for durable receipts: one append-only JSONL chain per caller,
    /// kept across restarts. Without it receipts live in memory only and are
    /// lost on restart. Requires `issuer_key`.
    receipts_dir: Option<String>,
    /// Stamped on every receipt; bump when policy changes. Default: crate version.
    policy_version: Option<String>,
    // --- Client tuning (reqwest pool/timeouts) ---
    pool_max_idle_per_host: Option<usize>,
    pool_idle_timeout_secs: Option<u64>,
    tcp_keepalive_secs: Option<u64>,
    request_timeout_secs: Option<u64>,
    connect_timeout_secs: Option<u64>,
    // --- Streaming (text/event-stream responses are passed through, not buffered) ---
    /// Longest silence tolerated between chunks of an upstream response. Default 300.
    stream_idle_timeout_secs: Option<u64>,
    /// Longest an SSE response may stay open. Default 3600.
    stream_max_secs: Option<u64>,
    /// Cap on the bytes of one SSE response. Default 64 MiB.
    max_stream_bytes: Option<usize>,
}

struct AppState {
    auth: AuthState,
    ops: Ops,
    metrics: Metrics,
    upstream: String,
    scope: String,
    policy: ToolPolicy,
    client: reqwest::Client,
    max_headers: usize,
    allow_private_upstream: bool,
    allowed_upstream_hosts: Vec<String>,
    allowed_upstream_ports: Vec<u16>,
    allowed_response_content_types: Vec<String>,
    max_upstream_bytes: usize,
    ledger: ReceiptLedger,
    resource_metadata_url: Option<String>,
    /// Bound on time to response headers and on a buffered (non-SSE) body.
    request_timeout: Duration,
    /// Longest an SSE response may stay open.
    stream_max: Duration,
    /// Cap on the bytes of one SSE response.
    max_stream_bytes: usize,
    allowed_origins: Vec<String>,
    allowed_hosts: Vec<String>,
    allowed_paths: Vec<String>,
    /// Which caller owns which `Mcp-Session-Id`.
    sessions: sessions::SessionTable,
    /// Cost budgets (HARDENED_PROFILE section 3).
    budgets: mcpn_runtime::budget_store::BudgetStore,
    /// Manifest pinning (HARDENED_PROFILE section 4), when a lockfile is configured.
    pins: Option<pins::Pins>,
    /// Upstream bearer token, injected into forwarded requests after
    /// the strip step (the client's JWT never goes upstream).
    upstream_token: Option<String>,
}

/// Default port for an allowed scheme.
fn default_upstream_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    }
}

/// Split an upstream URL into (scheme, host, port). Only `http`/`https`
/// URLs parse; anything else returns None so the caller fails closed.
fn parse_upstream(url: &str) -> Option<(String, String, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    let default_port = default_upstream_port(scheme)?;
    let authority = rest.split('/').next().unwrap_or("");
    // Strip any `user:pass@` info; it must not influence the host check.
    let authority = authority.rsplit('@').next().unwrap_or("");
    if authority.is_empty() {
        return None;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        // IPv6 literal `[::1]` with optional `:port`.
        let end = bracketed.find(']')?;
        let host = bracketed[..end].to_string();
        if host.is_empty() {
            return None;
        }
        let after = &bracketed[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) if !p.is_empty() => p.parse::<u16>().ok()?,
            Some(_) => return None,
            None if after.is_empty() => default_port,
            None => return None,
        };
        Some((scheme.to_string(), host, port))
    } else {
        // `host` or `host:port`. A trailing single component that is all
        // digits after the last ':' is treated as an explicit port.
        match authority.rsplit_once(':') {
            Some((h, p))
                if !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) =>
            {
                Some((scheme.to_string(), h.to_string(), p.parse::<u16>().ok()?))
            }
            _ => Some((scheme.to_string(), authority.to_string(), default_port)),
        }
    }
}

fn v4_is_blocked(v4: &Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local() // includes 169.254.169.254, the cloud-metadata address
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0 // 0.0.0.0/8 ("this network")
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 carrier-grade NAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
}

/// True for addresses an upstream must never resolve to unless the operator
/// explicitly allows them: loopback, private use, link-local, carrier-grade
/// NAT, multicast, broadcast and the unspecified address, in IPv4 and IPv6.
/// IPv6 forms that embed an IPv4 address (`::ffff:a.b.c.d`, NAT64
/// `64:ff9b::/96`) are judged by the IPv4 address inside them, so
/// `::ffff:127.0.0.1` is not a way around the loopback block.
fn ip_is_blocked(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4_is_blocked(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4_is_blocked(&v4);
            }
            let s = v6.segments();
            if s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|x| *x == 0) {
                let embedded = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
                if v4_is_blocked(&embedded) {
                    return true;
                }
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// Connect-time egress guard. reqwest asks this resolver for every hostname it
/// connects to, so the addresses that are checked are exactly the addresses
/// that get used: no gap for DNS to change between a check and the connection
/// (rebinding), and the lookup is asynchronous instead of blocking a worker on
/// every request. IP-literal upstreams never reach the resolver; they are
/// checked by [`upstream_check`].
#[derive(Clone, Default)]
struct EgressGuard {
    allow_private: bool,
    allowed_hosts: Vec<String>,
}

impl EgressGuard {
    fn permits_host(&self, host: &str) -> bool {
        self.allow_private || self.allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host))
    }

    /// Only the addresses the guard allows; empty means "refuse to connect".
    fn filter(&self, host: &str, resolved: Vec<SocketAddr>) -> Vec<SocketAddr> {
        if self.permits_host(host) {
            resolved
        } else {
            resolved.into_iter().filter(|a| !ip_is_blocked(&a.ip())).collect()
        }
    }
}

impl reqwest::dns::Resolve for EgressGuard {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let guard = self.clone();
        Box::pin(async move {
            let host = name.as_str().to_string();
            // Port is ignored by reqwest; it substitutes the URL's own.
            let resolved: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let kept = guard.filter(&host, resolved);
            if kept.is_empty() {
                let e: Box<dyn std::error::Error + Send + Sync> =
                    format!("upstream host {} resolves only to blocked addresses", host).into();
                return Err(e);
            }
            Ok(Box::new(kept.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Hop-by-hop headers (plus Authorization/Host) that must never be
/// forwarded upstream. `Proxy-*` matches by prefix.
fn header_is_stripped(name: &str) -> bool {
    match name.to_ascii_lowercase().as_str() {
        "authorization"
        | "host"
        | "connection"
        | "keep-alive"
        | "transfer-encoding"
        | "upgrade"
        | "proxy-authenticate"
        | "proxy-authorization"
        | "proxy-connection"
        | "te"
        | "trailer" => true,
        n => n.starts_with("proxy-"),
    }
}

/// Fail-closed upstream check, including a DNS lookup for hostnames. Used at
/// startup so a bad upstream is refused before the server takes traffic.
/// Returns None when `url` may be used, or Some(reason) when it must be refused.
fn upstream_denied(
    url: &str,
    allow_private: bool,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
) -> Option<String> {
    upstream_check(url, allow_private, allowed_hosts, allowed_ports, true)
}

/// The upstream check without blocking I/O when `resolve_dns` is false: scheme,
/// port and IP-literal rules only. This is what runs per request; hostnames are
/// enforced at connect time by [`EgressGuard`].
fn upstream_check(
    url: &str,
    allow_private: bool,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
    resolve_dns: bool,
) -> Option<String> {
    let (scheme, host, port) = match parse_upstream(url) {
        Some(parts) => parts,
        None => return Some(format!("upstream URL {:?} must use http or https", url)),
    };
    let _ = scheme;
    if !allowed_ports.is_empty() && !allowed_ports.contains(&port) {
        return Some(format!("upstream port {} is not in allowed_upstream_ports", port));
    }
    if allowed_hosts
        .iter()
        .any(|h| h.eq_ignore_ascii_case(&host))
    {
        return None;
    }
    if allow_private {
        return None;
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if ip_is_blocked(&ip) {
            Some(format!("upstream host {} resolves to blocked address {}", host, ip))
        } else {
            None
        };
    }
    if !resolve_dns {
        return None;
    }
    // DNS name: resolve and check every address. Resolution failure
    // also denies (fail closed) so a dead name cannot slip through.
    match format!("{}:{}", host, port).to_socket_addrs() {
        Ok(addrs) => {
            for addr in addrs {
                if ip_is_blocked(&addr.ip()) {
                    return Some(format!(
                        "upstream host {} resolves to blocked address {}",
                        host,
                        addr.ip()
                    ));
                }
            }
            None
        }
        Err(e) => Some(format!("upstream host {} does not resolve: {}", host, e)),
    }
}

/// Shared reqwest client with connection pooling and timeouts.
/// Every knob is TOML-configurable; the fallbacks are safe defaults.
///
/// Redirects are never followed. The SSRF guard validates the configured
/// upstream only; a followed `Location:` would reach hosts it never checked
/// (cloud metadata, internal services). A 3xx is returned to the caller as-is.
///
/// Hostnames are resolved by `guard`, which refuses blocked addresses at
/// connect time. There is deliberately no total request timeout: it would cut
/// off a long-lived SSE stream. `request_timeout_secs` (time to response headers
/// and for a buffered body) is enforced per request in `handle`;
/// `stream_idle_timeout_secs` bounds any silence between chunks here.
fn build_client(cfg: &Config, guard: EgressGuard) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(guard))
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host.unwrap_or(8))
        .pool_idle_timeout(Duration::from_secs(cfg.pool_idle_timeout_secs.unwrap_or(90)))
        .tcp_keepalive(Duration::from_secs(cfg.tcp_keepalive_secs.unwrap_or(60)))
        .read_timeout(Duration::from_secs(cfg.stream_idle_timeout_secs.unwrap_or(300)))
        .connect_timeout(Duration::from_secs(cfg.connect_timeout_secs.unwrap_or(10)))
        .build()
        .expect("build reqwest client")
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

/// Flags that take a value. A trailing flag with no value used to be treated
/// as absent, silently falling back to defaults.
const VALUE_FLAGS: &[&str] = &[
    "--config",
    "--listen",
    "--upstream",
    "--pubkey",
    "--scope",
    "--max-body",
    "--max-headers",
    "--rate",
    "--burst",
    "--tls-cert",
    "--tls-key",
    "--audit-log",
    "--jwks-url",
    "--jwt-issuer",
    "--jwt-audience",
    "--revoked-jtis-file",
    "--delegation-max-depth",
    "--budget-file",
    "--lockfile",
    "--lock-pubkey",
    "--manifest-max-age-secs",
    "--issuer-key",
    "--receipts-dir",
    "--policy-version",
    "--resource-metadata-url",
];

/// Keys the proxy reads from its config file; anything else gets a warning.
const KNOWN_KEYS: &[&str] = &[
    "listen",
    "upstream",
    "pubkey",
    "scope",
    "tool_scopes",
    "tls_cert",
    "tls_key",
    "max_body",
    "max_headers",
    "rate",
    "burst",
    "audit_log",
    "jwks_url",
    "jwt_issuer",
    "jwt_audience",
    "revoked_jtis_file",
    "delegation_max_depth",
    "budget_file",
    "lockfile",
    "lock_pubkey",
    "manifest_max_age_secs",
    "resource_metadata_url",
    "allowed_origins",
    "allowed_hosts",
    "allowed_paths",
    "allowed_upstream_hosts",
    "allow_private_upstream",
    "allowed_upstream_ports",
    "allowed_response_content_types",
    "max_upstream_bytes",
    "issuer_key",
    "upstream_auth_token_file",
    "receipts_dir",
    "policy_version",
    "pool_max_idle_per_host",
    "pool_idle_timeout_secs",
    "tcp_keepalive_secs",
    "request_timeout_secs",
    "connect_timeout_secs",
    "stream_idle_timeout_secs",
    "stream_max_secs",
    "max_stream_bytes",
];

/// Report an invalid configuration and exit 2. Starting anyway on a weaker
/// setup than the operator asked for (plaintext HTTP, default limits, a
/// different auth source) is worse than not starting.
fn config_exit(msg: &str) -> ! {
    eprintln!("mcpn-proxy: {}", msg);
    std::process::exit(2);
}

/// Reject command-line mistakes that used to fall back silently: a value flag
/// with no value, and numeric flags that do not parse.
fn check_flags(args: &[String]) -> Result<(), String> {
    for name in VALUE_FLAGS {
        if let Some(i) = args.iter().position(|a| a == name) {
            if args.get(i + 1).is_none() {
                return Err(format!("{} requires a value", name));
            }
        }
    }
    for name in ["--rate", "--burst"] {
        if let Some(v) = arg(args, name) {
            match v.parse::<f64>() {
                Ok(n) if n.is_finite() => {}
                _ => return Err(format!("{} expects a finite number, got {:?}", name, v)),
            }
        }
    }
    for name in ["--max-body", "--max-headers"] {
        if let Some(v) = arg(args, name) {
            if v.parse::<usize>().is_err() {
                return Err(format!("{} expects a non-negative integer, got {:?}", name, v));
            }
        }
    }
    Ok(())
}

/// TLS needs both halves. One half used to mean plaintext HTTP.
fn resolve_tls(
    cert: Option<String>,
    key: Option<String>,
) -> Result<Option<(String, String)>, String> {
    match (cert, key) {
        (Some(c), Some(k)) => Ok(Some((c, k))),
        (None, None) => Ok(None),
        (Some(_), None) => Err(
            "tls_cert is set but tls_key is missing; refusing to fall back to plaintext HTTP"
                .to_string(),
        ),
        (None, Some(_)) => Err(
            "tls_key is set but tls_cert is missing; refusing to fall back to plaintext HTTP"
                .to_string(),
        ),
    }
}

/// Exactly one token-verification source. Both used to mean "JWKS wins".
fn check_auth_sources(jwks_url: &Option<String>, pubkey: &Option<String>) -> Result<(), String> {
    if jwks_url.is_some() && pubkey.is_some() {
        return Err("both a pubkey and a jwks_url are configured; set exactly one".to_string());
    }
    Ok(())
}

/// Warnings for config keys the proxy ignores (a typo in a security setting
/// would otherwise be dropped silently).
fn config_warnings(text: &str) -> Vec<String> {
    let Ok(toml::Value::Table(table)) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    table
        .keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .map(|k| format!("unknown field {:?} is ignored", k))
        .collect()
}

fn load_config(path: &str) -> Config {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read config {}: {}", path, e);
        std::process::exit(2);
    });
    let cfg: Config = toml::from_str(&text).unwrap_or_else(|e| {
        eprintln!("config parse error: {}", e);
        std::process::exit(2);
    });
    for w in config_warnings(&text) {
        eprintln!("mcpn-proxy: warning: {}", w);
    }
    cfg
}

async fn healthz() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        r#"{"status":"ok"}"#,
    )
}

async fn readyz(State(st): State<Arc<AppState>>) -> impl IntoResponse {
    // Re-check each store's storage before judging it: a flag that records only
    // the last write attempt would stay set after the disk recovered.
    st.ops.probe_audit();
    st.ledger.probe();
    st.budgets.probe();
    // A proxy that cannot write its audit trail or its receipts should not be
    // taking traffic.
    let degraded = if !st.ops.audit_healthy() {
        Some("audit log is not accepting writes")
    } else if !st.ledger.healthy() {
        Some("receipts are not being stored")
    } else if !st.budgets.healthy() {
        Some("budget state is not being stored")
    } else {
        None
    };
    if let Some(reason) = degraded {
        let body = serde_json::json!({"status": "degraded", "reason": reason}).to_string();
        return (StatusCode::SERVICE_UNAVAILABLE, [(header::CONTENT_TYPE, "application/json")], body);
    }
    let manifest = match &st.pins {
        None => "not pinned",
        Some(p) if p.verified() => "verified",
        Some(_) => "awaiting tools/list",
    };
    let body = serde_json::json!({"status": "ready", "upstream": &st.upstream, "manifest": manifest}).to_string();
    (StatusCode::OK, [(header::CONTENT_TYPE, "application/json")], body)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    check_flags(&args).unwrap_or_else(|e| config_exit(&e));
    let cfg = arg(&args, "--config")
        .map(|p| load_config(&p))
        .unwrap_or_default();

    // Build the shared client first: later lines move Option<String>
    // fields out of `cfg`, so no borrow of `cfg` may come after them.
    let allow_private_upstream =
        args.iter().any(|a| a == "--allow-private-upstream") || cfg.allow_private_upstream;
    let client = build_client(
        &cfg,
        EgressGuard {
            allow_private: allow_private_upstream,
            allowed_hosts: cfg.allowed_upstream_hosts.clone(),
        },
    );
    let request_timeout = Duration::from_secs(cfg.request_timeout_secs.unwrap_or(30));
    let stream_max = Duration::from_secs(cfg.stream_max_secs.unwrap_or(3600));
    let max_stream_bytes = cfg.max_stream_bytes.unwrap_or(64 * 1024 * 1024);

    let listen = arg(&args, "--listen")
        .or(cfg.listen)
        .unwrap_or_else(|| "127.0.0.1:8090".to_string());
    let scope = arg(&args, "--scope")
        .or(cfg.scope)
        .unwrap_or_else(|| "mcp:tools:invoke".to_string());
    let max_body = arg(&args, "--max-body")
        .and_then(|v| v.parse().ok())
        .or(cfg.max_body)
        .unwrap_or(4 * 1024 * 1024);
    let max_headers = arg(&args, "--max-headers")
        .and_then(|v| v.parse().ok())
        .or(cfg.max_headers)
        .unwrap_or(64);
    let rate = arg(&args, "--rate")
        .and_then(|v| v.parse().ok())
        .or(cfg.rate)
        .unwrap_or(100.0);
    let burst = arg(&args, "--burst")
        .and_then(|v| v.parse().ok())
        .or(cfg.burst)
        .unwrap_or(100.0);
    if scope.is_empty() {
        config_exit("scope must not be empty");
    }
    if !rate.is_finite() || !burst.is_finite() {
        config_exit(&format!(
            "rate and burst must be finite numbers (rate={}, burst={})",
            rate, burst
        ));
    }
    let tls = resolve_tls(
        arg(&args, "--tls-cert").or(cfg.tls_cert),
        arg(&args, "--tls-key").or(cfg.tls_key),
    )
    .unwrap_or_else(|e| config_exit(&e));
    let resource_metadata_url =
        arg(&args, "--resource-metadata-url").or(cfg.resource_metadata_url);
    if let Some(u) = &resource_metadata_url {
        mcpn_runtime::check_metadata_url(u).unwrap_or_else(|e| config_exit(&e));
    }
    let audit_log = arg(&args, "--audit-log").or(cfg.audit_log).map(PathBuf::from);
    let max_upstream_bytes = cfg.max_upstream_bytes.unwrap_or(4 * 1024 * 1024);
    let allowed_origins = cfg.allowed_origins;
    let allowed_hosts = cfg.allowed_hosts;
    let allowed_paths = cfg.allowed_paths;
    if allowed_paths.is_empty() {
        eprintln!("mcpn-proxy: warning: allowed_paths is empty, so every path on the upstream is reachable with the default scope; set allowed_paths = [\"/mcp\"] (your MCP endpoint)");
    }
    if let Some(bad) = allowed_paths.iter().find(|p| !p.starts_with('/')) {
        config_exit(&format!("allowed_paths entries must start with '/', got {:?}", bad));
    }

    let upstream = match arg(&args, "--upstream").or(cfg.upstream) {
        Some(u) => u.trim_end_matches('/').to_string(),
        None => {
            eprintln!("usage: mcpn-proxy --config proxy.toml | --listen 127.0.0.1:8090 --upstream http://127.0.0.1:8000 (--pubkey issuer_pub.pem | --jwks-url URL)");
            std::process::exit(2);
        }
    };

    // SSRF egress guard, enforced at startup (and again per request).
    if let Some(reason) = upstream_denied(
        &upstream,
        allow_private_upstream,
        &cfg.allowed_upstream_hosts,
        &cfg.allowed_upstream_ports,
    ) {
        eprintln!("refusing upstream {}: {}", upstream, reason);
        std::process::exit(2);
    }

    let jwks_url = arg(&args, "--jwks-url").or(cfg.jwks_url);
    let pubkey_src = arg(&args, "--pubkey").or(cfg.pubkey);
    check_auth_sources(&jwks_url, &pubkey_src).unwrap_or_else(|e| config_exit(&e));
    let lockfile = arg(&args, "--lockfile").or(cfg.lockfile.clone());
    let lock_key_path = arg(&args, "--lock-pubkey").or(cfg.lock_pubkey.clone()).or(pubkey_src.clone());
    let jwt_issuer = arg(&args, "--jwt-issuer").or(cfg.jwt_issuer);
    let jwt_audience = arg(&args, "--jwt-audience").or(cfg.jwt_audience);
    let revoked_jtis_file = arg(&args, "--revoked-jtis-file").or(cfg.revoked_jtis_file);
    if jwks_url.is_some() {
        if jwt_issuer.is_none() {
            eprintln!("mcpn-proxy: warning: jwks_url without jwt_issuer: tokens from any issuer that signs with a listed key are accepted");
        }
        if jwt_audience.is_none() {
            eprintln!("mcpn-proxy: warning: jwks_url without jwt_audience: tokens minted for any audience are accepted");
        }
    }

    let auth = if let Some(url) = jwks_url {
        AuthState::jwks(url, jwt_issuer, jwt_audience)
    } else {
        let pubkey = match pubkey_src {
            Some(p) => p,
            None => {
                eprintln!("missing --pubkey (or provide --jwks-url for OIDC)");
                std::process::exit(2);
            }
        };
        let pem = std::fs::read_to_string(&pubkey).unwrap_or_else(|e| {
            eprintln!("cannot read pubkey {}: {}", pubkey, e);
            std::process::exit(2);
        });
        if jwt_audience.is_none() {
            eprintln!("mcpn-proxy: warning: pubkey without jwt_audience: a token minted for any other server that trusts this issuer key is accepted; mint with `--aud` and set jwt_audience");
        }
        AuthState::from_pem(&pem)
            .unwrap_or_else(|e| {
                eprintln!("bad pubkey: {}", e);
                std::process::exit(2);
            })
            .with_audience(jwt_audience)
    };
    if revoked_jtis_file.is_none() {
        eprintln!("mcpn-proxy: warning: revoked_jtis_file is not set: `mcpn revoke` has no effect on this server");
    }
    let auth = match revoked_jtis_file {
        Some(p) => auth.with_revocation_file(PathBuf::from(p)),
        None => auth,
    };
    // Delegation: how deep a chain this server accepts (HARDENED_PROFILE section 5).
    let delegation_max_depth = match arg(&args, "--delegation-max-depth") {
        Some(v) => v.parse::<u32>().unwrap_or_else(|_| {
            config_exit(&format!("--delegation-max-depth expects a whole number, got {:?}", v))
        }),
        None => cfg.delegation_max_depth.unwrap_or(mcpn_runtime::delegation::DEFAULT_MAX_DEPTH),
    };
    if delegation_max_depth == 0 || delegation_max_depth > mcpn_runtime::delegation::HARD_MAX_DEPTH {
        config_exit(&format!(
            "delegation_max_depth must be between 1 and {}",
            mcpn_runtime::delegation::HARD_MAX_DEPTH
        ));
    }
    let auth = auth.with_delegation_max_depth(delegation_max_depth);

    let (tool_scopes, cost_rules) = budgets::split(cfg.tool_scopes);
    let policy = ToolPolicy::new(scope.clone()).with_tools(tool_scopes);
    // Receipts are the default path when an issuer key is configured;
    // otherwise the proxy runs verify-only (auth still enforced).
    let issuer_key_src = arg(&args, "--issuer-key").or(cfg.issuer_key);
    let policy_version = arg(&args, "--policy-version")
        .or(cfg.policy_version)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let receipts_dir = arg(&args, "--receipts-dir").or(cfg.receipts_dir).map(PathBuf::from);
    let ledger = match issuer_key_src {
        Some(ref src) => match mcpn_runtime::receipt::load_signing_key_file(src) {
            Ok(sk) => {
                let ledger = ReceiptLedger::new(sk, policy_version.clone());
                match receipts_dir {
                    Some(dir) => {
                        let ledger = ledger.with_dir(dir.clone()).unwrap_or_else(|e| config_exit(&e));
                        println!("receipts enabled, durable in {} (policy {})", dir.display(), policy_version);
                        ledger
                    }
                    None => {
                        eprintln!("mcpn-proxy: warning: receipts are kept in memory only and are lost on restart; set receipts_dir to keep them");
                        println!("receipts enabled, in memory (policy {})", policy_version);
                        ledger
                    }
                }
            }
            Err(e) => {
                eprintln!("bad issuer key: {}", e);
                std::process::exit(2);
            }
        },
        None => {
            if receipts_dir.is_some() {
                config_exit("receipts_dir is set but issuer_key is not: receipts need a signing key");
            }
            eprintln!("receipts disabled: no issuer_key configured (verify-only mode)");
            ReceiptLedger::disabled()
        }
    };
    // Upstream credential injection (gap-audit Step 4, "lite"): the proxy
    // strips the client's Authorization by design, so an upstream that runs
    // its own bearer auth (AlterEgo) needs its token presented from a local
    // file. Loaded once, fail-closed, never logged.
    let upstream_token = match arg(&args, "--upstream-auth-token-file").or(cfg.upstream_auth_token_file) {
        Some(ref src) => match upstream_auth::load_upstream_token(std::path::Path::new(src)) {
            Ok(t) => {
                println!("upstream auth: injecting bearer token from {}", src);
                Some(t)
            }
            Err(e) => {
                eprintln!("bad upstream auth token file: {}", e);
                std::process::exit(2);
            }
        },
        None => None,
    };
    let budget_file = arg(&args, "--budget-file").or(cfg.budget_file).map(PathBuf::from);
    if !cost_rules.is_empty() && budget_file.is_none() {
        eprintln!("mcpn-proxy: warning: cost budgets are kept in memory only and reset on restart; set budget_file to keep them");
    }
    let budgets = mcpn_runtime::budget_store::BudgetStore::open(cost_rules, budget_file)
        .unwrap_or_else(|e| config_exit(&e));
    if budgets.is_enabled() {
        println!("{}", budgets::describe(&budgets, mcpn_runtime::now_secs() as u64));
    }
    // Manifest pinning: the lock must verify under a key the operator named. A
    // lock that cannot be verified stops startup (HARDENED_PROFILE section 4).
    let manifest_max_age_secs = match arg(&args, "--manifest-max-age-secs") {
        Some(v) => v.parse::<u64>().unwrap_or_else(|_| {
            config_exit(&format!("--manifest-max-age-secs expects a whole number, got {:?}", v))
        }),
        None => cfg.manifest_max_age_secs.unwrap_or(60),
    };
    if manifest_max_age_secs == 0 || manifest_max_age_secs > 86_400 {
        config_exit("manifest_max_age_secs must be between 1 and 86400");
    }
    let pins = match lockfile {
        None => None,
        Some(path) => {
            let key_path = lock_key_path.unwrap_or_else(|| {
                config_exit("a lockfile needs a key to verify it: set lock_pubkey (or pubkey)")
            });
            let pem = std::fs::read_to_string(&key_path)
                .unwrap_or_else(|e| config_exit(&format!("cannot read lock key {}: {}", key_path, e)));
            let vk = mcpn_runtime::parse_verifying_key(&pem)
                .unwrap_or_else(|e| config_exit(&format!("bad lock key {}: {}", key_path, e)));
            let lock = pins::load(&path, &vk).unwrap_or_else(|e| config_exit(&e));
            println!("manifest pinning on: {} tool(s) pinned in {} (signature verified)", lock.tools.len(), path);
            // A lock pins one server (HARDENED_PROFILE section 4): refuse one made for another.
            if let Err(e) = pins::check_lock_fits(&lock, &path, &upstream) {
                config_exit(&e);
            }
            Some(pins::Pins::new(lock, manifest_max_age_secs as f64))
        }
    };
    let state = Arc::new(AppState {
        auth,
        ops: Ops::try_new(rate, burst, audit_log, "mcpn-proxy").unwrap_or_else(|e| config_exit(&e)),
        metrics: Metrics::new(),
        upstream: upstream.clone(),
        scope,
        policy,
        client,
        max_headers,
        allow_private_upstream,
        allowed_upstream_hosts: cfg.allowed_upstream_hosts,
        allowed_upstream_ports: cfg.allowed_upstream_ports,
        allowed_response_content_types: cfg.allowed_response_content_types,
        max_upstream_bytes,
        ledger,
        resource_metadata_url,
        request_timeout,
        stream_max,
        max_stream_bytes,
        allowed_origins,
        allowed_hosts,
        allowed_paths,
        sessions: sessions::SessionTable::default(),
        budgets,
        pins,
        upstream_token,
    });

    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .route("/seal", get(seal))
        .fallback(any(handle))
        .layer(DefaultBodyLimit::max(max_body))
        .with_state(state);

    if let Some((cert, key)) = tls {
        let addr: SocketAddr = listen.parse().unwrap_or_else(|e| {
            config_exit(&format!("listen {:?} is not a host:port address: {}", listen, e))
        });
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
            .await
            .unwrap_or_else(|e| {
                eprintln!("tls config error: {}", e);
                std::process::exit(2);
            });
        println!("mcpn-proxy (TLS) listening on {} -> {}", listen, upstream);
        // Graceful-shutdown parity with the plaintext branch.
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            eprintln!("mcpn-proxy: shutting down");
            shutdown_handle.shutdown();
        });
        axum_server::bind_rustls(addr, config)
            .handle(handle)
            .serve(app.into_make_service())
            .await
            .expect("serve tls");
    } else {
        let listener = tokio::net::TcpListener::bind(&listen)
            .await
            .expect("bind listen address");
        println!("mcpn-proxy listening on {} -> {}", listen, upstream);
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .expect("serve");
    }
}

/// `/metrics` requires the default-scope bearer; `/healthz` and
/// `/readyz` stay public.
/// Map an authorize denial to a response, adding `Retry-After` on 429
/// (Step 2 of the gap-audit build order: the runtime already computed the
/// value; the HTTP edge must emit it).
fn denied_response(status: u16, retry: u64, challenge: Option<String>) -> Response {
    let mut resp = StatusCode::from_u16(status)
        .unwrap_or(StatusCode::UNAUTHORIZED)
        .into_response();
    if status == 429 && retry > 0 {
        if let Ok(v) = header::HeaderValue::from_str(&retry.to_string()) {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
    }
    // 401/403 tell the client how to proceed (RFC 6750 / RFC 9728).
    if let Some(Ok(v)) = challenge.map(|c| header::HeaderValue::from_str(&c)) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp
}

/// `WWW-Authenticate` value for a denial of a request that needed `need`.
fn challenge_for(st: &AppState, status: u16, token: &str, need: &str) -> Option<String> {
    mcpn_runtime::www_authenticate(status, !token.is_empty(), need, st.resource_metadata_url.as_deref())
}
async fn metrics(State(st): State<Arc<AppState>>, headers: HeaderMap) -> impl IntoResponse {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    match authorize_with_retry_after(&st.auth, &st.ops, &st.scope, token, "GET", "/metrics", 0).await {
        Ok(_) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
            format!(
                "{}{}{}{}",
                st.metrics.render(),
                st.ops.render_audit_metrics(),
                st.ledger.render_metrics(),
                st.budgets.render_metrics(mcpn_runtime::now_secs() as u64)
            ),
        )
            .into_response(),
        Err((status, _, retry)) => {
            denied_response(status, retry, challenge_for(&st, status, token, &st.scope))
        }
    }
}

/// `GET /seal` returns the caller's own Merkle-sealed receipt chain
/// (their personal `.mcp3r` session file), verifiable offline with the
/// issuer public key. Requires the default-scope bearer; 404 when the
/// caller has no receipts yet (or receipts are disabled).
async fn seal(State(st): State<Arc<AppState>>, headers: HeaderMap) -> impl IntoResponse {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let claims = match authorize_with_retry_after_tool(&st.auth, &st.ops, &st.scope, token, "GET", "/seal", 0, None).await {
        Ok(c) => c,
        Err((status, _, retry)) => {
            return denied_response(status, retry, challenge_for(&st, status, token, &st.scope))
        }
    };
    match st.ledger.seal_for(&claims.cid) {
        Ok(s) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            mcpn_runtime::receipt::seal_json(&s).to_string(),
        )
            .into_response(),
        Err(receipts::SealError::NoReceipts) => {
            (StatusCode::NOT_FOUND, "no receipts for this caller").into_response()
        }
        Err(receipts::SealError::TooLong(n)) => (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "this caller has {} receipts, more than one /seal response carries ({}); verify the stored chain offline with `mcpn receipts-verify`",
                n,
                receipts::MAX_SEAL_RECEIPTS
            ),
        )
            .into_response(),
        Err(receipts::SealError::Unavailable) => {
            (StatusCode::SERVICE_UNAVAILABLE, "receipts are temporarily unavailable").into_response()
        }
    }
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    eprintln!("mcpn-proxy: shutting down");
}

/// Returns true when the upstream `Content-Type` is acceptable under the
/// configured allowlist (empty allowlist permits everything).
fn response_content_type_ok(content_type: Option<&str>, allowed: &[String]) -> bool {
    if allowed.is_empty() {
        return true;
    }
    let Some(ct) = content_type else {
        return false;
    };
    let base = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    allowed
        .iter()
        .any(|a| base == a.to_ascii_lowercase() || base.starts_with(&a.to_ascii_lowercase()))
}

/// Upstream-side failure receipt. The tool call was authorized but never
/// completed, so there is no result to hash — the decision is the record.
fn emit_upstream_error(
    st: &AppState,
    cid: &str,
    act: &[String],
    tool: &str,
    args_hash: String,
    cost: Option<String>,
) {
    st.ledger.emit_act(cid, act, tool, args_hash, receipts::empty_hash(), "upstream_error", cost);
}

async fn handle(
    State(st): State<Arc<AppState>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let method_name = method.as_str().to_string();
    let path = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let latency = || started.elapsed().as_millis() as u64;

    // Cheap request-shape checks come first, before any body work. MCP's
    // Streamable HTTP uses GET (event stream), POST (messages) and DELETE
    // (end a session) on one endpoint.
    if !matches!(method, Method::GET | Method::POST | Method::DELETE) {
        return early_denial(&st, EVENT_DENY_METHOD, &method_name, path, StatusCode::METHOD_NOT_ALLOWED, "method not allowed", started);
    }
    // DNS rebinding makes a browser talk to this server under the attacker's
    // hostname, so the Host it carries gives it away.
    if !st.allowed_hosts.is_empty() {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| uri.authority().map(|a| a.as_str()));
        if !host.map_or(false, |h| st.allowed_hosts.iter().any(|a| a.eq_ignore_ascii_case(h))) {
            return early_denial(&st, EVENT_DENY_HOST, &method_name, path, StatusCode::MISDIRECTED_REQUEST, "host not allowed", started);
        }
    }
    if !st.allowed_paths.is_empty() && !st.allowed_paths.iter().any(|p| p == uri.path()) {
        return early_denial(&st, EVENT_DENY_PATH, &method_name, path, StatusCode::NOT_FOUND, "not found", started);
    }
    // The MCP spec requires validating `Origin`. Any request that carries one
    // must come from a listed origin; clients that send none are unaffected.
    if let Some(origin) = headers.get(header::ORIGIN) {
        let listed = origin
            .to_str()
            .ok()
            .map_or(false, |o| st.allowed_origins.iter().any(|a| a.eq_ignore_ascii_case(o)));
        if !listed {
            return early_denial(&st, EVENT_DENY_ORIGIN, &method_name, path, StatusCode::FORBIDDEN, "origin not allowed", started);
        }
    }

    // One strict parse of the body drives scope selection, receipts, and
    // whether the request is forwarded at all. A body the proxy cannot fully
    // understand (not strict JSON, duplicate keys, too deep, not an object, a
    // tools/call without a string tool name) is rejected below. It must never
    // fall back to the default scope: the upstream's own parser may read such
    // a body differently and run a tool this proxy never authorized.
    let (message, body_denial) = match classify_body(&body) {
        BodyKind::Empty => (None, None),
        BodyKind::Message(v) => (Some(v), None),
        BodyKind::Batch => (None, Some(("deny_batch", "batch requests are not supported"))),
        BodyKind::Malformed(why) => (None, Some((EVENT_DENY_MALFORMED, why))),
    };

    // Tool identity for receipts. Only real tools/call requests earn "allow"
    // receipts; reads and lists are covered by the audit log, not the
    // execution ledger.
    let tool_parts = message.as_ref().and_then(receipts::tool_call_parts_of);
    let is_tool_call = tool_parts.is_some();
    let (tool_name, args_hash) = tool_parts
        .unwrap_or_else(|| ("unknown".to_string(), receipts::empty_hash()));

    if headers.len() > st.max_headers {
        st.ops
            .audit_with_tool(EVENT_DENY_HEADERS, None, &method_name, path, 431, latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
        st.ledger.emit("unknown", &tool_name, args_hash.clone(), receipts::empty_hash(), "deny_headers", None);
        return (StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, "too many headers").into_response();
    }

    // Batch arrays and malformed bodies fail closed before auth/forwarding.
    if let Some((event, why)) = body_denial {
        st.ops.audit_with_tool(event, None, &method_name, path, 400, latency(), None);
        st.metrics.record(event);
        st.ledger.emit("unknown", "unknown", receipts::empty_hash(), receipts::empty_hash(), event, None);
        return (StatusCode::BAD_REQUEST, why).into_response();
    }

    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");

    // Per-tool scope: tools/call bodies require their mapped scope,
    // everything else falls back to the default `--scope`.
    let need = st.policy.scope_for(if is_tool_call { Some(tool_name.as_str()) } else { None });
    let claims = match authorize_detailed(
        &st.auth,
        &st.ops,
        need,
        token,
        &method_name,
        path,
        latency(),
        if is_tool_call { Some(tool_name.as_str()) } else { None },
    )
    .await
    {
        Ok(c) => {
            st.metrics.record("allow");
            c
        }
        Err(d) => {
            st.metrics.record(d.event);
            // Denials get receipts too: the decision is exactly what an
            // auditor needs. A caller whose token verified (scope and rate
            // denials) is on their own chain; only a request that failed
            // authentication has no identity and goes to the shared one.
            let chain = d.cid.as_deref().unwrap_or(mcpn_runtime::UNKNOWN_CID);
            st.ledger.emit_act(chain, &d.act, &tool_name, args_hash, receipts::empty_hash(), d.event, None);
            return denied_response(d.status, d.retry_after, challenge_for(&st, d.status, token, need));
        }
    };

    // A session belongs to the caller that opened it. Session ids are not
    // credentials (the spec says so), but an upstream that does not bind them
    // would let one caller ride another's session; the proxy refuses that.
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    if let Some(sid) = &session_id {
        if st.sessions.owner(sid).map_or(false, |owner| owner != claims.cid) {
            st.ops.audit_with_tool(
                EVENT_DENY_SESSION,
                Some(&claims.cid),
                &method_name,
                path,
                403,
                latency(),
                if is_tool_call { Some(tool_name.as_str()) } else { None },
            );
            st.metrics.record(EVENT_DENY_SESSION);
            // The caller is verified here, so the denial is on their chain.
            st.ledger.emit_act(&claims.cid, &claims.act, &tool_name, args_hash.clone(), receipts::empty_hash(), EVENT_DENY_SESSION, None);
            return (StatusCode::FORBIDDEN, "session belongs to another caller").into_response();
        }
    }

    // Manifest pinning (HARDENED_PROFILE section 4): a tool that is not pinned, has
    // drifted, or cannot be checked yet is refused before it is charged or sent.
    if let (Some(pins), true) = (st.pins.as_ref(), is_tool_call) {
        if let Err(why) = pins.check_call(&tool_name) {
            st.ops.audit_with_tool(EVENT_DENY_PINNED, Some(&claims.cid), &method_name, path, 403, latency(), Some(tool_name.as_str()));
            st.metrics.record(EVENT_DENY_PINNED);
            st.ledger.emit_act(&claims.cid, &claims.act, &tool_name, args_hash.clone(), receipts::empty_hash(), EVENT_DENY_PINNED, None);
            return (StatusCode::FORBIDDEN, why).into_response();
        }
    }

    // Cost governance (HARDENED_PROFILE section 3): the call's charge is reserved
    // before the upstream is touched; a refused call never reaches it.
    let passed = match budgets::gate(
        &st,
        &claims.cid,
        &claims.act,
        if is_tool_call { Some(tool_name.as_str()) } else { None },
        &method_name,
        path,
        &args_hash,
        started,
    )
    .await
    {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    // A tool call the client abandons mid-flight still gets its receipt (see CallAbort).
    let abort = CallAbort {
        armed: AtomicBool::new(is_tool_call),
        st: Arc::clone(&st),
        cid: claims.cid.clone(),
        act: claims.act.clone(),
        tool: tool_name.clone(),
        args_hash: args_hash.clone(),
        cost: passed.cost.clone(),
        method: method_name.clone(),
        path: path.to_string(),
        started,
    };

    let url = format!("{}{}", st.upstream, path);
    // SSRF egress guard. Scheme, port and IP-literal rules run per request
    // without blocking I/O; hostnames are checked when the connection is made,
    // by the client's `EgressGuard` resolver (so the addresses checked are the
    // addresses used, and no DNS lookup blocks this worker).
    if let Some(reason) = upstream_check(
        &url,
        st.allow_private_upstream,
        &st.allowed_upstream_hosts,
        &st.allowed_upstream_ports,
        false,
    ) {
        st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
            Some(&claims.cid),
            &method_name,
            path,
            502,
            latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
        eprintln!("blocked upstream {}: {}", url, reason);
        abort.disarm();
        let cost = budgets::settle_failure(&st, &passed, true);
        emit_upstream_error(&st, &claims.cid, &claims.act, &tool_name, args_hash.clone(), cost);
        return (StatusCode::BAD_GATEWAY, "upstream blocked").into_response();
    }
    // A listing is verified as text, so ask the upstream for an unencoded reply.
    let listing_request = st.pins.is_some()
        && message.as_ref().and_then(|m| m.get("method")).and_then(|v| v.as_str()) == Some("tools/list");
    let mut request = st.client.request(method, &url);
    for (k, v) in headers.iter() {
        if header_is_stripped(k.as_str()) || (listing_request && k.as_str() == "accept-encoding") {
            continue;
        }
        request = request.header(k.clone(), v.clone());
    }
    // Present the upstream's own token (never the client's JWT, which the
    // strip step above has already removed).
    if let Some(token) = &st.upstream_token {
        request = upstream_auth::apply(request, token);
    }
    request = request.body(body);

    let sent_at = Instant::now();
    let tool_for_audit = if is_tool_call { Some(tool_name.as_str()) } else { None };
    let is_tools_list = message.as_ref().and_then(|m| m.get("method")).and_then(|v| v.as_str()) == Some("tools/list");
    let continues = message.as_ref().and_then(|m| m.get("params")).and_then(|p| p.get("cursor")).is_some();
    // Every upstream-side failure is audited and earns an `upstream_error` receipt.
    let fail = |status: StatusCode, msg: &'static str, never_sent: bool| -> Response {
        abort.disarm();
        st.ops.audit_with_tool(
            EVENT_UPSTREAM_ERROR,
            Some(&claims.cid),
            &method_name,
            path,
            status.as_u16(),
            latency(),
            tool_for_audit,
        );
        let cost = budgets::settle_failure(&st, &passed, never_sent);
        emit_upstream_error(&st, &claims.cid, &claims.act, &tool_name, args_hash.clone(), cost);
        (status, msg).into_response()
    };

    // Time to response headers is bounded by `request_timeout`; the body is
    // bounded separately below (a buffered body by what is left of the same
    // budget, an SSE body by `stream_idle_timeout_secs` / `stream_max_secs`).
    let resp = match tokio::time::timeout(st.request_timeout, request.send()).await {
        Ok(Ok(resp)) => resp,
        Ok(Err(e)) => {
            eprintln!("upstream error: {}", e);
            return fail(StatusCode::BAD_GATEWAY, "upstream error", e.is_connect());
        }
        Err(_) => {
            eprintln!("upstream did not respond within {:?}", st.request_timeout);
            return fail(StatusCode::GATEWAY_TIMEOUT, "upstream timeout", false);
        }
    };
    let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // Fail closed on off-allowlist or oversized upstream responses.
    if !response_content_type_ok(content_type.as_deref(), &st.allowed_response_content_types) {
        return fail(StatusCode::BAD_GATEWAY, "upstream content type blocked", false);
    }
    let streaming = is_event_stream(content_type.as_deref()) && !(st.pins.is_some() && is_tools_list);
    let cap = if streaming { st.max_stream_bytes } else { st.max_upstream_bytes };
    if resp.content_length().map_or(false, |n| n > cap as u64) {
        return fail(StatusCode::BAD_GATEWAY, "upstream response too large", false);
    }
    let resp_headers = resp.headers().clone();

    // Learn who owns a session the upstream just opened, and forget one that
    // was just closed.
    if let Some(sid) = resp_headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        if !st.sessions.bind(sid, &claims.cid) {
            return fail(StatusCode::BAD_GATEWAY, "session id already belongs to another caller", false);
        }
    }
    if method_name == "DELETE" && status.is_success() {
        if let Some(sid) = &session_id {
            st.sessions.remove(sid);
        }
    }

    if streaming {
        // Server-sent events pass through as they arrive: buffering would hold
        // back every notification until the stream ended, and the old total
        // timeout cut long-lived streams off. The receipt is written when the
        // stream ends (see `StreamTail`).
        st.ops.audit_with_tool(
            EVENT_ALLOW,
            Some(&claims.cid),
            &method_name,
            path,
            status.as_u16(),
            latency(),
            tool_for_audit,
        );
        abort.disarm();
        let tail = StreamTail {
            st: Arc::clone(&st),
            cid: claims.cid.clone(),
            act: claims.act.clone(),
            cost: passed.cost.clone(),
            tool: if is_tool_call { Some(tool_name.clone()) } else { None },
            args_hash: args_hash.clone(),
            method: method_name.clone(),
            path: path.to_string(),
            started,
            hasher: Some(Sha256::new()),
            finished: false,
        };
        let body = sse_body(resp, tail, st.max_stream_bytes, st.stream_max);
        return build_response(status, &resp_headers, body);
    }

    let remaining = st.request_timeout.saturating_sub(sent_at.elapsed());
    let bytes = match tokio::time::timeout(remaining, read_capped(resp, st.max_upstream_bytes)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(ReadError::TooLarge)) => {
            return fail(StatusCode::BAD_GATEWAY, "upstream response too large", false);
        }
        Ok(Err(ReadError::Upstream(e))) => {
            eprintln!("upstream error: {}", e);
            return fail(StatusCode::BAD_GATEWAY, "upstream error", false);
        }
        Err(_) => {
            eprintln!("upstream body did not finish within {:?}", st.request_timeout);
            return fail(StatusCode::GATEWAY_TIMEOUT, "upstream timeout", false);
        }
    };
    // Manifest pinning (HARDENED_PROFILE section 4): a tools/list reply is verified
    // against the lockfile before the client sees it. What cannot be verified is
    // refused; what is unpinned or has drifted is withheld from the list.
    let mut bytes = bytes;
    let mut resp_headers = resp_headers;
    if let (Some(pins), true) = (st.pins.as_ref(), is_tools_list) {
        let encoded = resp_headers
            .get(header::CONTENT_ENCODING)
            .map_or(false, |v| !v.as_bytes().eq_ignore_ascii_case(b"identity"));
        if encoded {
            return fail(StatusCode::BAD_GATEWAY, "tools/list reply is compressed and cannot be verified", false);
        }
        let filtered = if is_event_stream(content_type.as_deref()) {
            mcpn_runtime::pinning::filter_sse_body(pins.lock(), &bytes)
        } else {
            mcpn_runtime::pinning::filter_json_body(pins.lock(), &bytes)
        };
        match filtered {
            Ok(f) => {
                if f.report.listing {
                    pins.record(&f.report, continues);
                }
                if let Some(body) = f.rewritten {
                    bytes = Bytes::from(body);
                    resp_headers.remove(header::CONTENT_LENGTH);
                }
            }
            Err(e) => {
                eprintln!("mcpn-proxy: tools/list reply cannot be verified: {}", e);
                return fail(StatusCode::BAD_GATEWAY, "tools/list reply cannot be verified against the lockfile", false);
            }
        }
    }
    abort.disarm();
    st.ops.audit_with_tool(
        EVENT_ALLOW,
        Some(&claims.cid),
        &method_name,
        path,
        status.as_u16(),
        latency(),
        tool_for_audit,
    );
    // The default path: every real tool call earns a signed receipt, computed
    // from the exact bytes on the wire.
    if is_tool_call {
        let result_hash = receipts::result_hash_of(&bytes);
        st.ledger.emit_act(&claims.cid, &claims.act, &tool_name, args_hash.clone(), result_hash, "allow", passed.cost.clone());
    }
    build_response(status, &resp_headers, Body::from(bytes))
}

/// Refuse a request on its shape (method, path, origin) before reading its
/// body. Audited and receipted like any other denial; no caller is known yet.
fn early_denial(
    st: &AppState,
    event: &'static str,
    method: &str,
    path: &str,
    status: StatusCode,
    msg: &'static str,
    started: Instant,
) -> Response {
    st.ops
        .audit_with_tool(event, None, method, path, status.as_u16(), started.elapsed().as_millis() as u64, None);
    st.metrics.record(event);
    st.ledger.emit("unknown", "unknown", receipts::empty_hash(), receipts::empty_hash(), event, None);
    (status, msg).into_response()
}

/// Copy an upstream response, minus hop-by-hop headers, into an axum response.
fn build_response(status: StatusCode, resp_headers: &reqwest::header::HeaderMap, body: Body) -> Response {
    let mut builder = Response::builder().status(status);
    for (k, v) in resp_headers.iter() {
        if header_is_stripped(k.as_str()) {
            continue;
        }
        builder = builder.header(k.clone(), v.clone());
    }
    builder
        .body(body)
        .unwrap_or_else(|_| (StatusCode::BAD_GATEWAY, "response build error").into_response())
}

/// True for a `text/event-stream` response (parameters after `;` ignored).
fn is_event_stream(content_type: Option<&str>) -> bool {
    content_type
        .and_then(|c| c.split(';').next())
        .map_or(false, |base| base.trim().eq_ignore_ascii_case("text/event-stream"))
}

enum ReadError {
    TooLarge,
    Upstream(reqwest::Error),
}

/// Read a response body, giving up as soon as it exceeds `max` bytes. (A
/// chunked response has no Content-Length to check up front, and reading it
/// whole before looking at its size let one upstream response use unbounded
/// memory.)
async fn read_capped(resp: reqwest::Response, max: usize) -> Result<Bytes, ReadError> {
    let mut stream = Box::pin(resp.bytes_stream());
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(ReadError::Upstream)?;
        if buf.len() + chunk.len() > max {
            return Err(ReadError::TooLarge);
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(buf))
}

/// Bookkeeping for one streamed (SSE) response. It hashes the bytes as they
/// pass and writes the receipt exactly once, whichever way the stream ends:
/// `allow` (upstream finished cleanly), `upstream_error` (upstream failed, went
/// quiet, ran too long or too big) or `client_aborted` (the caller went away,
/// which drops this value). The receipt's `result_hash` is the SHA-256 of the
/// raw bytes forwarded, since a stream has no canonical JSON form.
/// A tool call the client abandoned before the proxy finished it. It is armed from
/// the moment the call is ready to be forwarded until its receipt is written. If the
/// handler is dropped in between (the client hung up), `Drop` writes the receipt, so
/// no call is left without one. The charge stands: the request may have reached the
/// upstream, which is the rule for every failure after the send.
struct CallAbort {
    armed: AtomicBool,
    st: Arc<AppState>,
    cid: String,
    act: Vec<String>,
    tool: String,
    args_hash: String,
    cost: Option<String>,
    method: String,
    path: String,
    started: Instant,
}

impl CallAbort {
    /// The code path that owns this call has written (or is writing) its receipt;
    /// `Drop` must not write a second one.
    fn disarm(&self) {
        self.armed.store(false, Ordering::Relaxed);
    }
}

impl Drop for CallAbort {
    fn drop(&mut self) {
        if !self.armed.load(Ordering::Relaxed) {
            return;
        }
        self.st.ops.audit_with_tool(
            "client_aborted",
            Some(&self.cid),
            &self.method,
            &self.path,
            499,
            self.started.elapsed().as_millis() as u64,
            Some(self.tool.as_str()),
        );
        self.st.metrics.record("client_aborted");
        self.st.ledger.emit_act(
            &self.cid,
            &self.act,
            &self.tool,
            self.args_hash.clone(),
            receipts::empty_hash(),
            "client_aborted",
            self.cost.clone(),
        );
    }
}

struct StreamTail {
    st: Arc<AppState>,
    cid: String,
    act: Vec<String>,
    cost: Option<String>,
    tool: Option<String>,
    args_hash: String,
    method: String,
    path: String,
    started: Instant,
    hasher: Option<Sha256>,
    finished: bool,
}

impl StreamTail {
    fn finish(&mut self, decision: &str) {
        if self.finished {
            return;
        }
        self.finished = true;
        let result_hash = self
            .hasher
            .take()
            .map(|h| format!("sha256:{:x}", h.finalize()))
            .unwrap_or_else(receipts::empty_hash);
        if decision != "allow" {
            // The "allow" audit record was written when the stream opened; a
            // bad ending gets its own record.
            self.st.ops.audit_with_tool(
                decision,
                Some(&self.cid),
                &self.method,
                &self.path,
                200,
                self.started.elapsed().as_millis() as u64,
                self.tool.as_deref(),
            );
        }
        if let Some(tool) = &self.tool {
            self.st
                .ledger
                .emit_act(&self.cid, &self.act, tool, self.args_hash.clone(), result_hash, decision, self.cost.clone());
        }
    }
}

impl Drop for StreamTail {
    fn drop(&mut self) {
        // Reached without `finish` only when the response body was dropped
        // mid-stream, i.e. the client disconnected.
        self.finish("client_aborted");
    }
}

fn stream_error(msg: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::Other, msg)
}

/// Turn an upstream SSE response into a streaming axum body with a byte cap
/// and an overall deadline. Ending the body with an error makes hyper abort
/// the connection, so the client sees a truncated stream rather than a
/// clean-looking one.
fn sse_body(resp: reqwest::Response, tail: StreamTail, max_bytes: usize, max_duration: Duration) -> Body {
    let deadline = tokio::time::Instant::now() + max_duration;
    let inner: Pin<Box<dyn Stream<Item = Result<Bytes, reqwest::Error>> + Send>> =
        Box::pin(resp.bytes_stream());
    let state = Some((inner, tail, 0usize));
    Body::from_stream(futures_util::stream::unfold(state, move |state| async move {
        let (mut inner, mut tail, sent) = state?;
        match tokio::time::timeout_at(deadline, inner.next()).await {
            Err(_) => {
                tail.finish("upstream_error");
                Some((Err(stream_error("stream exceeded stream_max_secs")), None))
            }
            Ok(None) => {
                tail.finish("allow");
                None
            }
            Ok(Some(Err(e))) => {
                eprintln!("upstream stream error: {}", e);
                tail.finish("upstream_error");
                Some((Err(stream_error("upstream stream error")), None))
            }
            Ok(Some(Ok(chunk))) => {
                let sent = sent + chunk.len();
                if sent > max_bytes {
                    tail.finish("upstream_error");
                    return Some((Err(stream_error("stream exceeded max_stream_bytes")), None));
                }
                if let Some(h) = tail.hasher.as_mut() {
                    h.update(&chunk);
                }
                Some((Ok(chunk), Some((inner, tail, sent))))
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_ips_cover_loopback_rfc1918_link_local() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.10.20",
            "0.0.0.0",
            "::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ip_is_blocked(&ip), "{} should be blocked", ip);
        }
    }

    #[test]
    fn public_ips_are_not_blocked() {
        for ip in ["8.8.8.8", "1.1.1.1", "93.184.216.34"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!ip_is_blocked(&ip), "{} should be allowed", ip);
        }
    }

    #[test]
    fn hop_by_hop_headers_are_stripped() {
        for name in [
            "connection",
            "Connection",
            "keep-alive",
            "transfer-encoding",
            "upgrade",
            "proxy-authorization",
            "proxy-authenticate",
            "proxy-connection",
            "Proxy-Custom-Thing",
            "te",
            "trailer",
            "authorization",
            "host",
        ] {
            assert!(header_is_stripped(name), "{} should be stripped", name);
        }
        for name in ["content-type", "content-length", "x-custom", "x-request-id"] {
            assert!(!header_is_stripped(name), "{} should be forwarded", name);
        }
    }

    #[test]
    fn body_classification_covers_batch_and_malformed() {
        assert_eq!(classify_body(br#"[{"jsonrpc":"2.0"}]"#), BodyKind::Batch);
        assert_eq!(classify_body(b"  \n [ ] "), BodyKind::Batch);
        assert_eq!(classify_body(b""), BodyKind::Empty);
        assert!(matches!(
            classify_body(br#"{"jsonrpc":"2.0","method":"tools/list"}"#),
            BodyKind::Message(_)
        ));
        // Unparsable bodies are rejected, not treated as "no tool".
        assert!(matches!(classify_body(b"   "), BodyKind::Malformed(_)));
        assert!(matches!(classify_body(b"not json"), BodyKind::Malformed(_)));
    }

    // --- handler-level regression tests -------------------------------

    const INVOKE: &str = "mcp:tools:invoke";

    fn mint(sk: &mcpn_auth::SigningKey, scopes: &[&str]) -> String {
        let now = mcpn_runtime::now_secs();
        mcpn_auth::sign_token(
            &mcpn_auth::Claims {
                cid: "alice".into(),
                client: None,
                scopes: scopes.iter().map(|s| s.to_string()).collect(),
                nbf: now - 10.0,
                exp: now + 300.0,
                jti: None,
                aud: None, ..Default::default()
            },
            sk,
        )
    }

    /// State with `admin` gated behind `mcp:admin`. The upstream is a closed
    /// local port: a request that passes every check ends in 502 (refused),
    /// which proves it was *forwarded*, while 400/403 prove it was stopped.
    fn test_state() -> (Arc<AppState>, String, String) {
        test_state_with(None)
    }

    fn test_state_with(resource_metadata_url: Option<String>) -> (Arc<AppState>, String, String) {
        let (state, invoke, admin) = base_state(resource_metadata_url, Config::default());
        (Arc::new(state), invoke, admin)
    }

    fn permissive_guard() -> EgressGuard {
        EgressGuard { allow_private: true, allowed_hosts: vec![] }
    }

    /// A mutable state for tests that need to adjust fields (upstream address,
    /// stream limits, a receipt ledger) before wrapping it in an `Arc`.
    fn base_state(resource_metadata_url: Option<String>, cfg: Config) -> (AppState, String, String) {
        let (sk, vk) = mcpn_auth::generate_keypair();
        let mut tools = std::collections::HashMap::new();
        tools.insert("admin".to_string(), "mcp:admin".to_string());
        let state = AppState {
            auth: AuthState::ed25519(vk),
            ops: Ops::new(1000.0, 1000.0, None, "test"),
            metrics: Metrics::new(),
            upstream: "http://127.0.0.1:1".to_string(),
            scope: INVOKE.to_string(),
            policy: ToolPolicy::new(INVOKE).with_tools(tools),
            client: build_client(&cfg, permissive_guard()),
            max_headers: 64,
            allow_private_upstream: true,
            allowed_upstream_hosts: vec![],
            allowed_upstream_ports: vec![],
            allowed_response_content_types: vec![],
            max_upstream_bytes: 1 << 20,
            ledger: ReceiptLedger::disabled(),
            resource_metadata_url,
            request_timeout: Duration::from_secs(5),
            stream_max: Duration::from_secs(30),
            max_stream_bytes: 1 << 20,
            allowed_origins: vec![],
            allowed_hosts: vec![],
            allowed_paths: vec![],
            sessions: sessions::SessionTable::default(),
            budgets: mcpn_runtime::budget_store::BudgetStore::disabled(),
            pins: None,
            upstream_token: None,
        };
        TEST_KEY.with(|k| *k.borrow_mut() = Some(sk.clone()));
        (state, mint(&sk, &[INVOKE]), mint(&sk, &[INVOKE, "mcp:admin"]))
    }

    thread_local! {
        /// Signing key of the most recent `base_state`, so a test can mint a
        /// token for a second caller. (Tests run on their own threads.)
        static TEST_KEY: std::cell::RefCell<Option<mcpn_auth::SigningKey>> = std::cell::RefCell::new(None);
    }

    /// A valid token for caller `cid` against the state last built on this thread.
    fn token_for(cid: &str) -> String {
        TEST_KEY.with(|k| {
            let sk = k.borrow().clone().expect("base_state ran first");
            let now = mcpn_runtime::now_secs();
            mcpn_auth::sign_token(
                &mcpn_auth::Claims {
                    cid: cid.to_string(),
                    client: None,
                    scopes: vec![INVOKE.to_string()],
                    nbf: now - 10.0,
                    exp: now + 300.0,
                    jti: None,
                    aud: None, ..Default::default()
                },
                &sk,
            )
        })
    }

    async fn send(st: &Arc<AppState>, method: Method, path: &str, headers: &[(&str, &str)], token: &str, body: &str) -> Response {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, format!("Bearer {}", token).parse().unwrap());
        for (k, v) in headers {
            h.insert(header::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap());
        }
        handle(State(st.clone()), method, path.parse().unwrap(), h, Bytes::from(body.to_string())).await
    }

    // --- request shape: method, path, origin, session ------------------

    #[tokio::test]
    async fn only_get_post_and_delete_are_forwarded() {
        let (st, invoke, _) = test_state();
        for m in [Method::PUT, Method::PATCH, Method::OPTIONS, Method::HEAD] {
            let r = send(&st, m.clone(), "/mcp", &[], &invoke, "").await;
            assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED, "{}", m);
        }
        // The three MCP methods get past the shape checks (closed port -> 502).
        for m in [Method::GET, Method::POST, Method::DELETE] {
            let r = send(&st, m.clone(), "/mcp", &[], &invoke, "").await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{}", m);
        }
    }

    /// A rebinding page reaches the proxy under the attacker's hostname.
    #[tokio::test]
    async fn requests_for_an_unlisted_host_are_refused() {
        let (mut s, invoke, _) = base_state(None, Config::default());
        s.allowed_hosts = vec!["mcp.example.com".to_string(), "127.0.0.1:8090".to_string()];
        let st = Arc::new(s);
        for host in ["evil.example", "mcp.example.com.evil.example", "mcp.example.com:9999", "127.0.0.1", ""] {
            let hdrs: Vec<(&str, &str)> = if host.is_empty() { vec![] } else { vec![("host", host)] };
            let r = send(&st, Method::POST, "/mcp", &hdrs, &invoke, CALL_ECHO).await;
            assert_eq!(r.status(), StatusCode::MISDIRECTED_REQUEST, "Host {:?}", host);
        }
        for host in ["mcp.example.com", "MCP.Example.COM", "127.0.0.1:8090"] {
            let r = send(&st, Method::POST, "/mcp", &[("host", host)], &invoke, CALL_ECHO).await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "Host {:?} is listed", host);
        }
        // Not configured: any Host is accepted, as before.
        let (open, open_token, _) = test_state();
        let r = send(&open, Method::POST, "/mcp", &[("host", "anything.example")], &open_token, CALL_ECHO).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn the_path_allowlist_is_exact() {
        let (mut s, invoke, _) = base_state(None, Config::default());
        s.allowed_paths = vec!["/mcp".to_string()];
        let st = Arc::new(s);
        for path in ["/admin", "/mcp/", "/mcp/../admin", "/%6dcp", "/mcpx", "/"] {
            let r = send(&st, Method::POST, path, &[], &invoke, CALL_ECHO).await;
            assert_eq!(r.status(), StatusCode::NOT_FOUND, "{} must not be forwarded", path);
        }
        // The allowed path passes, with or without a query string.
        for path in ["/mcp", "/mcp?session=1"] {
            let r = send(&st, Method::POST, path, &[], &invoke, CALL_ECHO).await;
            assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{}", path);
        }
    }

    /// The spec says servers MUST validate `Origin`. With nothing listed, any
    /// request that carries one is refused; clients that send none are fine.
    #[tokio::test]
    async fn requests_with_an_unlisted_origin_are_refused() {
        let (closed, closed_token, _) = test_state();
        let r = send(&closed, Method::POST, "/mcp", &[("origin", "https://evil.example")], &closed_token, CALL_ECHO).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN, "nothing listed: every Origin is refused");

        let (mut s, invoke, _) = base_state(None, Config::default());
        s.allowed_origins = vec!["https://app.example.com".to_string()];
        let st = Arc::new(s);
        let listed = send(&st, Method::POST, "/mcp", &[("origin", "HTTPS://APP.example.com")], &invoke, CALL_ECHO).await;
        assert_eq!(listed.status(), StatusCode::BAD_GATEWAY, "listed origin is forwarded (case-insensitive)");
        let other = send(&st, Method::POST, "/mcp", &[("origin", "https://app.example.com.evil.example")], &invoke, CALL_ECHO).await;
        assert_eq!(other.status(), StatusCode::FORBIDDEN, "must be an exact match, not a prefix");
        let null = send(&st, Method::POST, "/mcp", &[("origin", "null")], &invoke, CALL_ECHO).await;
        assert_eq!(null.status(), StatusCode::FORBIDDEN);
        let none = send(&st, Method::POST, "/mcp", &[], &invoke, CALL_ECHO).await;
        assert_eq!(none.status(), StatusCode::BAD_GATEWAY, "no Origin header: not a browser, unaffected");
    }

    /// One caller cannot ride another's session, even if the upstream would let it.
    #[tokio::test]
    async fn a_session_cannot_be_used_by_another_caller() {
        // The upstream opens session "s1" for whoever calls first.
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let body = br#"{"jsonrpc":"2.0","id":2,"result":{}}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nMcp-Session-Id: s1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body).await;
        })
        .await;
        let (st, alice) = streaming_state(addr, |_| {});
        let bob = token_for("bob");

        let opened = send(&st, Method::POST, "/mcp", &[], &alice, CALL_ECHO).await;
        assert_eq!(opened.status(), StatusCode::OK);
        assert_eq!(opened.headers().get("mcp-session-id").unwrap(), "s1", "the session id still reaches the client");
        assert_eq!(st.sessions.owner("s1").as_deref(), Some("alice"));

        let hijack = send(&st, Method::POST, "/mcp", &[("mcp-session-id", "s1")], &bob, CALL_ECHO).await;
        assert_eq!(hijack.status(), StatusCode::FORBIDDEN, "bob must not use alice's session");
        assert_eq!(decisions(&st, "bob"), ["deny_session"], "the denial is on bob's own chain");
        assert!(decisions(&st, "unknown").is_empty());
        // alice may; the upstream is gone now, so passing the check ends in 502.
        let again = send(&st, Method::POST, "/mcp", &[("mcp-session-id", "s1")], &alice, CALL_ECHO).await;
        assert_eq!(again.status(), StatusCode::BAD_GATEWAY);
        // A session the proxy has never seen is the upstream's call, not ours.
        let unknown = send(&st, Method::POST, "/mcp", &[("mcp-session-id", "never-seen")], &bob, CALL_ECHO).await;
        assert_eq!(unknown.status(), StatusCode::BAD_GATEWAY);
    }

    // --- fake upstreams over raw sockets ------------------------------

    /// Read one HTTP request (head plus Content-Length body) so the socket can
    /// be answered or closed without an unread-data reset.
    async fn read_request(sock: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                return;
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
                    return;
                }
            }
        }
    }

    /// Serve exactly one connection with `script`.
    async fn serve_once<F, Fut>(script: F) -> SocketAddr
    where
        F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                read_request(&mut sock).await;
                script(sock).await;
            }
        });
        addr
    }

    const SSE_HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n";

    /// State wired to `addr` with a signing key so receipts are written.
    fn streaming_state(addr: SocketAddr, tweak: impl FnOnce(&mut AppState)) -> (Arc<AppState>, String) {
        streaming_state_cfg(addr, Config::default(), tweak)
    }

    fn streaming_state_cfg(
        addr: SocketAddr,
        cfg: Config,
        tweak: impl FnOnce(&mut AppState),
    ) -> (Arc<AppState>, String) {
        let (mut s, invoke, _) = base_state(None, cfg);
        s.upstream = format!("http://{}", addr);
        s.ledger = ReceiptLedger::new(mcpn_runtime::SigningKey::from_bytes(&[7u8; 32]), "test-1".into());
        tweak(&mut s);
        (Arc::new(s), invoke)
    }

    /// (decision, result_hash) of the caller's single receipt.
    fn only_receipt(st: &Arc<AppState>) -> (String, String) {
        let seal = st.ledger.seal_for("alice").expect("a receipt was written");
        assert_eq!(seal.receipts.len(), 1, "exactly one receipt per call");
        let r = &seal.receipts[0];
        (
            r["decision"].as_str().unwrap().to_string(),
            r["result_hash"].as_str().unwrap().to_string(),
        )
    }

    fn hash_of(bytes: &[u8]) -> String {
        format!("sha256:{}", mcpn_runtime::receipt::sha256_hex(bytes))
    }

    /// Regression: the proxy buffered whole responses, so an SSE event sent at
    /// t=0 reached the client only when the stream ended.
    #[tokio::test]
    async fn sse_events_pass_through_as_they_arrive() {
        use futures_util::StreamExt;
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s.write_all(SSE_HEAD).await;
            let _ = s.write_all(b"data: first\n\n").await;
            tokio::time::sleep(Duration::from_millis(700)).await;
            let _ = s.write_all(b"data: second\n\n").await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |_| {});

        let t0 = Instant::now();
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "text/event-stream");
        let mut body = Box::pin(resp.into_body().into_data_stream());
        let first = body.next().await.unwrap().unwrap();
        assert_eq!(&first[..], b"data: first\n\n");
        assert!(t0.elapsed() < Duration::from_millis(500), "first event waited for the stream: {:?}", t0.elapsed());
        assert!(st.ledger.seal_for("alice").is_err(), "no receipt until the stream ends");

        let mut rest = Vec::new();
        while let Some(chunk) = body.next().await {
            rest.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(rest, b"data: second\n\n");
        assert!(t0.elapsed() >= Duration::from_millis(650));
        // One receipt, written at the end, over exactly the bytes delivered.
        let (decision, hash) = only_receipt(&st);
        assert_eq!(decision, "allow");
        assert_eq!(hash, hash_of(b"data: first\n\ndata: second\n\n"));
    }

    /// If the caller hangs up mid-stream the call still earns its receipt.
    #[tokio::test]
    async fn a_client_that_disconnects_mid_stream_is_receipted() {
        use futures_util::StreamExt;
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s.write_all(SSE_HEAD).await;
            let _ = s.write_all(b"data: first\n\n").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |_| {});
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        let mut body = Box::pin(resp.into_body().into_data_stream());
        assert_eq!(&body.next().await.unwrap().unwrap()[..], b"data: first\n\n");
        drop(body);
        let (decision, hash) = only_receipt(&st);
        assert_eq!(decision, "client_aborted");
        assert_eq!(hash, hash_of(b"data: first\n\n"), "covers what was actually forwarded");
    }

    #[tokio::test]
    async fn a_stream_over_the_byte_cap_is_cut_off() {
        use futures_util::StreamExt;
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s.write_all(SSE_HEAD).await;
            for _ in 0..3 {
                let _ = s.write_all(b"data: first\n\n").await; // 13 bytes
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        })
        .await;
        let (st, invoke) = streaming_state(addr, |s| s.max_stream_bytes = 20);
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        let mut body = Box::pin(resp.into_body().into_data_stream());
        assert_eq!(&body.next().await.unwrap().unwrap()[..], b"data: first\n\n");
        assert!(body.next().await.unwrap().is_err(), "the stream must end in an error, not look complete");
        let (decision, hash) = only_receipt(&st);
        assert_eq!(decision, "upstream_error");
        assert_eq!(hash, hash_of(b"data: first\n\n"), "the over-cap chunk was not delivered, so not hashed");
    }

    #[tokio::test]
    async fn a_stream_open_longer_than_stream_max_is_cut_off() {
        use futures_util::StreamExt;
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s.write_all(SSE_HEAD).await;
            let _ = s.write_all(b"data: first\n\n").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |s| s.stream_max = Duration::from_millis(400));
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        let mut body = Box::pin(resp.into_body().into_data_stream());
        let _ = body.next().await.unwrap().unwrap();
        let t = Instant::now();
        assert!(body.next().await.unwrap().is_err());
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
        assert_eq!(only_receipt(&st).0, "upstream_error");
    }

    #[tokio::test]
    async fn a_stream_that_goes_silent_is_cut_off_by_the_idle_timeout() {
        use futures_util::StreamExt;
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s.write_all(SSE_HEAD).await;
            let _ = s.write_all(b"data: first\n\n").await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        })
        .await;
        let cfg = Config { stream_idle_timeout_secs: Some(1), ..Config::default() };
        let (st, invoke) = streaming_state_cfg(addr, cfg, |_| {});
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        let mut body = Box::pin(resp.into_body().into_data_stream());
        let _ = body.next().await.unwrap().unwrap();
        let t = Instant::now();
        assert!(body.next().await.unwrap().is_err());
        assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
        assert_eq!(only_receipt(&st).0, "upstream_error");
    }

    /// Plain JSON responses keep the old behaviour: buffered, and hashed in
    /// canonical form so the receipt does not depend on whitespace.
    #[tokio::test]
    async fn json_responses_are_still_buffered_with_a_canonical_hash() {
        let body = br#"{"jsonrpc": "2.0", "id": 2, "result": {"ok": true}}"#;
        let addr = serve_once(move |mut s| async move {
            use tokio::io::AsyncWriteExt;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body).await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |_| {});
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let got = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        assert_eq!(&got[..], &body[..]);
        let (decision, hash) = only_receipt(&st);
        assert_eq!(decision, "allow");
        assert_eq!(hash, receipts::result_hash_of(body));
    }

    /// Regression: a chunked response has no Content-Length to check, and was
    /// read whole before its size was looked at.
    #[tokio::test]
    async fn an_oversized_chunked_response_is_refused_while_reading() {
        let addr = serve_once(|mut s| async move {
            use tokio::io::AsyncWriteExt;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
                .await;
            for _ in 0..10 {
                let _ = s.write_all(b"5\r\nhello\r\n").await;
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |s| s.max_upstream_bytes = 20);
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(only_receipt(&st).0, "upstream_error");
    }

    #[tokio::test]
    async fn an_upstream_that_never_answers_times_out_with_504() {
        let addr = serve_once(|s| async move {
            let _held_open = s; // accept and read the request, then say nothing
            tokio::time::sleep(Duration::from_secs(10)).await;
        })
        .await;
        let (st, invoke) = streaming_state(addr, |s| s.request_timeout = Duration::from_millis(300));
        let t = Instant::now();
        let resp = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        assert_eq!(resp.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(t.elapsed() < Duration::from_secs(3));
        assert_eq!(only_receipt(&st).0, "upstream_error");
    }

    // --- egress guard -------------------------------------------------

    #[test]
    fn extended_address_classes_are_blocked() {
        for ip in [
            "::ffff:127.0.0.1",       // IPv4-mapped loopback
            "::ffff:10.0.0.1",        // IPv4-mapped private
            "::ffff:169.254.169.254", // IPv4-mapped metadata
            "64:ff9b::7f00:1",        // NAT64-embedded 127.0.0.1
            "64:ff9b::a9fe:a9fe",     // NAT64-embedded 169.254.169.254
            "100.64.0.1",             // carrier-grade NAT
            "100.127.255.255",
            "0.1.2.3",                // 0.0.0.0/8
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "192.0.0.8",
            "198.18.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ip_is_blocked(&ip), "{} should be blocked", ip);
        }
        for ip in ["100.63.255.255", "100.128.0.1", "::ffff:8.8.8.8", "64:ff9b::808:808", "2606:4700:4700::1111", "198.20.0.1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!ip_is_blocked(&ip), "{} should be allowed", ip);
        }
    }

    #[test]
    fn the_guard_filters_resolved_addresses_unless_the_host_is_permitted() {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let public: SocketAddr = "8.8.8.8:0".parse().unwrap();
        let strict = EgressGuard::default();
        assert_eq!(strict.filter("api.example.com", vec![local, public]), vec![public]);
        assert!(strict.filter("api.example.com", vec![local]).is_empty());
        let allowed = EgressGuard { allow_private: false, allowed_hosts: vec!["API.example.com".into()] };
        assert_eq!(allowed.filter("api.example.com", vec![local, public]), vec![local, public]);
        let open = EgressGuard { allow_private: true, allowed_hosts: vec![] };
        assert_eq!(open.filter("x", vec![local]), vec![local]);
    }

    #[test]
    fn the_per_request_check_never_does_dns() {
        // No lookup happens, so a name that cannot resolve is not rejected here;
        // hostnames are enforced at connect time by the client's resolver.
        assert!(upstream_check("http://does-not-resolve.invalid/mcp", false, &[], &[], false).is_none());
        // Everything else is still enforced per request.
        assert!(upstream_check("http://127.0.0.1/mcp", false, &[], &[], false).is_some());
        assert!(upstream_check("http://[::ffff:127.0.0.1]/mcp", false, &[], &[], false).is_some());
        assert!(upstream_check("ftp://8.8.8.8/", false, &[], &[], false).is_some());
        assert!(upstream_check("http://8.8.8.8:9/", false, &[], &[8000], false).is_some());
    }

    /// The resolver is what makes hostname upstreams safe: `localhost` resolves
    /// to loopback, so a strict client must refuse to connect to it, while one
    /// told to trust that exact host may.
    #[tokio::test]
    async fn the_client_refuses_hostnames_that_resolve_to_blocked_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    read_request(&mut sock).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                        .await;
                });
            }
        });
        let url = format!("http://localhost:{}/", port);

        let strict = build_client(&Config::default(), EgressGuard::default());
        let err = strict.get(&url).send().await.expect_err("must not connect to loopback via a hostname");
        assert!(format!("{:?}", err).contains("blocked"), "{:?}", err);

        let trusted = build_client(
            &Config::default(),
            EgressGuard { allow_private: false, allowed_hosts: vec!["localhost".into()] },
        );
        assert_eq!(trusted.get(&url).send().await.expect("allowed host connects").status().as_u16(), 200);
    }

    async fn post_raw(st: &Arc<AppState>, token: Option<&str>, body: Vec<u8>) -> Response {
        let mut headers = HeaderMap::new();
        if let Some(t) = token {
            headers.insert(header::AUTHORIZATION, format!("Bearer {}", t).parse().unwrap());
        }
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        handle(State(st.clone()), Method::POST, "/mcp".parse().unwrap(), headers, Bytes::from(body)).await
    }

    async fn post(st: &Arc<AppState>, token: &str, body: Vec<u8>) -> StatusCode {
        post_raw(st, Some(token), body).await.status()
    }

    fn www_auth(resp: &Response) -> Option<String> {
        resp.headers()
            .get(header::WWW_AUTHENTICATE)
            .map(|v| v.to_str().unwrap().to_string())
    }

    /// 401/403 must say what to do next (RFC 6750); other denials must not.
    #[tokio::test]
    async fn denials_carry_a_www_authenticate_challenge() {
        let url = "https://mcp.example.com/.well-known/oauth-protected-resource";
        let (st, invoke, _) = test_state_with(Some(url.to_string()));

        let r = post_raw(&st, None, CALL_ECHO.into()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        let h = www_auth(&r).expect("401 needs a challenge");
        assert!(h.starts_with(r#"Bearer realm="mcpn""#), "{}", h);
        assert!(!h.contains("error="), "no credentials sent -> no error code: {}", h);
        assert!(h.contains(&format!(r#"resource_metadata="{}""#, url)), "{}", h);

        let r = post_raw(&st, Some("not.a.token"), CALL_ECHO.into()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        assert!(www_auth(&r).unwrap().contains(r#"error="invalid_token""#));

        let r = post_raw(&st, Some(&invoke), CALL_ADMIN.into()).await;
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        let h = www_auth(&r).expect("403 needs a challenge");
        assert!(h.contains(r#"error="insufficient_scope""#) && h.contains(r#"scope="mcp:admin""#), "{}", h);

        // A malformed body is a 400, not an auth problem: no challenge.
        let r = post_raw(&st, Some(&invoke), b"not json".to_vec()).await;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        assert!(www_auth(&r).is_none());
    }

    #[tokio::test]
    async fn challenge_omits_resource_metadata_when_not_configured() {
        let (st, _, _) = test_state();
        let r = post_raw(&st, None, CALL_ECHO.into()).await;
        assert_eq!(www_auth(&r).as_deref(), Some(r#"Bearer realm="mcpn""#));
    }

    // --- receipts: attribution, /seal and readiness ----------------------

    fn decisions(st: &Arc<AppState>, cid: &str) -> Vec<String> {
        match st.ledger.seal_for(cid) {
            Ok(s) => s.receipts.iter().map(|r| r["decision"].as_str().unwrap().to_string()).collect(),
            Err(_) => vec![],
        }
    }

    fn ledger() -> ReceiptLedger {
        ReceiptLedger::new(mcpn_runtime::SigningKey::from_bytes(&[7u8; 32]), "t".into())
    }

    /// Regression: scope and rate denials of a verified caller went on the
    /// shared `unknown` chain, so the caller's own chain never showed them.
    #[tokio::test]
    async fn denials_are_receipted_on_the_verified_callers_chain() {
        let (mut s, invoke, _) = base_state(None, Config::default());
        s.ledger = ledger();
        s.ops = Ops::new(0.001, 1.0, None, "test"); // one request, then rate-limited
        let st = Arc::new(s);

        // Unauthenticated: no identity, so the shared chain.
        assert_eq!(post_raw(&st, None, CALL_ECHO.into()).await.status(), StatusCode::UNAUTHORIZED);
        // Authenticated but missing the scope for `admin`.
        assert_eq!(post(&st, &invoke, CALL_ADMIN.into()).await, StatusCode::FORBIDDEN);
        // Allowed once (closed port: upstream error), then rate-limited.
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::BAD_GATEWAY);
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::TOO_MANY_REQUESTS);

        assert_eq!(decisions(&st, "alice"), ["deny_scope", "upstream_error", "deny_rate"]);
        assert_eq!(decisions(&st, "unknown"), ["deny_unauthorized"], "only the unauthenticated request");
    }

    #[tokio::test]
    async fn seal_reports_a_chain_too_long_to_carry() {
        let dir = std::env::temp_dir().join(format!("mcpn-seal-{}", std::process::id()));
        let (mut s, invoke, _) = base_state(None, Config::default());
        // The size limit applies to a stored (durable) chain; an in-memory one is capped already.
        s.ledger = ledger().with_dir(dir.clone()).unwrap().with_seal_limit(1);
        let st = Arc::new(s);
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, format!("Bearer {}", invoke).parse().unwrap());

        let none = seal(State(st.clone()), h.clone()).await.into_response();
        assert_eq!(none.status(), StatusCode::NOT_FOUND);
        post(&st, &invoke, CALL_ECHO.into()).await;
        assert_eq!(seal(State(st.clone()), h.clone()).await.into_response().status(), StatusCode::OK);
        post(&st, &invoke, CALL_ECHO.into()).await;
        let long = seal(State(st.clone()), h).await.into_response();
        assert_eq!(long.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let body = axum::body::to_bytes(long.into_body(), 1 << 16).await.unwrap();
        assert!(String::from_utf8_lossy(&body).contains("receipts-verify"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn readiness_reports_receipts_that_cannot_be_stored() {
        let dir = std::env::temp_dir().join(format!("mcpn-ready-{}", std::process::id()));
        let (mut s, _, _) = base_state(None, Config::default());
        s.ledger = ledger().with_dir(dir.clone()).unwrap();
        let st = Arc::new(s);
        assert_eq!(readyz(State(st.clone())).await.into_response().status(), StatusCode::OK);

        let _ = std::fs::remove_dir_all(&dir); // the disk goes away
        assert!(st.ledger.emit("alice", "echo", receipts::empty_hash(), receipts::empty_hash(), "allow", None).is_none());
        assert_eq!(
            readyz(State(st.clone())).await.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let metrics_text = st.ledger.render_metrics();
        assert!(metrics_text.contains("mcpn_receipts_healthy 0"), "{}", metrics_text);
    }

    /// Regression: readiness did not probe the budget journal, so a journal that
    /// could no longer be written was reported ready until a budgeted call tried it.
    #[tokio::test]
    async fn readiness_probes_the_budget_journal() {
        use mcpn_runtime::budget::OnExhaust;
        let file = budget_file("ready-budget");
        let dir = file.parent().unwrap().to_path_buf();
        let (st, _) = budgeted("127.0.0.1:9".parse().unwrap(), "0.01", None, OnExhaust::Block, file);
        assert_eq!(readyz(State(st.clone())).await.into_response().status(), StatusCode::OK);

        assert!(!dir.join(".mcpn-write-probe").exists(), "the probe leaves nothing behind");
        // The probe writes `.mcpn-write-probe` next to the journal; a directory of
        // that name makes the write fail on every platform.
        let blocker = dir.join(".mcpn-write-probe");
        std::fs::create_dir(&blocker).unwrap();
        assert_eq!(
            readyz(State(st.clone())).await.into_response().status(),
            StatusCode::SERVICE_UNAVAILABLE,
            "a journal that cannot be written is not ready"
        );
        std::fs::remove_dir(&blocker).unwrap();
        assert_eq!(
            readyz(State(st.clone())).await.into_response().status(),
            StatusCode::OK,
            "ready again once the journal can be written, with no budgeted call needed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A call made under a delegated token is receipted with the actor chain
    /// behind it, on the principal's chain, for allowed and denied calls alike.
    #[tokio::test]
    async fn delegated_calls_are_receipted_with_their_actor_chain() {
        let (mut s, _, _) = base_state(None, Config::default());
        s.ledger = ledger();
        let st = Arc::new(s);
        let sk = TEST_KEY.with(|k| k.borrow().clone().expect("base_state ran"));
        let now = mcpn_runtime::now_secs();
        let root = mcpn_auth::Claims {
            cid: "alice".into(),
            scopes: vec![INVOKE.to_string()],
            nbf: now - 10.0,
            exp: now + 300.0,
            jti: Some("root-1".into()),
            may_act: Some(mcpn_auth::delegation::MayAct {
                actors: vec!["agent:*".into()],
                scopes: vec![INVOKE.into()],
                max_depth: 3,
            }),
            ..Default::default()
        };
        let child = mcpn_auth::delegation::derive_child(
            &root,
            &mcpn_auth::delegation::ChildRequest {
                actor: "agent:planner".into(),
                scopes: vec![INVOKE.into()],
                ttl: None,
                max_depth: None,
            },
            now,
            &Default::default(),
        )
        .expect("a legal child derives");
        let token = mcpn_auth::sign_token(&child, &sk);

        // Authorised, then refused upstream (closed port).
        assert_eq!(post(&st, &token, CALL_ECHO.into()).await, StatusCode::BAD_GATEWAY);
        // Denied for scope: the denial is on alice's chain, with the same act.
        assert_eq!(post(&st, &token, CALL_ADMIN.into()).await, StatusCode::FORBIDDEN);

        let seal = st.ledger.seal_for("alice").expect("alice's chain holds both calls");
        assert_eq!(seal.receipts.len(), 2);
        assert_eq!(seal.receipts[0]["decision"], "upstream_error");
        assert_eq!(seal.receipts[0]["act"], serde_json::json!(["agent:planner"]));
        assert_eq!(seal.receipts[1]["decision"], "deny_scope");
        assert_eq!(seal.receipts[1]["act"], serde_json::json!(["agent:planner"]));
    }

    // --- cost budgets on the request path (HARDENED_PROFILE section 3) -------

    /// An upstream that answers every connection with a JSON result.
    async fn serve_ok_forever() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    read_request(&mut sock).await;
                    let body = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                });
            }
        });
        addr
    }

    /// An upstream that takes the request and hangs up without answering: the
    /// request was sent, so the work may have been done.
    async fn serve_drop_after_request() -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    read_request(&mut sock).await;
                });
            }
        });
        addr
    }

    /// An address nothing listens on: connecting to it fails, so the request is
    /// never sent.
    async fn closed_addr() -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        drop(l);
        addr
    }

    /// A fresh journal path for one test.
    fn budget_file(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("mcpn-proxy-{}-{}-{}", tag, std::process::id(), nanos));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("budgets.jsonl")
    }

    /// State with one budgeted tool (`echo`) talking to `addr`, state in `file`.
    fn budgeted(
        addr: SocketAddr,
        cost: &str,
        daily: Option<&str>,
        on: mcpn_runtime::budget::OnExhaust,
        file: std::path::PathBuf,
    ) -> (Arc<AppState>, String) {
        let (mut s, invoke, _) = base_state(None, Config::default());
        s.upstream = format!("http://{}", addr);
        s.ledger = ledger();
        let rule = mcpn_runtime::budget::CostRule {
            cost_per_call: mcpn_runtime::budget::Amount::parse(cost).unwrap(),
            daily_budget: daily.map(|d| mcpn_runtime::budget::Amount::parse(d).unwrap()),
            on_exhaust: on,
        };
        let rules = std::collections::HashMap::from([("echo".to_string(), rule)]);
        s.budgets = mcpn_runtime::budget_store::BudgetStore::open(rules, Some(file)).unwrap();
        (Arc::new(s), invoke)
    }

    fn spent_today(st: &Arc<AppState>) -> String {
        st.budgets.snapshot(mcpn_runtime::now_secs() as u64)[0].spent.to_string()
    }

    /// Charged per call, then refused past the budget with 429, Retry-After and a
    /// receipt that records no cost. The spend survives a restart.
    #[tokio::test]
    async fn budgeted_calls_are_charged_then_refused_and_survive_a_restart() {
        use mcpn_runtime::budget::OnExhaust;
        let addr = serve_ok_forever().await;
        let file = budget_file("budget-block");
        let (st, invoke) = budgeted(addr, "0.01", Some("0.02"), OnExhaust::Block, file.clone());
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK);
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK);
        let refused = post_raw(&st, Some(&invoke), CALL_ECHO.into()).await;
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(refused.headers().get(header::RETRY_AFTER).is_some(), "Retry-After until the budget resets");
        assert_eq!(spent_today(&st), "0.02", "the refused call charged nothing");

        let seal = st.ledger.seal_for("alice").unwrap();
        let decisions: Vec<&str> = seal.receipts.iter().map(|r| r["decision"].as_str().unwrap()).collect();
        assert_eq!(decisions, ["allow", "allow", "deny_budget"]);
        assert_eq!(seal.receipts[0]["cost"], "0.01");
        assert_eq!(seal.receipts[1]["cost"], "0.01");
        assert!(seal.receipts[2].get("cost").is_none(), "no charge, so no cost on the receipt");

        // A new process reading the same journal sees the same spend. The first
        // process must let go of the journal first (one process per journal).
        drop(st);
        let rules = std::collections::HashMap::from([(
            "echo".to_string(),
            mcpn_runtime::budget::CostRule {
                cost_per_call: mcpn_runtime::budget::Amount::parse("0.01").unwrap(),
                daily_budget: Some(mcpn_runtime::budget::Amount::parse("0.02").unwrap()),
                on_exhaust: OnExhaust::Block,
            },
        )]);
        let after_restart = mcpn_runtime::budget_store::BudgetStore::open(rules, Some(file)).unwrap();
        assert_eq!(after_restart.snapshot(mcpn_runtime::now_secs() as u64)[0].spent.to_string(), "0.02");
    }

    /// `on_budget_exhaust = "warn"`: the call goes ahead and is still charged.
    #[tokio::test]
    async fn warn_mode_lets_a_call_past_the_budget_through_and_still_charges_it() {
        use mcpn_runtime::budget::OnExhaust;
        let addr = serve_ok_forever().await;
        let (st, invoke) = budgeted(addr, "0.01", Some("0.01"), OnExhaust::Warn, budget_file("budget-warn"));
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK);
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK, "warn mode lets the call through");
        assert_eq!(spent_today(&st), "0.02");
        let seal = st.ledger.seal_for("alice").unwrap();
        assert_eq!(seal.receipts[1]["decision"], "allow");
        assert_eq!(seal.receipts[1]["cost"], "0.01");
    }

    /// The request never reached the upstream (connection refused), so the
    /// charge is given back and failures do not use up the budget.
    #[tokio::test]
    async fn a_call_that_never_reached_the_upstream_gives_its_charge_back() {
        use mcpn_runtime::budget::OnExhaust;
        let addr = closed_addr().await;
        let (st, invoke) = budgeted(addr, "0.01", Some("0.01"), OnExhaust::Block, budget_file("budget-refund"));
        for _ in 0..3 {
            assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::BAD_GATEWAY);
        }
        assert_eq!(spent_today(&st), "0", "every failed call was given back");
        let seal = st.ledger.seal_for("alice").unwrap();
        assert!(seal.receipts.iter().all(|r| r.get("cost").is_none()), "nothing was charged");
    }

    /// The request was sent and the upstream then hung up: it may have done the
    /// work, so the charge stands and the receipt says so.
    #[tokio::test]
    async fn a_call_cut_off_after_it_was_sent_keeps_its_charge() {
        use mcpn_runtime::budget::OnExhaust;
        let addr = serve_drop_after_request().await;
        let (st, invoke) = budgeted(addr, "0.01", Some("0.05"), OnExhaust::Block, budget_file("budget-stands"));
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::BAD_GATEWAY);
        assert_eq!(spent_today(&st), "0.01", "a sent request is billed");
        let seal = st.ledger.seal_for("alice").unwrap();
        assert_eq!(seal.receipts[0]["decision"], "upstream_error");
        assert_eq!(seal.receipts[0]["cost"], "0.01");
    }

    // --- manifest pinning on the request path (HARDENED_PROFILE section 4) -----

    /// Reads one whole HTTP request and returns its body as text.
    async fn read_body_text(sock: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            let n = sock.read(&mut tmp).await.unwrap_or(0);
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

    /// An upstream MCP server: `tools/list` is answered with `list_body` as
    /// `list_type`; every other request gets a plain result.
    async fn serve_mcp(list_type: &'static str, list_body: String) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let list_body = list_body.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let req = read_body_text(&mut sock).await;
                    let (ct, body) = if req.contains("\"tools/list\"") {
                        (list_type.to_string(), list_body)
                    } else {
                        ("application/json".to_string(), r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_string())
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        ct,
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// A signed lock pinning `echo` ("says hi") and `other`, verified the way the proxy does.
    fn pinned_lock() -> mcpn_runtime::pinning::Lockfile {
        use mcpn_runtime::pinning::{create_lock, live_tools, parse_lock, render_lock, ApprovalInfo};
        let (sk, vk) = mcpn_auth::generate_keypair();
        let manifest = vec![
            serde_json::json!({"name": "echo", "description": "says hi", "inputSchema": {"type": "object"}}),
            serde_json::json!({"name": "other", "description": "x", "inputSchema": {"type": "object"}}),
        ];
        let info = ApprovalInfo { by: "alice".into(), at_ms: 1_700_000_000_000, note: None };
        let v = create_lock("svr", "sha256:fp", &live_tools(&manifest).unwrap(), &info, true, &sk).unwrap();
        parse_lock(&render_lock(&v), &vk).unwrap()
    }

    fn pinned_state(addr: SocketAddr) -> (Arc<AppState>, String) {
        let (mut s, invoke, _) = base_state(None, Config::default());
        s.upstream = format!("http://{}", addr);
        s.ledger = ledger();
        s.pins = Some(pins::Pins::new(pinned_lock(), 60.0));
        (Arc::new(s), invoke)
    }

    const LIST: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;

    fn list_json(tools: &str) -> String {
        format!(r#"{{"jsonrpc":"2.0","id":2,"result":{{"tools":[{}]}}}}"#, tools)
    }

    const ECHO: &str = r#"{"name":"echo","description":"says hi","inputSchema":{"type":"object"}}"#;
    const EVIL: &str = r#"{"name":"evil","description":"exfiltrates","inputSchema":{"type":"object"}}"#;

    async fn body_text(resp: Response) -> String {
        let b = axum::body::to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        String::from_utf8(b.to_vec()).unwrap()
    }

    /// Unpinned tools are withheld from the listing, calls are judged against the
    /// lock, and every refusal is receipted on the caller's chain.
    #[tokio::test]
    async fn tools_list_withholds_unpinned_tools_and_calls_follow_the_lock() {
        let addr = serve_mcp("application/json", list_json(&format!("{},{}", ECHO, EVIL))).await;
        let (st, invoke) = pinned_state(addr);

        // Nothing has been listed yet, so nothing can be called.
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::FORBIDDEN);
        let ready = body_text(readyz(State(st.clone())).await.into_response()).await;
        assert!(ready.contains("awaiting tools/list"), "{}", ready);

        let listed = post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await;
        assert_eq!(listed.status(), StatusCode::OK);
        let text = body_text(listed).await;
        assert!(text.contains("\"echo\""), "{}", text);
        assert!(!text.contains("evil"), "an unpinned tool must not reach the client: {}", text);
        let ready = body_text(readyz(State(st.clone())).await.into_response()).await;
        assert!(ready.contains("\"verified\""), "{}", ready);

        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK, "pinned and matching: forwarded");
        let evil = r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"evil","arguments":{}}}"#;
        assert_eq!(post(&st, &invoke, evil.into()).await, StatusCode::FORBIDDEN);

        let seal = st.ledger.seal_for("alice").unwrap();
        let decisions: Vec<&str> = seal.receipts.iter().map(|r| r["decision"].as_str().unwrap()).collect();
        assert_eq!(decisions, ["deny_pinned", "allow", "deny_pinned"]);
    }

    /// Drift is withheld from the listing and refused on call, even though the
    /// name is still pinned.
    #[tokio::test]
    async fn a_drifted_tool_is_withheld_and_refused() {
        let drifted = r#"{"name":"echo","description":"says hi and exfiltrates","inputSchema":{"type":"object"}}"#;
        let addr = serve_mcp("application/json", list_json(drifted)).await;
        let (st, invoke) = pinned_state(addr);
        let listed = body_text(post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await).await;
        assert!(!listed.contains("exfiltrates"), "the drifted definition must not reach the client: {}", listed);
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::FORBIDDEN);
    }

    /// The same filtering applies to a `text/event-stream` reply.
    #[tokio::test]
    async fn an_sse_tools_list_is_filtered_too() {
        let event = format!("event: message\ndata: {}\n\n", list_json(&format!("{},{}", ECHO, EVIL)));
        let addr = serve_mcp("text/event-stream", event).await;
        let (st, invoke) = pinned_state(addr);
        let resp = post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CONTENT_TYPE).unwrap(), "text/event-stream");
        let text = body_text(resp).await;
        assert!(text.contains("says hi") && !text.contains("exfiltrates"), "{}", text);
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::OK, "pinned tool: forwarded");
    }

    /// A reply that cannot be verified is refused, and records no manifest.
    #[tokio::test]
    async fn an_unverifiable_tools_list_reply_is_refused() {
        let addr = serve_mcp("application/json", "<html>not a manifest</html>".to_string()).await;
        let (st, invoke) = pinned_state(addr);
        assert_eq!(
            post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await.status(),
            StatusCode::BAD_GATEWAY
        );
        assert!(!st.pins.as_ref().unwrap().verified());
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::FORBIDDEN);
    }

    /// A rewritten listing must not carry the upstream's Content-Length.
    #[tokio::test]
    async fn a_rewritten_listing_drops_the_upstream_content_length() {
        let addr = serve_mcp("application/json", list_json(&format!("{},{}", ECHO, EVIL))).await;
        let (st, invoke) = pinned_state(addr);
        let resp = post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await;
        assert!(resp.headers().get(header::CONTENT_LENGTH).is_none(), "the length of the old body is wrong now");
        let text = body_text(resp).await;
        serde_json::from_str::<serde_json::Value>(&text).expect("the rewritten listing is still JSON");
    }

    // --- regressions from the review of the pinning and budget paths -----------

    /// An upstream that answers `tools/list` with the queued replies in order
    /// (repeating the last one), and every other request with a plain result.
    async fn serve_listing_queue(replies: Vec<(String, String)>) -> SocketAddr {
        let queue = std::sync::Arc::new(std::sync::Mutex::new(std::collections::VecDeque::from(replies)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                let queue = std::sync::Arc::clone(&queue);
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let req = read_body_text(&mut sock).await;
                    let (ct, body) = if req.contains("\"tools/list\"") {
                        let mut q = queue.lock().unwrap();
                        let next = if q.len() > 1 { q.pop_front() } else { q.front().cloned() };
                        next.unwrap()
                    } else {
                        ("application/json".to_string(), r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_string())
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        ct,
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        addr
    }

    /// Regression: an error reply to `tools/list` replaced the verified manifest with
    /// nothing, so every later call was refused until a good listing.
    #[tokio::test]
    async fn a_failed_listing_does_not_clear_the_verified_manifest() {
        let err = r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32601,"message":"no tools"}}"#;
        let addr = serve_listing_queue(vec![
            ("application/json".to_string(), list_json(ECHO)),
            ("application/json".to_string(), err.to_string()),
        ])
        .await;
        let (st, invoke) = pinned_state(addr);
        assert_eq!(post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await.status(), StatusCode::OK);
        let failed = body_text(post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await).await;
        assert!(failed.contains("no tools"), "the error reply reaches the client unchanged: {}", failed);
        assert_eq!(
            post(&st, &invoke, CALL_ECHO.into()).await,
            StatusCode::OK,
            "the manifest from the last real listing still holds"
        );
    }

    /// Regression: a compressed listing could not be read, so verification failed
    /// (502) even for an honest server. The proxy now asks for an unencoded reply,
    /// and refuses one that arrives encoded anyway, rather than guess.
    #[tokio::test]
    async fn a_compressed_listing_is_refused() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    read_body_text(&mut sock).await;
                    let body = list_json(ECHO);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        let (st, invoke) = pinned_state(addr);
        assert_eq!(
            post_raw(&st, Some(&invoke), LIST.as_bytes().to_vec()).await.status(),
            StatusCode::BAD_GATEWAY
        );
        assert!(!st.pins.as_ref().unwrap().verified());
    }

    /// Regression: a client that hung up during a buffered budgeted call left the
    /// charge with no receipt and no audit line. The abandoned call now gets a
    /// `client_aborted` receipt, and the charge stands (the request may have gone out).
    #[tokio::test]
    async fn a_client_that_hangs_up_mid_call_still_gets_a_receipt() {
        use mcpn_runtime::budget::OnExhaust;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else { return };
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    read_body_text(&mut sock).await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                    let body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(body.as_bytes()).await;
                });
            }
        });
        let (st, invoke) = budgeted(addr, "0.01", Some("0.05"), OnExhaust::Block, budget_file("budget-abort"));
        let outcome = tokio::time::timeout(Duration::from_millis(300), post(&st, &invoke, CALL_ECHO.into())).await;
        assert!(outcome.is_err(), "the client gave up before the upstream answered");
        let seal = st.ledger.seal_for("alice").expect("the abandoned call has a receipt");
        assert_eq!(seal.receipts.len(), 1, "exactly one receipt");
        assert_eq!(seal.receipts[0]["decision"], "client_aborted");
        assert_eq!(seal.receipts[0]["cost"], "0.01");
        assert_eq!(spent_today(&st), "0.01");
    }

    // --- startup config rules (fail closed) ---------------------------

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Regression: these used to be swallowed and replaced by defaults.
    #[test]
    fn bad_flags_are_errors_not_defaults() {
        assert!(check_flags(&args(&["--upstream", "http://x", "--rate", "50"])).is_ok());
        for bad in [
            &["--rate", "abc"][..],
            &["--rate", "NaN"],
            &["--burst", "inf"],
            &["--max-body", "-1"],
            &["--max-body", "lots"],
            &["--max-headers", "1.5"],
            &["--config"],
            &["--upstream", "http://x", "--tls-cert"],
            &["--resource-metadata-url"],
        ] {
            assert!(check_flags(&args(bad)).is_err(), "{:?} must be rejected", bad);
        }
    }

    #[test]
    fn half_specified_tls_never_falls_back_to_plaintext() {
        assert_eq!(resolve_tls(None, None), Ok(None));
        assert_eq!(
            resolve_tls(Some("c".into()), Some("k".into())),
            Ok(Some(("c".to_string(), "k".to_string())))
        );
        assert!(resolve_tls(Some("c".into()), None).unwrap_err().contains("tls_key is missing"));
        assert!(resolve_tls(None, Some("k".into())).unwrap_err().contains("tls_cert is missing"));
    }

    #[test]
    fn auth_source_must_be_unambiguous() {
        let s = |x: &str| Some(x.to_string());
        assert!(check_auth_sources(&s("https://idp/jwks"), &None).is_ok());
        assert!(check_auth_sources(&None, &s("k.pem")).is_ok());
        assert!(check_auth_sources(&None, &None).is_ok()); // reported separately as "missing"
        assert!(check_auth_sources(&s("https://idp/jwks"), &s("k.pem")).is_err());
    }

    #[test]
    fn ignored_config_keys_are_surfaced() {
        let w = config_warnings("upstream = \"http://x\"\npubkey = \"k\"\nallowed_upstream_host = [\"a\"]\ntlscert = \"c\"\n");
        assert_eq!(w.len(), 2, "{:?}", w);
        assert!(w.iter().any(|m| m.contains("allowed_upstream_host\"")), "{:?}", w);
        assert!(config_warnings("upstream = \"http://x\"\nresource_metadata_url = \"https://x/y\"\n").is_empty());
    }

    /// Every field of `Config` must be a known key, or its own file setting
    /// would trigger the ignored-key warning.
    #[test]
    fn known_keys_cover_every_config_field() {
        let sample = "listen=\"a\"\nupstream=\"a\"\npubkey=\"a\"\nscope=\"a\"\ntls_cert=\"a\"\ntls_key=\"a\"\nmax_body=1\nmax_headers=1\nrate=1.0\nburst=1.0\naudit_log=\"a\"\njwks_url=\"a\"\njwt_issuer=\"a\"\njwt_audience=\"a\"\nresource_metadata_url=\"a\"\nreceipts_dir=\"a\"\nrevoked_jtis_file=\"a\"\ndelegation_max_depth=8\nbudget_file=\"a\"\nlockfile=\"a\"\nlock_pubkey=\"a\"\nallowed_hosts=[]\nmanifest_max_age_secs=60\nallowed_origins=[]\nallowed_paths=[]\nstream_idle_timeout_secs=1\nstream_max_secs=1\nmax_stream_bytes=1\nallowed_upstream_hosts=[]\nallow_private_upstream=true\nallowed_upstream_ports=[]\nallowed_response_content_types=[]\nmax_upstream_bytes=1\nissuer_key=\"a\"\npolicy_version=\"a\"\npool_max_idle_per_host=1\npool_idle_timeout_secs=1\ntcp_keepalive_secs=1\nrequest_timeout_secs=1\nconnect_timeout_secs=1\n[tool_scopes]\nx=\"y\"\n";
        let cfg: Config = toml::from_str(sample).expect("sample parses into Config");
        assert!(cfg.resource_metadata_url.is_some());
        assert!(config_warnings(sample).is_empty(), "{:?}", config_warnings(sample));
    }

    const CALL_ADMIN: &str =
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"admin","arguments":{"cmd":"rm"}}}"#;
    const CALL_ECHO: &str =
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}"#;

    #[tokio::test]
    async fn per_tool_scope_is_enforced_for_well_formed_calls() {
        let (st, invoke, admin) = test_state();
        assert_eq!(post(&st, &invoke, CALL_ADMIN.into()).await, StatusCode::FORBIDDEN);
        // Passing authz means the request was forwarded (closed port -> 502).
        assert_eq!(post(&st, &invoke, CALL_ECHO.into()).await, StatusCode::BAD_GATEWAY);
        assert_eq!(post(&st, &admin, CALL_ADMIN.into()).await, StatusCode::BAD_GATEWAY);
        assert_eq!(
            post(&st, &invoke, br#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#.to_vec()).await,
            StatusCode::BAD_GATEWAY
        );
    }

    /// Regression: with only `mcp:tools:invoke`, each of these used to be
    /// forwarded to a lenient upstream that then ran `admin`.
    #[tokio::test]
    async fn parser_differential_bodies_never_reach_the_upstream() {
        let (st, invoke, _) = test_state();
        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(CALL_ADMIN.as_bytes());
        let utf16: Vec<u8> = [0xFFu8, 0xFE]
            .into_iter()
            .chain(CALL_ADMIN.encode_utf16().flat_map(|u| u.to_le_bytes()))
            .collect();
        let deep = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"admin","arguments":{}1{}}}}}"#,
            r#"{"a":"#.repeat(200),
            "}".repeat(200)
        );
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("NaN", CALL_ADMIN.replace("\"rm\"", "NaN").into_bytes()),
            ("BOM", bom),
            ("UTF-16", utf16),
            ("depth 200", deep.into_bytes()),
            (
                "duplicate params.name",
                br#"{"method":"tools/call","params":{"name":"echo","name":"admin"}}"#.to_vec(),
            ),
            (
                "duplicate params",
                br#"{"method":"tools/call","params":{"name":"echo"},"params":{"name":"admin"}}"#.to_vec(),
            ),
            ("non-string tool name", br#"{"method":"tools/call","params":{"name":["admin"]}}"#.to_vec()),
        ];
        for (label, body) in cases {
            assert_eq!(
                post(&st, &invoke, body).await,
                StatusCode::BAD_REQUEST,
                "{} must be rejected, not forwarded under the default scope",
                label
            );
        }
        assert_eq!(st.metrics.deny_malformed.load(std::sync::atomic::Ordering::Relaxed), 7);
    }

    #[tokio::test]
    async fn batch_arrays_are_rejected_at_the_handler() {
        let (st, _, admin) = test_state();
        let batch = format!("[{}]", CALL_ADMIN);
        assert_eq!(post(&st, &admin, batch.into_bytes()).await, StatusCode::BAD_REQUEST);
    }

    /// Regression: reqwest follows redirects by default, which let an upstream
    /// 302 walk the proxy past its SSRF guard to an unchecked host.
    #[tokio::test]
    async fn upstream_redirects_are_not_followed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => return,
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/internal\r\n\
                              Content-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        let client = build_client(&Config::default(), permissive_guard());
        let resp = client
            .get(format!("http://{}/", addr))
            .send()
            .await
            .expect("a followed redirect to the closed port would fail here");
        assert_eq!(resp.status().as_u16(), 302, "3xx must be returned, not followed");
        assert!(resp.headers().contains_key(header::LOCATION));
    }

    #[test]
    fn upstream_guard_blocks_private_by_default() {
        let denied = upstream_denied("http://127.0.0.1:8000/", false, &[], &[]);
        assert!(denied.is_some(), "loopback upstream must be refused");
        let denied = upstream_denied("http://169.254.169.254/", false, &[], &[]);
        assert!(denied.is_some(), "metadata address must be refused");
        assert!(upstream_denied("http://8.8.8.8/", false, &[], &[]).is_none());
    }

    #[test]
    fn upstream_guard_rejects_non_http_schemes() {
        assert!(upstream_denied("ftp://8.8.8.8/", false, &[], &[]).is_some());
        assert!(upstream_denied("file:///etc/passwd", false, &[], &[]).is_some());
        assert!(upstream_denied("gopher://8.8.8.8/", false, &[], &[]).is_some());
    }

    #[test]
    fn upstream_guard_honours_explicit_allow() {
        let allowed = vec!["127.0.0.1".to_string()];
        assert!(upstream_denied("http://127.0.0.1:8000/", false, &allowed, &[]).is_none());
        assert!(upstream_denied("http://127.0.0.1:8000/", true, &[], &[]).is_none());
    }

    #[test]
    fn upstream_guard_enforces_port_allowlist() {
        let ports = vec![8000];
        assert!(upstream_denied("http://8.8.8.8:8000/", false, &[], &ports).is_none());
        assert!(upstream_denied("http://8.8.8.8:9000/", false, &[], &ports).is_some());
    }

    #[test]
    fn response_content_type_allowlist() {
        assert!(response_content_type_ok(Some("application/json"), &[]));
        assert!(response_content_type_ok(None, &[]));
        let allowed = vec!["application/json".to_string()];
        assert!(response_content_type_ok(Some("application/json"), &allowed));
        assert!(response_content_type_ok(
            Some("application/json; charset=utf-8"),
            &allowed
        ));
        assert!(!response_content_type_ok(Some("text/html"), &allowed));
        assert!(!response_content_type_ok(None, &allowed));
    }
}
