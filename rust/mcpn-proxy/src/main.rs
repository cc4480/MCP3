//! mcpn-proxy: verify MCP-N Bearer [REDACTED] (Ed25519 or JWKS), then reverse-proxy
//! to an upstream MCP server. Hardened: rustls TLS, body/header limits, rate
//! limiting, health probes, SSRF egress guard, and a structured JSON audit log.

use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::Router;
use bytes::Bytes;
use serde::Deserialize;

use mcpn_runtime::{
    authorize_with_retry_after, authorize_with_retry_after_tool, classify_body, AuthState, BodyKind,
    Metrics, Ops, ToolPolicy, EVENT_ALLOW, EVENT_DENY_HEADERS, EVENT_DENY_MALFORMED,
    EVENT_UPSTREAM_ERROR,
};

mod receipts;

use receipts::ReceiptLedger;

#[derive(Debug, Default, Deserialize)]
struct Config {
    listen: Option<String>,
    upstream: Option<String>,
    pubkey: Option<String>,
    scope: Option<String>,
    /// Per-tool scopes: `[tool_scopes] echo = "mcp:tools:invoke"`.
    #[serde(default)]
    tool_scopes: std::collections::HashMap<String, String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
    max_body: Option<usize>,
    max_headers: Option<usize>,
    rate: Option<f64>,
    burst: Option<f64>,
    audit_log: Option<String>,
    jwks_url: Option<String>,
    jwt_issuer: Option<String>,
    jwt_audience: Option<String>,
    /// RFC 9728 protected-resource metadata URL, advertised in the
    /// `WWW-Authenticate` challenge on 401/403. The document itself is hosted
    /// elsewhere; the proxy does not serve it.
    resource_metadata_url: Option<String>,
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
    /// Stamped on every receipt; bump when policy changes. Default: crate version.
    policy_version: Option<String>,
    // --- Client tuning (reqwest pool/timeouts) ---
    pool_max_idle_per_host: Option<usize>,
    pool_idle_timeout_secs: Option<u64>,
    tcp_keepalive_secs: Option<u64>,
    request_timeout_secs: Option<u64>,
    connect_timeout_secs: Option<u64>,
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

/// True for addresses an upstream must never resolve to unless the
/// operator explicitly allows them: loopback, RFC1918 private use,
/// link-local (including the 169.254.169.254 cloud-metadata address),
/// and the unspecified address.
fn ip_is_blocked(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback() || v4.is_private() || v4.is_link_local() || v4.is_unspecified()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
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

/// Fail-closed upstream check. Returns None when `url` may be used,
/// or Some(reason) when it must be refused.
fn upstream_denied(
    url: &str,
    allow_private: bool,
    allowed_hosts: &[String],
    allowed_ports: &[u16],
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
fn build_client(cfg: &Config) -> reqwest::Client {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(cfg.pool_max_idle_per_host.unwrap_or(8))
        .pool_idle_timeout(Duration::from_secs(cfg.pool_idle_timeout_secs.unwrap_or(90)))
        .tcp_keepalive(Duration::from_secs(cfg.tcp_keepalive_secs.unwrap_or(60)))
        .timeout(Duration::from_secs(cfg.request_timeout_secs.unwrap_or(30)))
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
    "--issuer-key",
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
    "resource_metadata_url",
    "allowed_upstream_hosts",
    "allow_private_upstream",
    "allowed_upstream_ports",
    "allowed_response_content_types",
    "max_upstream_bytes",
    "issuer_key",
    "policy_version",
    "pool_max_idle_per_host",
    "pool_idle_timeout_secs",
    "tcp_keepalive_secs",
    "request_timeout_secs",
    "connect_timeout_secs",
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
    let body = serde_json::json!({"status": "ready", "upstream": &st.upstream}).to_string();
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
    let client = build_client(&cfg);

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
    let allow_private_upstream =
        args.iter().any(|a| a == "--allow-private-upstream") || cfg.allow_private_upstream;
    let max_upstream_bytes = cfg.max_upstream_bytes.unwrap_or(4 * 1024 * 1024);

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
    let jwt_issuer = arg(&args, "--jwt-issuer").or(cfg.jwt_issuer);
    let jwt_audience = arg(&args, "--jwt-audience").or(cfg.jwt_audience);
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
        AuthState::from_pem(&pem).unwrap_or_else(|e| {
            eprintln!("bad pubkey: {}", e);
            std::process::exit(2);
        })
    };

    let policy = ToolPolicy::new(scope.clone()).with_tools(cfg.tool_scopes);
    // Receipts are the default path when an issuer key is configured;
    // otherwise the proxy runs verify-only (auth still enforced).
    let issuer_key_src = arg(&args, "--issuer-key").or(cfg.issuer_key);
    let policy_version = arg(&args, "--policy-version")
        .or(cfg.policy_version)
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    let ledger = match issuer_key_src {
        Some(ref src) => match mcpn_runtime::receipt::load_signing_key_file(src) {
            Ok(sk) => {
                println!("receipts enabled (policy {})", policy_version);
                ReceiptLedger::new(sk, policy_version)
            }
            Err(e) => {
                eprintln!("bad issuer key: {}", e);
                std::process::exit(2);
            }
        },
        None => {
            eprintln!("receipts disabled: no issuer_key configured (verify-only mode)");
            ReceiptLedger::disabled()
        }
    };
    let state = Arc::new(AppState {
        auth,
        ops: Ops::new(rate, burst, audit_log, "mcpn-proxy"),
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
            st.metrics.render(),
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
        Some(s) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/json")],
            mcpn_runtime::receipt::seal_json(&s).to_string(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "no receipts for this caller").into_response(),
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
fn emit_upstream_error(st: &AppState, cid: &str, tool: &str, args_hash: String) {
    st.ledger.emit(cid, tool, args_hash, receipts::empty_hash(), "upstream_error", None);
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
    let claims = match authorize_with_retry_after_tool(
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
        Err((status, ev, retry)) => {
            st.metrics.record(ev);
            // Denials get receipts too: the decision is exactly what an
            // auditor needs. No claims exist yet, so the chain is "unknown".
            st.ledger.emit("unknown", &tool_name, args_hash, receipts::empty_hash(), ev, None);
            return denied_response(status, retry, challenge_for(&st, status, token, need));
        }
    };

    let url = format!("{}{}", st.upstream, path);
    // SSRF egress guard, enforced per request as well as at startup
    // (DNS may change between startup and request time).
    if let Some(reason) = upstream_denied(
        &url,
        st.allow_private_upstream,
        &st.allowed_upstream_hosts,
        &st.allowed_upstream_ports,
    ) {
        st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
            Some(&claims.cid),
            &method_name,
            path,
            502,
            latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
        eprintln!("blocked upstream {}: {}", url, reason);
        emit_upstream_error(&st, &claims.cid, &tool_name, args_hash.clone());
        return (StatusCode::BAD_GATEWAY, "upstream blocked").into_response();
    }
    let mut request = st.client.request(method, &url);
    for (k, v) in headers.iter() {
        if header_is_stripped(k.as_str()) {
            continue;
        }
        request = request.header(k.clone(), v.clone());
    }
    request = request.body(body);

    match request.send().await {
        Ok(resp) => {
            let status =
                StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            // Fail closed on oversized or off-allowlist upstream bodies.
            if let Some(len) = resp.content_length() {
                if len > st.max_upstream_bytes as u64 {
                    st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
                        Some(&claims.cid),
                        &method_name,
                        path,
                        502,
                        latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
                    emit_upstream_error(&st, &claims.cid, &tool_name, args_hash.clone());
                    return (StatusCode::BAD_GATEWAY, "upstream response too large")
                        .into_response();
                }
            }
            let content_type = resp
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            if !response_content_type_ok(content_type.as_deref(), &st.allowed_response_content_types)
            {
                st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
                    Some(&claims.cid),
                    &method_name,
                    path,
                    502,
                    latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
                emit_upstream_error(&st, &claims.cid, &tool_name, args_hash.clone());
                return (StatusCode::BAD_GATEWAY, "upstream content type blocked").into_response();
            }
            let resp_headers = resp.headers().clone();
            match resp.bytes().await {
                Ok(bytes) => {
                    if bytes.len() > st.max_upstream_bytes {
                        st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
                            Some(&claims.cid),
                            &method_name,
                            path,
                            502,
                            latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
                        emit_upstream_error(&st, &claims.cid, &tool_name, args_hash.clone());
                        return (StatusCode::BAD_GATEWAY, "upstream response too large")
                            .into_response();
                    }
                    st.ops.audit_with_tool(EVENT_ALLOW,
                        Some(&claims.cid),
                        &method_name,
                        path,
                        status.as_u16(),
                        latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
                    // The default path: every real tool call earns a signed
                    // receipt, computed from the exact bytes on the wire.
                    if is_tool_call {
                        let result_hash = receipts::result_hash_of(&bytes);
                        st.ledger.emit(&claims.cid, &tool_name, args_hash.clone(), result_hash, "allow", None);
                    }
                    let mut builder = Response::builder().status(status);
                    for (k, v) in resp_headers.iter() {
                        if header_is_stripped(k.as_str()) {
                            continue;
                        }
                        builder = builder.header(k.clone(), v.clone());
                    }
                    builder.body(Body::from(bytes)).unwrap_or_else(|_| {
                        (StatusCode::BAD_GATEWAY, "response build error").into_response()
                    })
                }
                Err(e) => {
                    st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
                        Some(&claims.cid),
                        &method_name,
                        path,
                        502,
                        latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
                    emit_upstream_error(&st, &claims.cid, &tool_name, args_hash.clone());
                    eprintln!("upstream error: {}", e);
                    (StatusCode::BAD_GATEWAY, "upstream error").into_response()
                }
            }
        }
        Err(e) => {
            st.ops.audit_with_tool(EVENT_UPSTREAM_ERROR,
                Some(&claims.cid),
                &method_name,
                path,
                502,
                latency(), if is_tool_call { Some(tool_name.as_str()) } else { None });
            emit_upstream_error(&st, &claims.cid, &tool_name, args_hash);
            eprintln!("upstream error: {}", e);
            (StatusCode::BAD_GATEWAY, "upstream error").into_response()
        }
    }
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
            client: build_client(&Config::default()),
            max_headers: 64,
            allow_private_upstream: true,
            allowed_upstream_hosts: vec![],
            allowed_upstream_ports: vec![],
            allowed_response_content_types: vec![],
            max_upstream_bytes: 1 << 20,
            ledger: ReceiptLedger::disabled(),
            resource_metadata_url,
        };
        (Arc::new(state), mint(&sk, &[INVOKE]), mint(&sk, &[INVOKE, "mcp:admin"]))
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
        let sample = "listen=\"a\"\nupstream=\"a\"\npubkey=\"a\"\nscope=\"a\"\ntls_cert=\"a\"\ntls_key=\"a\"\nmax_body=1\nmax_headers=1\nrate=1.0\nburst=1.0\naudit_log=\"a\"\njwks_url=\"a\"\njwt_issuer=\"a\"\njwt_audience=\"a\"\nresource_metadata_url=\"a\"\nallowed_upstream_hosts=[]\nallow_private_upstream=true\nallowed_upstream_ports=[]\nallowed_response_content_types=[]\nmax_upstream_bytes=1\nissuer_key=\"a\"\npolicy_version=\"a\"\npool_max_idle_per_host=1\npool_idle_timeout_secs=1\ntcp_keepalive_secs=1\nrequest_timeout_secs=1\nconnect_timeout_secs=1\n[tool_scopes]\nx=\"y\"\n";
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
        let client = build_client(&Config::default());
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
