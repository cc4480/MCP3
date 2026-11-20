//! MCP-N native Rust MCP server (rmcp). stdio by default, or Streamable HTTP
//! with TLS and mcpn-auth (Ed25519 or JWKS) mounted directly.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Router,
};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        GetPromptRequestParams, GetPromptResponse, GetPromptResult, ListPromptsResult,
        ListResourcesResult, PaginatedRequestParams, Prompt, PromptArgument, PromptMessage,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
        ResourceContents, Role, ServerCapabilities, ServerConfig,
    },
    schemars,
    transport::streamable_http_server::{
        session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
    },
    tool, tool_handler, tool_router, RoleServer, ServerHandler, ServiceExt,
};

use mcpn_runtime::{
    authorize_with_retry_after_tool, scopes::tool_name_from_body, AuthState, Ops, EVENT_ALLOW,
    EVENT_DENY_HEADERS,
};

/// Hard cap on extractor-driven request bodies: 4 MiB.
///
/// Applied to the whole router as a `DefaultBodyLimit`. It bounds any handler
/// that reads the body through `Bytes`/`String`/`Json`/`Form` (and extractors
/// built on them). It is *not* a stream-destroying size limiter: the layer only
/// records the limit in request extensions, so chunked bodies and server-sent
/// event responses keep streaming exactly as before.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Maximum number of request header fields accepted before the auth layer gives up.
///
/// A request carrying more than this many header fields is refused with `431`
/// (Request Header Fields Too Large) and audited as `deny_headers` *before* any
/// token verification work is spent on it.
const MAX_REQUEST_HEADERS: usize = 64;

/// Body of the unauthenticated readiness probe (`/readyz`).
const READYZ_BODY: &str = "{\"status\":\"ready\"}";

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct EchoRequest {
    #[schemars(description = "the message to echo")]
    pub msg: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
pub struct AddRequest {
    #[schemars(description = "the left hand side number")]
    pub a: f64,
    #[schemars(description = "the right hand side number")]
    pub b: f64,
}

#[derive(Debug, Clone)]
pub struct McpN {
    tool_router: ToolRouter<Self>,
}

impl McpN {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }
}

impl Default for McpN {
    fn default() -> Self {
        Self::new()
    }
}

#[tool_router]
impl McpN {
    #[tool(description = "Echo back the input message")]
    fn echo(&self, Parameters(EchoRequest { msg }): Parameters<EchoRequest>) -> String {
        serde_json::json!({"echo": msg}).to_string()
    }

    #[tool(description = "Add two numbers a and b")]
    fn add(&self, Parameters(AddRequest { a, b }): Parameters<AddRequest>) -> String {
        serde_json::json!({"sum": a + b}).to_string()
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for McpN {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_resources()
                .enable_prompts()
                .build(),
        )
        .with_instructions("MCP-N native Rust server: echo, add, info resource, greet prompt.")
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, rmcp::ErrorData> {
        Ok(ListResourcesResult::with_all_items(vec![
            Resource::new("mcpn://info", "info")
                .with_description("MCP-N server information")
                .with_mime_type("text/plain"),
        ]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, rmcp::ErrorData> {
        let body = "MCP-N: a native Rust MCP server with Ed25519/OIDC auth.";
        Ok(ReadResourceResponse::Complete(ReadResourceResult::new(
            vec![ResourceContents::text(body, request.uri)],
        )))
    }

    async fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, rmcp::ErrorData> {
        Ok(ListPromptsResult::with_all_items(vec![Prompt::new(
            "greet",
            Some("Greet someone"),
            Some(vec![PromptArgument::new("name").with_required(true)]),
        )]))
    }

    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, rmcp::ErrorData> {
        let name = request
            .arguments
            .as_ref()
            .and_then(|m| m.get("name"))
            .and_then(|v| v.as_str())
            .unwrap_or("world")
            .to_string();
        let text = format!("Say hello to {} and introduce MCP-N.", name);
        Ok(GetPromptResponse::Complete(GetPromptResult::new(
            vec![PromptMessage::new_text(Role::User, text)],
        )))
    }
}

struct AppState {
    auth: AuthState,
    ops: Ops,
    scope: String,
    resource_metadata_url: Option<String>,
}

/// Unauthenticated readiness probe.
///
/// Deliberately public and separate from `/healthz`: liveness says the process
/// is up, readiness says it is serving requests. It touches no state and takes no
/// arguments, so it stays cheap enough for a load balancer to poll.
async fn readyz() -> Response {
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "application/json")],
        READYZ_BODY,
    )
        .into_response()
}

async fn require_auth(
    State(st): State<Arc<AppState>>,
    req: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let method = req.method().as_str().to_string();
    let path = req.uri().path().to_string();
    let elapsed = || started.elapsed().as_millis() as u64;

    // Header-flood guard: refuse oversized header blocks with 431 and an audit
    // record before any token parsing or signature verification is attempted.
    // The count is the number of header fields as parsed by hyper/axum.
    let header_count = req.headers().len();
    if header_count > MAX_REQUEST_HEADERS {
        st.ops
            .audit_with_tool(EVENT_DENY_HEADERS, None, &method, &path, 431, elapsed(), None);
        return StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response();
    }

    // Tool identity for the audit record (Step 1): for bounded,
    // known-length POST bodies the body may be read once and put back;
    // streaming or oversized bodies are left untouched (tool stays null).
    let mut req = req;
    let mut tool: Option<String> = None;
    if method == "POST" {
        let bounded = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
            .map(|n| n <= MAX_BODY_BYTES)
            .unwrap_or(false);
        if bounded {
            let (parts, body) = req.into_parts();
            match axum::body::to_bytes(body, MAX_BODY_BYTES).await {
                Ok(bytes) => {
                    tool = tool_name_from_body(&bytes);
                    req = Request::from_parts(parts, axum::body::Body::from(bytes));
                }
                Err(_) => {
                    req = Request::from_parts(parts, axum::body::Body::empty());
                }
            }
        }
    }
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .unwrap_or("");
    let token_presented = !token.is_empty();

    match authorize_with_retry_after_tool(&st.auth, &st.ops, &st.scope, token, &method, &path, elapsed(), tool.as_deref()).await {
        Ok(claims) => {
            let resp = next.run(req).await;
            st.ops
                .audit_with_tool(EVENT_ALLOW, Some(&claims.cid), &method, &path, resp.status().as_u16(), elapsed(), tool.as_deref());
            resp
        }
        Err((status, _, retry)) => {
            let mut resp = StatusCode::from_u16(status)
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
                .into_response();
            if status == 429 && retry > 0 {
                if let Ok(v) = header::HeaderValue::from_str(&retry.to_string()) {
                    resp.headers_mut().insert(header::RETRY_AFTER, v);
                }
            }
            // 401/403 tell the client how to proceed (RFC 6750 / RFC 9728).
            let challenge = mcpn_runtime::www_authenticate(
                status,
                token_presented,
                &st.scope,
                st.resource_metadata_url.as_deref(),
            );
            if let Some(Ok(v)) = challenge.map(|c| header::HeaderValue::from_str(&c)) {
                resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
            }
            resp
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // An unrecognised transport is an error, never a silent fall back to stdio.
    let transport = value(&args, "--transport")
        .unwrap_or_else(|e| config_exit(&e))
        .unwrap_or_else(|| "stdio".to_string());
    match transport.as_str() {
        "http" => run_http(&args).await,
        "stdio" => run_stdio().await,
        other => config_exit(&format!("--transport must be `stdio` or `http`, got {:?}", other)),
    }
}

async fn run_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let service = McpN::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}

/// Report an invalid configuration and exit 2 (the same code `mcpn-proxy` and
/// `mcpn config-check` use). Misconfiguration must stop the server: starting
/// anyway on defaults can mean plaintext HTTP or a different auth setup than
/// the operator asked for.
fn config_exit(msg: &str) -> ! {
    eprintln!("mcpn-core: {}", msg);
    std::process::exit(2);
}

/// Keys `mcpn-core` reads from its config file.
const KNOWN_KEYS: &[&str] = &[
    "listen",
    "scope",
    "rate",
    "burst",
    "audit_log",
    "pubkey",
    "jwks_url",
    "jwt_issuer",
    "jwt_audience",
    "tls_cert",
    "tls_key",
    "resource_metadata_url",
    "revoked_jtis_file",
    "delegation_max_depth",
];

#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
    resource_metadata_url: Option<String>,
    /// File of revoked token ids, appended to by `mcpn revoke`.
    revoked_jtis_file: Option<String>,
    /// Longest delegation chain accepted (1 to 32, default 8).
    delegation_max_depth: Option<u32>,
    listen: Option<String>,
    scope: Option<String>,
    rate: Option<f64>,
    burst: Option<f64>,
    audit_log: Option<String>,
    pubkey: Option<String>,
    jwks_url: Option<String>,
    jwt_issuer: Option<String>,
    jwt_audience: Option<String>,
    tls_cert: Option<String>,
    tls_key: Option<String>,
}

#[derive(Debug)]
enum AuthSource {
    /// Local Ed25519 issuer key; `audience` is what tokens must be minted for.
    Pubkey { path: String, audience: Option<String> },
    Jwks {
        url: String,
        issuer: Option<String>,
        audience: Option<String>,
    },
}

/// Fully resolved HTTP-mode settings (CLI flags override the config file).
#[derive(Debug)]
struct HttpSettings {
    listen: String,
    scope: String,
    rate: f64,
    burst: f64,
    audit_log: Option<std::path::PathBuf>,
    auth: AuthSource,
    /// `(cert, key)`; `None` means plaintext HTTP was asked for explicitly.
    tls: Option<(String, String)>,
    /// RFC 9728 metadata URL advertised in `WWW-Authenticate` on 401/403.
    resource_metadata_url: Option<String>,
    revoked_jtis_file: Option<String>,
    /// Longest delegation chain accepted (1 to 32).
    delegation_max_depth: u32,
}

/// Value of `--name VALUE`. A flag with no value is an error rather than being
/// silently treated as absent.
fn value(args: &[String], name: &str) -> Result<Option<String>, String> {
    match args.iter().position(|a| a == name) {
        None => Ok(None),
        Some(i) => match args.get(i + 1) {
            Some(v) => Ok(Some(v.clone())),
            None => Err(format!("{} requires a value", name)),
        },
    }
}

/// Value of a numeric flag. An unparsable number is an error, not "use the
/// default".
fn number(args: &[String], name: &str) -> Result<Option<f64>, String> {
    match value(args, name)? {
        None => Ok(None),
        Some(v) => match v.parse::<f64>() {
            Ok(n) if n.is_finite() => Ok(Some(n)),
            _ => Err(format!("{} expects a finite number, got {:?}", name, v)),
        },
    }
}

/// Warnings for config keys this server ignores. Returned (not printed) so the
/// caller decides how to surface them.
fn config_warnings(text: &str) -> Vec<String> {
    let Ok(toml::Value::Table(table)) = toml::from_str::<toml::Value>(text) else {
        return Vec::new();
    };
    table
        .keys()
        .filter(|k| !KNOWN_KEYS.contains(&k.as_str()))
        .map(|k| {
            if k == "tool_scopes" {
                "tool_scopes is ignored: mcpn-core enforces only `scope` for every tool; \
                 per-tool scopes require mcpn-proxy"
                    .to_string()
            } else {
                format!("unknown field {:?} is ignored", k)
            }
        })
        .collect()
}

/// Load the optional `--config` file. If the operator asked for a config and it
/// cannot be read or parsed, that is an error: falling back to defaults here
/// used to drop TLS and auth settings silently and serve plaintext HTTP.
fn load_file_config(args: &[String]) -> Result<FileConfig, String> {
    let Some(path) = value(args, "--config")? else {
        return Ok(FileConfig::default());
    };
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read config {}: {}", path, e))?;
    let file: FileConfig =
        toml::from_str(&text).map_err(|e| format!("invalid config {}: {}", path, e))?;
    for w in config_warnings(&text) {
        eprintln!("mcpn-core: warning: {}", w);
    }
    Ok(file)
}

/// Merge CLI flags over the config file and validate the result. Every
/// ambiguous or half-specified setting is an error.
fn resolve_settings(args: &[String], file: FileConfig) -> Result<HttpSettings, String> {
    let listen = value(args, "--listen")?
        .or(file.listen)
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let scope = value(args, "--scope")?
        .or(file.scope)
        .unwrap_or_else(|| "mcp:tools:invoke".to_string());
    if scope.is_empty() {
        return Err("scope must not be empty".to_string());
    }
    let rate = number(args, "--rate")?.or(file.rate).unwrap_or(100.0);
    let burst = number(args, "--burst")?.or(file.burst).unwrap_or(100.0);
    if !rate.is_finite() || !burst.is_finite() {
        return Err(format!(
            "rate and burst must be finite numbers (rate={}, burst={})",
            rate, burst
        ));
    }
    let audit_log = value(args, "--audit-log")?
        .or(file.audit_log)
        .map(std::path::PathBuf::from);

    let jwks_url = value(args, "--jwks-url")?.or(file.jwks_url);
    let pubkey = value(args, "--pubkey")?.or(file.pubkey);
    let auth = match (jwks_url, pubkey) {
        (Some(_), Some(_)) => {
            return Err(
                "both a pubkey and a jwks_url are configured; set exactly one".to_string()
            )
        }
        (Some(url), None) => AuthSource::Jwks {
            url,
            issuer: value(args, "--jwt-issuer")?.or(file.jwt_issuer),
            audience: value(args, "--jwt-audience")?.or(file.jwt_audience),
        },
        (None, Some(path)) => AuthSource::Pubkey {
            path,
            audience: value(args, "--jwt-audience")?.or(file.jwt_audience),
        },
        (None, None) => {
            return Err("usage: mcpn-core --transport http --listen 127.0.0.1:8080 \
                        (--pubkey issuer_pub.pem | --jwks-url URL)"
                .to_string())
        }
    };

    let tls = match (
        value(args, "--tls-cert")?.or(file.tls_cert),
        value(args, "--tls-key")?.or(file.tls_key),
    ) {
        (Some(cert), Some(key)) => Some((cert, key)),
        (None, None) => None,
        (Some(_), None) => {
            return Err("tls_cert is set but tls_key is missing; refusing to fall back to \
                        plaintext HTTP"
                .to_string())
        }
        (None, Some(_)) => {
            return Err("tls_key is set but tls_cert is missing; refusing to fall back to \
                        plaintext HTTP"
                .to_string())
        }
    };

    let resource_metadata_url =
        value(args, "--resource-metadata-url")?.or(file.resource_metadata_url);
    if let Some(u) = &resource_metadata_url {
        mcpn_runtime::check_metadata_url(u)?;
    }

    let delegation_max_depth = match value(args, "--delegation-max-depth")? {
        Some(v) => v
            .parse::<u32>()
            .map_err(|_| format!("--delegation-max-depth expects a whole number, got {:?}", v))?,
        None => file.delegation_max_depth.unwrap_or(mcpn_runtime::delegation::DEFAULT_MAX_DEPTH),
    };
    if delegation_max_depth == 0 || delegation_max_depth > mcpn_runtime::delegation::HARD_MAX_DEPTH {
        return Err(format!(
            "delegation_max_depth must be between 1 and {}",
            mcpn_runtime::delegation::HARD_MAX_DEPTH
        ));
    }

    Ok(HttpSettings {
        listen,
        scope,
        rate,
        burst,
        audit_log,
        auth,
        tls,
        resource_metadata_url,
        revoked_jtis_file: value(args, "--revoked-jtis-file")?.or(file.revoked_jtis_file),
        delegation_max_depth,
    })
}

async fn run_http(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let settings = load_file_config(args)
        .and_then(|file| resolve_settings(args, file))
        .unwrap_or_else(|e| config_exit(&e));

    let auth = match &settings.auth {
        AuthSource::Jwks {
            url,
            issuer,
            audience,
        } => AuthState::jwks(url.clone(), issuer.clone(), audience.clone()),
        AuthSource::Pubkey { path, audience } => {
            let pem = std::fs::read_to_string(path)
                .unwrap_or_else(|e| config_exit(&format!("cannot read pubkey {}: {}", path, e)));
            if audience.is_none() {
                eprintln!("mcpn-core: warning: pubkey without jwt_audience: a token minted for any other server that trusts this issuer key is accepted; mint with `--aud` and set jwt_audience");
            }
            AuthState::from_pem(&pem)
                .unwrap_or_else(|e| config_exit(&format!("bad pubkey {}: {}", path, e)))
                .with_audience(audience.clone())
        }
    };
    if settings.revoked_jtis_file.is_none() {
        eprintln!("mcpn-core: warning: revoked_jtis_file is not set: `mcpn revoke` has no effect on this server");
    }
    let auth = match &settings.revoked_jtis_file {
        Some(p) => auth.with_revocation_file(std::path::PathBuf::from(p)),
        None => auth,
    };
    let auth = auth.with_delegation_max_depth(settings.delegation_max_depth);

    let service: StreamableHttpService<McpN, LocalSessionManager> = StreamableHttpService::new(
        || Ok(McpN::new()),
        Default::default(),
        StreamableHttpServerConfig::default().with_json_response(true),
    );

    let state = Arc::new(AppState {
        auth,
        ops: Ops::try_new(
            settings.rate,
            settings.burst,
            settings.audit_log.clone(),
            "mcpn-core",
        )
        .unwrap_or_else(|e| config_exit(&e)),
        scope: settings.scope.clone(),
        resource_metadata_url: settings.resource_metadata_url.clone(),
    });

    let protected = Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));
    let app = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .merge(protected)
        // Bound request bodies at 4 MiB for every route registered above. The
        // layer only stashes the limit in request extensions, so streaming
        // bodies and SSE responses are unaffected; it is applied last so it
        // covers the public probes and the nested /mcp service alike.
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES));

    let listen = settings.listen;
    if let Some((cert, key)) = &settings.tls {
        let addr: SocketAddr = listen.parse().unwrap_or_else(|e| {
            config_exit(&format!("listen {:?} is not a host:port address: {}", listen, e))
        });
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(cert, key)
            .await
            .unwrap_or_else(|e| {
                config_exit(&format!("cannot load TLS cert/key ({}, {}): {}", cert, key, e))
            });
        println!("mcpn-core (https) listening on {} -> /mcp", listen);
        axum_server::bind_rustls(addr, config)
            .serve(app.into_make_service())
            .await?;
    } else {
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        println!("mcpn-core (http) listening on {} -> /mcp", listen);
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn temp_file(tag: &str, contents: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "mcpn-core-{}-{}-{}.toml",
            tag,
            std::process::id(),
            nanos
        ));
        std::fs::write(&path, contents).expect("write temp config");
        path
    }

    fn load(list: &[&str]) -> Result<HttpSettings, String> {
        let a = args(list);
        load_file_config(&a).and_then(|f| resolve_settings(&a, f))
    }

    /// Regression: any problem reading or parsing `--config` used to be
    /// swallowed (`.ok()` ... `unwrap_or_default()`), so the server started on
    /// defaults: no TLS, port 8080, default scope.
    #[test]
    fn unreadable_or_invalid_config_is_an_error() {
        let missing = load(&["--config", "definitely/not/here.toml"]).unwrap_err();
        assert!(missing.contains("cannot read config"), "{}", missing);

        let broken = temp_file("broken", "listen = \"127.0.0.1:9000\"\ntls_cert = [oops\n");
        let err = load(&["--config", broken.to_str().unwrap()]).unwrap_err();
        assert!(err.contains("invalid config"), "{}", err);
        let _ = std::fs::remove_file(&broken);

        // A wrong type is an error too, not "ignore the field".
        let typed = temp_file("typed", "pubkey = \"k.pem\"\nrate = \"fast\"\n");
        let err = load(&["--config", typed.to_str().unwrap()]).unwrap_err();
        assert!(err.contains("invalid config"), "{}", err);
        let _ = std::fs::remove_file(&typed);

        // `--config` with nothing after it is not "no config".
        let err = load(&["--pubkey", "k.pem", "--config"]).unwrap_err();
        assert!(err.contains("--config requires a value"), "{}", err);
    }

    #[test]
    fn half_specified_tls_never_falls_back_to_plaintext() {
        let err = load(&["--pubkey", "k.pem", "--tls-cert", "c.pem"]).unwrap_err();
        assert!(err.contains("tls_key is missing"), "{}", err);
        let err = load(&["--pubkey", "k.pem", "--tls-key", "k.pem"]).unwrap_err();
        assert!(err.contains("tls_cert is missing"), "{}", err);
        // The pair may be split between the file and the command line.
        let f = temp_file("tls", "pubkey = \"k.pem\"\ntls_cert = \"c.pem\"\n");
        let err = load(&["--config", f.to_str().unwrap()]).unwrap_err();
        assert!(err.contains("tls_key is missing"), "{}", err);
        let ok = load(&["--config", f.to_str().unwrap(), "--tls-key", "key.pem"]).unwrap();
        assert_eq!(ok.tls, Some(("c.pem".to_string(), "key.pem".to_string())));
        let _ = std::fs::remove_file(&f);
        // Neither set means plaintext was asked for.
        assert_eq!(load(&["--pubkey", "k.pem"]).unwrap().tls, None);
    }

    #[test]
    fn auth_must_be_exactly_one_source() {
        let err = load(&[]).unwrap_err();
        assert!(err.starts_with("usage:"), "{}", err);
        let err = load(&["--pubkey", "k.pem", "--jwks-url", "https://idp/jwks"]).unwrap_err();
        assert!(err.contains("exactly one"), "{}", err);
        assert!(matches!(
            load(&["--pubkey", "k.pem"]).unwrap().auth,
            AuthSource::Pubkey { path, audience: None } if path == "k.pem"
        ));
        match load(&["--pubkey", "k.pem", "--jwt-audience", "mcpn-prod"]).unwrap().auth {
            AuthSource::Pubkey { audience, .. } => assert_eq!(audience.as_deref(), Some("mcpn-prod")),
            other => panic!("expected pubkey auth, got {:?}", other),
        }
        let r = load(&["--pubkey", "k.pem", "--revoked-jtis-file", "revoked.txt"]).unwrap();
        assert_eq!(r.revoked_jtis_file.as_deref(), Some("revoked.txt"));
        match load(&["--jwks-url", "https://idp/jwks", "--jwt-issuer", "https://idp"])
            .unwrap()
            .auth
        {
            AuthSource::Jwks { url, issuer, audience } => {
                assert_eq!(url, "https://idp/jwks");
                assert_eq!(issuer.as_deref(), Some("https://idp"));
                assert_eq!(audience, None);
            }
            other => panic!("expected JWKS auth, got {:?}", other),
        }
    }

    #[test]
    fn bad_flag_values_are_errors_not_defaults() {
        for bad in [
            &["--pubkey", "k.pem", "--rate", "abc"][..],
            &["--pubkey", "k.pem", "--rate", "NaN"],
            &["--pubkey", "k.pem", "--burst", "inf"],
            &["--pubkey", "k.pem", "--rate"],
            &["--pubkey", "k.pem", "--scope", ""],
            &["--pubkey"],
        ] {
            assert!(load(bad).is_err(), "{:?} must be rejected", bad);
        }
        // A non-finite rate from the file is caught too.
        let f = temp_file("nan", "pubkey = \"k.pem\"\nrate = nan\n");
        assert!(load(&["--config", f.to_str().unwrap()]).is_err());
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn defaults_file_and_cli_precedence() {
        let d = load(&["--pubkey", "k.pem"]).unwrap();
        assert_eq!(d.listen, "127.0.0.1:8080");
        assert_eq!(d.scope, "mcp:tools:invoke");
        assert_eq!((d.rate, d.burst), (100.0, 100.0));
        assert!(d.audit_log.is_none());

        let f = temp_file(
            "full",
            "listen = \"127.0.0.1:9000\"\nscope = \"mcp:x\"\nrate = 5.0\nburst = 7.0\n\
             audit_log = \"a.log\"\npubkey = \"k.pem\"\n",
        );
        let p = f.to_str().unwrap();
        let from_file = load(&["--config", p]).unwrap();
        assert_eq!(from_file.listen, "127.0.0.1:9000");
        assert_eq!(from_file.scope, "mcp:x");
        assert_eq!((from_file.rate, from_file.burst), (5.0, 7.0));
        assert_eq!(from_file.audit_log.as_deref(), Some(std::path::Path::new("a.log")));

        let overridden = load(&["--config", p, "--listen", "127.0.0.1:9001", "--rate", "9"]).unwrap();
        assert_eq!(overridden.listen, "127.0.0.1:9001");
        assert_eq!(overridden.rate, 9.0);
        assert_eq!(overridden.burst, 7.0);
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn resource_metadata_url_is_validated() {
        let ok = load(&["--pubkey", "k.pem", "--resource-metadata-url", "https://mcp.example.com/m"]).unwrap();
        assert_eq!(ok.resource_metadata_url.as_deref(), Some("https://mcp.example.com/m"));
        assert_eq!(load(&["--pubkey", "k.pem"]).unwrap().resource_metadata_url, None);
        for bad in ["mcp.example.com/m", "ftp://x/y", "https://x/\"y"] {
            let err = load(&["--pubkey", "k.pem", "--resource-metadata-url", bad]).unwrap_err();
            assert!(err.contains("resource_metadata_url"), "{} -> {}", bad, err);
        }
        let f = temp_file("meta", "pubkey = \"k.pem\"\nresource_metadata_url = \"https://x/m\"\n");
        let from_file = load(&["--config", f.to_str().unwrap()]).unwrap();
        assert_eq!(from_file.resource_metadata_url.as_deref(), Some("https://x/m"));
        assert!(config_warnings("resource_metadata_url = \"https://x/m\"").is_empty());
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn delegation_max_depth_is_validated() {
        assert_eq!(load(&["--pubkey", "k.pem"]).unwrap().delegation_max_depth, 8);
        assert_eq!(load(&["--pubkey", "k.pem", "--delegation-max-depth", "3"]).unwrap().delegation_max_depth, 3);
        for bad in ["0", "33", "x"] {
            assert!(load(&["--pubkey", "k.pem", "--delegation-max-depth", bad]).is_err(), "{}", bad);
        }
    }

    #[test]
    fn ignored_config_keys_are_surfaced() {
        let w = config_warnings(
            "pubkey = \"k.pem\"\nupstream = \"http://x\"\ntlscert = \"c\"\n[tool_scopes]\nadmin = \"mcp:admin\"\n",
        );
        assert_eq!(w.len(), 3, "{:?}", w);
        assert!(w.iter().any(|m| m.contains("tool_scopes is ignored")), "{:?}", w);
        assert!(w.iter().any(|m| m.contains("\"upstream\"")), "{:?}", w);
        assert!(w.iter().any(|m| m.contains("\"tlscert\"")), "{:?}", w);
        assert!(config_warnings("pubkey = \"k.pem\"\nlisten = \"127.0.0.1:1\"\n").is_empty());
    }
}
