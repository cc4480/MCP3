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
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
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
            resp
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let transport = arg(&args, "--transport").unwrap_or_else(|| "stdio".to_string());
    if transport == "http" {
        run_http(&args).await
    } else {
        run_stdio().await
    }
}

async fn run_stdio() -> Result<(), Box<dyn std::error::Error>> {
    let service = McpN::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[derive(Debug, Default, serde::Deserialize)]
struct FileConfig {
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

async fn run_http(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let file: FileConfig = arg(args, "--config")
        .and_then(|p| std::fs::read_to_string(&p).ok())
        .and_then(|t| toml::from_str(&t).ok())
        .unwrap_or_default();
    let listen = arg(args, "--listen").or(file.listen).unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let scope = arg(args, "--scope").or(file.scope).unwrap_or_else(|| "mcp:tools:invoke".to_string());
    let rate = arg(args, "--rate").and_then(|v| v.parse().ok()).or(file.rate).unwrap_or(100.0);
    let burst = arg(args, "--burst").and_then(|v| v.parse().ok()).or(file.burst).unwrap_or(100.0);
    let audit_log = arg(args, "--audit-log").or(file.audit_log).map(std::path::PathBuf::from);

    let auth = if let Some(url) = arg(args, "--jwks-url").or(file.jwks_url) {
        AuthState::jwks(url, arg(args, "--jwt-issuer").or(file.jwt_issuer), arg(args, "--jwt-audience").or(file.jwt_audience))
    } else {
        let pubkey = match arg(args, "--pubkey").or(file.pubkey) {
            Some(p) => p,
            None => {
                eprintln!("usage: mcpn-core --transport http --listen 127.0.0.1:8080 (--pubkey issuer_pub.pem | --jwks-url URL)");
                std::process::exit(2);
            }
        };
        let pem = std::fs::read_to_string(&pubkey)?;
        AuthState::from_pem(&pem)?
    };

    let service: StreamableHttpService<McpN, LocalSessionManager> = StreamableHttpService::new(
        || Ok(McpN::new()),
        Default::default(),
        StreamableHttpServerConfig::default().with_json_response(true),
    );

    let state = Arc::new(AppState {
        auth,
        ops: Ops::new(rate, burst, audit_log, "mcpn-core"),
        scope,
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

    let tls_cert = arg(args, "--tls-cert").or(file.tls_cert);
    let tls_key = arg(args, "--tls-key").or(file.tls_key);
    if let (Some(cert), Some(key)) = (tls_cert, tls_key) {
        let addr: SocketAddr = listen.parse()?;
        let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await?;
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
