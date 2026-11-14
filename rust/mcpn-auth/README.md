# mcpn-auth (Rust)

The MCP-N security core in Rust: Ed25519 scoped bearer tokens.

It speaks the exact token format used by the Python `crypto.py`, so tokens are
interoperable in both directions.

## Build

Needs Rust (rustup) + a linker (MSVC Build Tools on Windows, or GNU):

```bash
# Windows first-time setup:
winget install Rustlang.Rustup
winget install Microsoft.VisualStudio.2022.BuildTools   # "Desktop development with C++"

cd rust/mcpn-auth
cargo test
```

(Not compiled in this session: no Rust toolchain was installed on this machine.)

## Use

```rust
use mcpn_auth::{Claims, generate_keypair, sign_token, verify_token, has_scope};

let (issuer_sk, issuer_vk) = generate_keypair();
let claims = Claims { cid: "cli-demo".into(), client: None,
    scopes: vec!["mcp:tools:invoke".into()], nbf: now, exp: now + 300.0 };
let token = sign_token(&claims, &issuer_sk);
let got = verify_token(&token, &issuer_vk, now, 60.0)?;
assert!(has_scope(&got, "mcp:tools:invoke"));
```

## Where this fits

- **PyO3 path**: compile this as a `pyo3` extension and have Python's
  `mcp_auth.MCPNTokenVerifier` call into it (security-critical verify in Rust,
  MCP plumbing stays Python).
- **Native path**: use `rmcp` (official Rust MCP SDK, 3.8) + `axum` + `rustls`
  and call `verify_token` from the auth middleware. This is the Rust-first
  server with no Python in the request path.
