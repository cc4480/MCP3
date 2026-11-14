# MCP-N (Nexus Protocol) v2

A working **MCP-compatible** server with a hardened security layer. It is not a
new wire protocol: it speaks MCP (JSON-RPC 2.0 over stdio / Streamable HTTP), so
any stock MCP client can use it, and it adds Ed25519 scoped identity on top.

**Version 0.1.0** — MIT licensed. The Rust `mcpn-auth`, `mcpn-runtime`,
`mcpn-proxy`, and `mcpn-core` crates are implemented and verified; see
[CHANGELOG.md](CHANGELOG.md) for what shipped and [ROADMAP.md](ROADMAP.md) for
what is still open.

## What v2 fixes over the v1 draft

- Ed25519 client/issuer identity instead of an unanchored HMAC secret.
- Server-granted scopes, never client-asserted.
- One-time credential nonces; reusable bearer capability tokens.
- Schema-coerced arguments (`add(3,5) == 8`, not `"35"`).
- Progressive disclosure implemented end-to-end.

## Replacement path (MCP compatibility)

A private binary protocol cannot replace an ecosystem. MCP-N therefore **speaks
MCP** and adds the security layer:

- `mcp_server.py` — conformance-tested MCP server (protocol 2025-11-25) with
  tools, resources, and prompts; stdio, SSE, or Streamable HTTP.
- `mcp_auth.py` — reusable MCP-N token verifier: drop it into any FastMCP app.
- `mint_token.py` / `keygen.py` — issuer keypair and bearer-token minting.
- The binary protocol (`protocol.py`/`server.py`/`client.py`) is retained as an
  experimental single-vendor transport, not the replacement path.

## The differentiator: Ed25519 scoped auth over standard MCP

`mcp_server.py --transport streamable-http --auth-key issuer_pub.pem` mounts the
MCP-N verifier on the standard Streamable HTTP transport. Every request must
carry `Authorization: Bearer <token>` where the token is Ed25519-signed by the
issuer with scope `mcp:tools:invoke`. Valid tokens succeed; missing, tampered,
or under-scoped tokens are rejected (401/403).

## Quick start: hardened auth

```bash
python keygen.py issuer --key-out issuer_key.pem --pub-out issuer_pub.pem
python mint_token.py --issuer-key issuer_key.pem --cid cli-demo --scope mcp:tools:invoke --ttl 300
python mcp_server.py --transport streamable-http --port 8000 --auth-key issuer_pub.pem
# client sends: Authorization: Bearer <token from mint_token.py>
```

Drop-in auth for your own server:

```python
from mcp_auth import build_auth
verifier, settings = build_auth("issuer_pub.pem", required_scopes=["mcp:tools:invoke"])
app = FastMCP("my-server", auth=settings, token_verifier=verifier)
```

## Operations (Rust)

Both Rust components enforce per-caller rate limiting (429) and write a
structured JSON audit log; endpoints differ by component:

- `mcpn-proxy`: unauthenticated `GET /healthz` (liveness) and `GET /readyz`
  (readiness); body-size cap (413) and header-count cap (431).
- `mcpn-core`: unauthenticated `GET /healthz`; stdio or Streamable HTTP/TLS.
  Request-size caps and `/readyz` are not in the core yet (see ROADMAP SEC-7).
- `--config proxy.toml` loads settings from TOML; CLI flags override. See
  `rust/mcpn-proxy/proxy.toml.example`.
- `--audit-log audit.log` appends one structured JSON line per decision
  (`allow`, `deny_unauthorized`, `deny_scope`, `deny_rate`, `deny_headers`,
  `upstream_error`) with cid, method, path, status and latency.
- `--jwks-url <url> --jwt-issuer <iss> --jwt-audience <aud>` accepts external OIDC
  JWTs (RS256, `kid` lookup, 5-min cache, refetch on rotation). `--pubkey` is the
  Ed25519 alternative.

## Tests

`python run_all_tests.py` — **92 checks across 10 suites**:

| suite | checks | covers |
|---|---|---|
| `test_roundtrip.py` | 20 | binary protocol + security |
| `test_mcp_conformance.py` | 8 | stock MCP client: tools/resources/prompts |
| `test_mcp_auth.py` | 6 | Ed25519 bearer auth over Streamable HTTP |
| `test_mint_flow.py` | 4 | issuer -> mint -> resource server |
| `test_proxy_flow.py` | 6 | Rust `mcpn-proxy` E2E (Ed25519 auth) |
| `test_proxy_tls.py` | 12 | rustls TLS + 401/413/429 + health + audit |
| `test_proxy_jwks.py` | 11 | external OIDC JWT (RS256) + key rotation |
| `test_rust_core.py` | 8 | native Rust server (rmcp): tools/resources/prompts |
| `test_rust_http.py` | 7 | native Rust server over HTTP + Ed25519 auth |
| `test_rust_http_tls.py` | 10 | native Rust HTTPS + auth + audit + rate limit |

## Files

- `mcp_server.py` — MCP-compliant server (tools/resources/prompts; stdio/SSE/HTTP)
- `mcp_auth.py` — reusable token verifier + AuthSettings builder
- `mint_token.py` — mint Ed25519 bearer tokens
- `keygen.py` — server/client/issuer key generation
- `test_mcp_conformance.py`, `test_mcp_auth.py`, `test_mint_flow.py` — MCP tests
- `run_all_tests.py` — run every suite
- `protocol.py`, `crypto.py`, `server.py`, `client.py`, `test_roundtrip.py` — binary protocol (experimental)
- `protocol.md` — binary-protocol specification
- `MCP-N_REFERENCE.html` — legacy v1 design reference (carries a v2 banner)
- `adapter.py` — MCP 1.x -> 2.x shims (prior session, unverified)
- `rust/mcpn-auth/` — Rust Ed25519 + JWT/JWKS token core (`cargo test`: 2/2)
- `rust/mcpn-runtime/` — shared auth, rate limiting, and audit logging (used by core + proxy)
- `rust/mcpn-proxy/` — Rust auth-enforcing reverse proxy (verified end-to-end)
- `rust/mcpn-core/` — native Rust MCP server (`rmcp` 3.8, MCP 2026-07-28)
- `ARCHITECTURE.md` — Rust-first architecture and scenario matrix

## Status and limits

- Targets SDK protocol **2025-11-25**. `--stateless-http` disables session ids
  (the 2026-07-28 direction), but the SDK does not yet implement 2026-07-28's
  `server/discover` or `_meta` versioning.
- Not implemented: full OAuth 2.1 authorization-server issuer flow, streaming
  results, migration proxy, rate limiting, certificate pinning.
- Still not a replacement for the MCP *protocol*: it is a conformant MCP server
  plus security. That is the honest, adoptable path.
