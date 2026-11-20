# mcp3 — hardened + simplified successor to mcp2

Staged at `/tmp/mcp3` (sandbox cannot write to Desktop directly).
To place it on your Desktop, run this once in PowerShell:

```powershell
Copy-Item -Recurse -Force C:\tmp\mcp3 "$env:USERPROFILE\OneDrive\Desktop\mcp3"
```

Source base: copy of `mcp2/rust` (`mcpn-auth`, `mcpn-runtime`, `mcpn-proxy`, `mcpn-core`).

## What changed (v3)

Security + spec:
- `mcpn-auth/src/jwt.rs` — EC keys (ES256/ES384 via `x`/`y`) accepted;
  `oct`/unknown `kty` still fail closed.
- `mcpn-runtime/src/scopes.rs` (new) — `ToolPolicy`: per-tool required
  scopes with fail-closed default; `tools/call` body -> tool-name parsing.
- `mcpn-proxy/src/main.rs` — enforces the per-tool scope per request
  (`ToolPolicy::scope_for` on a strictly parsed body, `classify_body`), not one
  global scope; `[tool_scopes]` in TOML. Bodies the proxy cannot parse strictly
  are rejected (400 `deny_malformed`), and upstream redirects are not followed.

Speed + simplicity:
- `rust/Cargo.toml` (new workspace) — one `axum 0.8` line for proxy + core
  (kills the 0.7/0.8 split); shared `serde`/`tokio`/`axum-server` versions.
- `mcpn-proxy` + `mcpn-runtime` + `mcpn-core` Cargo files point at the workspace.
- `mcpn-core --config core.toml` (new `core.toml.example`) — same
  file-overrides-CLI pattern the proxy already had.
- `/metrics` on the proxy (plain-text counters) + request counting on
  allow/deny; graceful shutdown (`Ctrl-C`) on both proxy and core HTTP paths.

## Verify (all run, all green on 2026-11-14)

```bash
python test_v3_improvements.py          # 4/4 passed (policy/metrics/JWK-dispatch mirrors)
cargo test --workspace --offline       # 101 passed, 0 failed (auth 10, cli 2, core 7, proxy 42, runtime 40)
cargo test -p mcpn-auth --features jwt # 6/6 incl. ES256 accept + expired/tampered/oct/crv-mismatch reject
python live_drive.py                   # 18/18 against real binaries (see below)
cargo check --workspace                # zero warnings
mcpn --help                            # unified CLI: keygen/mint/config-check/doctor/audit-verify/serve/proxy
mcpn audit-verify audit.log            # check the audit log's hash chain (oldest file first)
python verify_mcp3.py verify fixtures/session-test.mcp3r fixtures/session-test.pub
                                       # cross-language receipt check: Rust-signed, Python-verified
python golden_check.py                 # golden vector reproduced byte-for-byte in Python
python live_drive.py                   # 21/21 incl. live /seal -> offline verify of proxy-emitted receipts
```

`live_drive.py` starts the built `mcpn-proxy` + `mcpn-core` and observes:
proxy `/healthz`/`/readyz`/`/metrics` public; no-token and expired-token 401;
per-tool deny (403) for `admin` on an invoke-only token and allow (200) with the
`mcp:admin` token; metrics counters (`deny_scope_total 1`, `allow_total 3`);
core booted from `core.toml`, `/healthz`+`/readyz` public, `/mcp` 401 without a
token and past-auth with one; proxy exits promptly on CTRL_BREAK (Windows
reports rc=0xC000013A for break-delivered exits; the handler fired, exit <10s).

## Suggested next steps (not done here)

- DPoP / OAuth 2.1 issuer, refresh + revocation list, Redis rate limits.
- `tools/list` filtering by caller scope; OTel tracing; CI + `cargo deny`.
