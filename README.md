# mcp3 — hardened + simplified successor to mcp2

Build and test: `cd rust && cargo test --workspace`. Keep `rust/target` out of
OneDrive (set `CARGO_TARGET_DIR`), it is hundreds of MB.

Source base: copy of `mcp2/rust` (`mcpn-auth`, `mcpn-runtime`, `mcpn-proxy`, `mcpn-core`).

## What it does

Every tool call through the proxy is authenticated and scoped. With the
matching configuration it is also budgeted, pinned and receipted. The contract
is in `HARDENED_PROFILE.md`.

- Authentication: Ed25519 or JWT bearer tokens, checked against `jwt_audience`
  when it is set, with a live revocation file (`mcpn mint`, `mcpn revoke`).
- Per-tool scopes on strictly parsed requests; default-deny.
- Signed, chained execution receipts per caller, durable, verifiable offline
  (`mcpn receipts-verify`, `/seal`).
- Hash-chained audit log (`mcpn audit-verify`).
- Cost budgets: per-tool daily budgets that block or warn, persisted in
  `budget_file` (section 3 of the profile).
- Manifest pinning: a signed `mcp3.lock` made with `mcpn lock`. Calls to new or
  drifted tools are refused, and such tools are hidden from `tools/list`
  (section 4).
- Delegation: actor-chain tokens from `mcpn delegate`. Scopes only narrow, and
  revoking any ancestor revokes its descendants (section 5).

Setup steps for the lock, delegation and budgets are in `QUICKSTART.md`.

## Built and open

Built: everything listed above. Budgets and pinning are enforced by
`mcpn-proxy`. `mcpn-core` enforces delegation and revocation, but not budgets or
pins.

Open:

- DPoP (`cnf` / `cnf.jkt`) is not implemented. Tokens carrying `cnf` are
  refused, so an L3 claim cannot be made.
- The audit log does not record the `act` chain. Receipts do.
- Budgets live in one proxy process. There is no shared store for several
  instances.
- Pinning does not catch a server whose behaviour changes while its advertised
  tools stay the same. It does not pin `title`, `annotations`, `outputSchema`
  or `_meta`.
- Locks are created and approved by an operator with `mcpn lock`, not on first
  connect.
- TypeScript verifier: see `verifiers/ts`.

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
cargo test --workspace --offline       # 237 passed, 0 failed (auth 26, cli 9, core 8, proxy 81, runtime 93, delegation 7, jwks 8, tokens 5)
cargo test -p mcpn-auth --features jwt # 6/6 incl. ES256 accept + expired/tampered/oct/crv-mismatch reject
python live_drive.py                   # real binaries over HTTP (cargo build --workspace first;
                                       # MCPN_TARGET_DIR overrides the target dir)
cargo check --workspace                # zero warnings
mcpn --help                            # unified CLI: keygen/mint/config-check/doctor/audit-verify/serve/proxy
mcpn audit-verify audit.log            # check the audit log's hash chain (oldest file first)
mcpn receipts-verify --pub issuer_pub.pem --genesis receipts/<caller>.jsonl
mcpn mint ... --aud mcpn-prod          # audience-bound token; prints its jti on stderr
mcpn revoke --file revoked.txt <jti>   # live revocation, no restart
python verify_mcp3.py verify fixtures/session-test.mcp3r fixtures/session-test.pub
                                       # cross-language receipt check: Rust-signed, Python-verified
python golden_check.py                 # golden vector reproduced byte-for-byte in Python
                                       # 21 checks, incl. live /seal -> offline verify, and the
                                       # stored chain -> `mcpn receipts-verify`
```

`live_drive.py` starts the built `mcpn-proxy` + `mcpn-core` and observes:
proxy `/healthz`/`/readyz` public, `/metrics` 401 without a token; no-token and expired-token 401;
per-tool deny (403) for `admin` on an invoke-only token and allow (200) with the
`mcp:admin` token; metrics counters (`deny_scope_total 1`, `allow_total 3`);
core booted from `core.toml`, `/healthz`+`/readyz` public, `/mcp` 401 without a
token and past-auth with one; proxy exits promptly on CTRL_BREAK (Windows
reports rc=0xC000013A for break-delivered exits; the handler fired, exit <10s).

## Suggested next steps (not done here)

- DPoP / OAuth 2.1 issuer (for the L3 claim), refresh tokens, and a shared store
  for budgets and rate limits across instances (Redis or similar).
- `tools/list` filtering by caller scope; OTel tracing. CI runs the Rust tests,
  a build and `live_drive.py`; `cargo deny` is not wired in.
