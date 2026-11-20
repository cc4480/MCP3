# MCP3 Hardened Execution Profile v1 (draft)

Status: draft for review. This document is the profile spec: the required
behavior for audit, cost governance, manifest pinning, and delegation. It is
deliberately implementable by **any** MCP server, not just the Rust reference.
The Rust proxy (`mcpn-proxy`) + runtime (`mcpn-runtime`) are the reference
enforcement sidecar: they sit in front of any upstream MCP server (Python, TS,
Rust) without requiring rewrites.

One-sentence pitch: **every tool call through MCP3 is authenticated,
budgeted, pinned, and produces a receipt you can replay in an audit.**

## 1. Conformance levels

- **L1 (baseline):** authenticated callers, per-tool authorization, tamper-evident log.
- **L2 (profile):** L1 + cost budgets enforced + manifest pinning enforced.
- **L3 (delegation):** L2 + actor-chain tokens with descendant revocation.

A deployment claims "MCP3 Hardened v1-L2" only when every normative MUST below
holds on the enforcement path. Anything that bypasses the guard (direct-to-
upstream) is out of profile by definition.

## 2. Execution receipts (`execution.receipt.v1`)

Every authorized tool call MUST emit exactly one receipt, chained to the
previous receipt for the same enforcement instance.

```json
{
  "v": "execution.receipt.v1",
  "ts": "2026-11-14T10:31:00Z",
  "cid": "cli-demo",
  "act": [{"sub": "user:alice"}, {"sub": "agent:planner"}],
  "tool": "search",
  "args_hash": "sha256:9f2c…",
  "result_hash": "sha256:41ab…",
  "decision": "allow",
  "policy_version": "2026-11-14.3",
  "cost": 0.01,
  "prev_hash": "sha256:77e0…"
}
```

Rules:

- Hashes are `sha256:<hex>` over canonical JSON (sorted keys, no whitespace)
  of the args / result payload. Result hashes cover what was returned to the
  caller, so a receipt proves *what the agent saw*.
- `decision` is one of `allow | deny_unauthorized | deny_scope | deny_rate |
  deny_headers | deny_batch | deny_malformed | deny_origin | deny_host |
  deny_path | deny_method | deny_session | deny_budget | deny_pinned | upstream_error |
  client_aborted`. `client_aborted` is a streamed (SSE) response whose caller
  disconnected before it ended; its `result_hash` covers only the bytes that
  were delivered. For a streamed response `result_hash` is the SHA-256 of the
  raw bytes (a stream has no canonical JSON form) and the receipt is written
  when the stream ends.
  Deny decisions for requests that fail authentication are keyed to the
  `unknown` chain (chains are keyed by *verified* cid; the audit log retains
  the asserted cid wherever verification succeeded).
- The chain is HMAC- or Ed25519-signed per receipt batch; session close MUST
  emit a Merkle root over all receipt hashes. An auditor verifies one root
  without trusting the log store.
- Receipts MUST be verifiable by non-Rust tools: SHA-256 + canonical JSON +
  Ed25519 only. No proprietary crypto.
- A `replay` procedure MUST exist: given the receipt chain and the recorded
  policy version, re-evaluate and prove the same decisions. (Reference: proxy
  replays policy against recorded inputs; byte-identical results not required,
  decision-identical is.)

## 3. Cost governance

`ToolPolicy` entries MAY carry cost metadata (TOML shown; JSON equivalent MUST
be accepted):

```toml
[tool_scopes.search]
required_scope = "mcp:tools:search"
cost_per_call = 0.01
daily_budget = 5.00
on_budget_exhaust = "block"   # block | warn (warn still emits receipt)
```

- Enforcement is in the hot path: `pass / warn / block`, decided before the
  upstream call, recorded on the receipt (`cost`, and `decision: deny_budget`
  on block).
- Budgets MUST persist across restarts (file-backed counters are sufficient
  for a single instance; Redis for multi-instance).
- Cost accounting MUST be per tool, not per token: token meters already exist
  everywhere; invocation spend is the gap this profile closes.

## 4. Manifest pinning (`mcp3.lock`)

On first connect to an upstream, the guard records a signed lockfile:

```json
{
  "v": "mcp3.lock.v1",
  "server": {"id": "tavily-prod", "endpoint_sha256": "sha256:…"},
  "policy_version": "2026-11-14.3",
  "tools": [
    {"name": "search", "description_sha256": "sha256:…",
     "input_schema_sha256": "sha256:…", "approved_by": "alice",
     "approved_at": "2026-11-14T10:00:00Z"}
  ]
}
```

- The hash covers `name + description + canonical-JSON inputSchema` — exactly
  what a client model reads before deciding to call.
- On every subsequent connect/snapshot, the guard diffs live `tools/list`
  against the lock. Any drift in a pinned tool MUST block that tool by
  default until explicitly re-approved (new approval recorded, never silent).
- The lockfile is a version-controlled artifact: reviewable in PR, promotable
  through CI, diffable by auditors.
- What this does NOT cover (explicit non-goal): a compromised upstream whose
  *implementation* turns malicious while metadata stays identical. Pinning
  proves *what was advertised*; sandboxing and result inspection bound *what
  it does*.

## 5. Delegation chains (L3)

Tokens carry a verifiable lineage for human → orchestrator → sub-agent → tool:

- `act`: ordered actor chain, outermost first. Each hop MUST narrow scopes
  (subset of its parent's scopes); widening is rejected at mint and at verify.
- `may_act`: RFC 8693-style constraints — who this token may delegate to and
  the scope ceiling for children.
- `jti` + `cnf.jkt` (DPoP binding): a stolen bearer without the holder key
  MUST fail verification.
- **Descendant revocation:** revoking a parent `jti` MUST invalidate every
  child token derived from it. Implementations keep a parent→children index
  with the same TTL discipline as the tokens themselves.
- v1 scope note: fields are reserved and enforced at mint/verify in the Rust
  reference; cross-protocol bridging (e.g. carrying the chain into A2A
  agent-to-agent calls) is a documented extension point, not a v1 requirement.
  MCP3 does not replace A2A; the chain is the bridge.

## 6. What this profile explicitly does NOT do

- No `server/discover` or `_meta` versioning work: owned by the SDKs, moving target.
- No registry: consume registries, add the verification layer they lack.
- No model-context protection: once a poisoned description reaches context,
  the proxy cannot un-ring it — pinning *prevents the call*, it does not
  sanitize prompts. Clients MUST still render diffs and require re-approval.
- No claim about malicious-but-identical implementations (see §4).

## 7. Operational conformance checklist (for any implementer)

1. All tool calls authenticated; default-deny on missing/ambiguous auth.
2. Per-tool authorization enforced before the upstream call, on a request the
   guard parsed strictly (one JSON object; no BOM/UTF-16, `NaN`, duplicate keys
   or excessive nesting). A body the guard cannot fully parse MUST be rejected
   (`deny_malformed`), never mapped to a default scope: the upstream's parser
   may read it differently and run a tool the guard never authorized. The guard
   MUST NOT follow upstream redirects.
3. One chained receipt per call; Merkle root at session close; replay documented.
4. Budgets enforced per tool with persisted counters (or explicit "unmetered").
5. Lockfile generated on first connect; drift blocks by default.
6. Delegation narrows scopes; revocation cascades (L3 only).
7. `/metrics`-style counters for decisions; audit sink separate from ops logs.
   The audit log MUST be a verifiable hash chain that survives restarts and
   rotation (nothing deleted), MUST refuse to start if it cannot be opened, and
   MUST surface write failures (readiness, counters) rather than lose records
   silently. Reference: `mcpn audit-verify`.
8. Proven by: unit tests for each deny path + a live drive (valid, expired,
   under-scoped, drifted, over-budget) with observed outputs.

## 8. Relation to current mcp3 code

Shipped (`mcpn-runtime/src/receipt.rs` + `verify_mcp3.py`): signed receipts
(`args_hash`, `result_hash`, `policy_version`, chained `prev_hash`), session
seals with Merkle root, signed `mcp3.lock` files, `diff_lock` drift detection,
and a dependency-free Python verifier (only `cryptography`). Cross-language
proof: Rust signs the fixture, Python verifies it; tamper/reorder/drift cases
all rejected.
Also shipped, in the proxy: a signed receipt per `tools/call` on the hot path,
chained per *verified* caller (a verified caller's scope, rate and session
denials are on their own chain); durable storage (`receipts_dir`) that survives
restarts, repairs a torn last line and never truncates, with offline
verification (`mcpn receipts-verify`) and on-demand sealed sessions (`/seal`);
a hash-chained audit log that survives restarts and rotation (`mcpn
audit-verify`); per-tool scopes on strictly parsed requests; token audience,
`jti` and a live revocation list (`mcpn revoke`).

Still open: manifest pinning wired into the proxy (`lock_body` / `diff_lock`
exist and are tested, but there is no `mcpn lock` command and `tools/list` is
not checked against a lock), cost budgets on `ToolPolicy`, `act` / `may_act`
delegation claims (L3), and the TypeScript verifier. Receipts are sealed on
demand rather than at session close, and `verify_mcp3.py` verifies sessions
(`/seal` output), not stored JSONL chains.
