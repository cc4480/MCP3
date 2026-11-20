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

The fields are as the code writes them: `ts_ms` is integer milliseconds, `act` is
an array of strings, and `cost` (present only when something was charged) is a
decimal string, never a number. `hash` and `sig` are added over the canonical
fields (see `mcpn-runtime/src/receipt.rs`).

Every authorized tool call MUST emit exactly one receipt, chained to the
previous receipt for the same enforcement instance.

```json
{
  "v": "execution.receipt.v1",
  "ts_ms": 1794631860000,
  "cid": "cli-demo",
  "act": ["user:alice", "agent:planner"],
  "tool": "search",
  "args_hash": "sha256:9f2c…",
  "result_hash": "sha256:41ab…",
  "decision": "allow",
  "policy_version": "2026-11-14.3",
  "cost": "0.01",
  "prev_hash": "sha256:77e0…",
  "hash": "sha256:…",
  "sig": "…"
}
```

Rules:

- Hashes are `sha256:<hex>` over canonical JSON (sorted keys, no whitespace)
  of the args / result payload. Result hashes cover what was returned to the
  caller, so a receipt proves *what the agent saw*.
- `decision` is one of `allow | deny_unauthorized | deny_scope | deny_rate |
  deny_headers | deny_batch | deny_malformed | deny_origin | deny_host |
  deny_path | deny_method | deny_session | deny_budget | budget_unavailable |
  deny_pinned | upstream_error | client_aborted`. `deny_budget` means the budget refused the
  call; `budget_unavailable` means the journal could not record it, so the call
  was not made (a different cause, a different name, for auditors). `client_aborted` is a streamed (SSE) response whose caller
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

`[tool_scopes]` entries MAY carry cost metadata. The string form is a plain
scope; the table form adds cost (TOML shown; JSON equivalent MUST be accepted):

```toml
budget_file = "budgets.jsonl"          # top-level key, above any [table]

[tool_scopes.search]
required_scope = "mcp:tools:search"    # optional: without it, the default scope applies
cost_per_call = 0.01
daily_budget = 5.00                    # optional: without it, spend is recorded, not limited
on_budget_exhaust = "block"            # block (default) | warn
```

Implemented in `mcpn-runtime` (`budget.rs`, `budget_store.rs`) and in the
`mcpn-proxy` gate (`budgets.rs`, `handle()` in `main.rs`):

- Amounts are exact decimals in the operator's currency unit: at most six
  decimal places, no sign, no exponent, no float arithmetic. A value that cannot
  be represented exactly stops startup; it is never rounded. A `daily_budget`
  needs a `cost_per_call` above zero, and `on_budget_exhaust` needs a
  `daily_budget`.
- Counters are kept per tool and per UTC day, and reset at 00:00 UTC. A budget
  is shared by every caller of the proxy; there are no per-caller budgets.
- The decision is made in the hot path, before the upstream is touched, after
  authentication, scope, rate, session and manifest (section 4) checks. A call
  refused by any of those is not charged.
- `block`: a call that would take the tool past its daily budget gets `429`,
  with `Retry-After` set to the seconds until the next UTC midnight. It is
  audited as `deny_budget`, gets a receipt with no `cost`, and is not charged.
- `warn`: the call proceeds and is charged. The audit log gets a `budget_warn`
  record and the counter keeps counting.
- The charge is recorded before the upstream call. If it cannot be recorded,
  the call gets `503`, is audited and receipted as `budget_unavailable`, and is
  not sent.
- A charge is given back only when the request provably never reached the
  upstream: the connection could not be made, or the egress guard refused the
  upstream address. Every other failure keeps the charge: a timeout, a response
  cut off part-way, a response the proxy refused, or an SSE stream that failed
  or was abandoned by its caller. The receipt's `cost` says what was charged,
  and is absent when nothing was.
- A streamed (SSE) response keeps its charge.
- The receipt's `cost` is the exact decimal text of the charge (for example
  `"0.01"`). The audit record names the tool and carries no cost.
- Persistence: with `budget_file` set, each charge and refund is an fsynced
  append to a hash-chained JSONL journal, and the counters are recovered from
  it at startup. A journal that does not verify stops the proxy. A proxy with a
  `daily_budget` and no `budget_file` refuses to start. Without `budget_file`,
  a tool with only a `cost_per_call` is metered in memory and starts again at
  zero after a restart; the proxy prints a warning.
- The journal is locked for the life of the process by `<budget_file>.lock`.
  A second process pointed at the same file refuses to start.
- `/metrics` (a default-scope bearer is required) exports `mcpn_budget_spent`,
  `mcpn_budget_calls`, `mcpn_budget_denied_total`, `mcpn_budget_warned_total`
  and `mcpn_budget_refunds_total` per tool; `mcpn_budget_limit` and
  `mcpn_budget_remaining` for tools with a `daily_budget`;
  `mcpn_budget_write_errors_total` and `mcpn_budget_healthy` when `budget_file`
  is set. `/readyz` returns `503` with the reason `budget state is not being
  stored` after a failed journal write; each `/readyz` call re-checks the journal,
  so the degraded state clears once the journal is writable again, even when no
  budgeted call arrives. The denial total is `mcpn_deny_budget_total`, from the
  request counters, once; the per-tool series above are the breakdown.
- Cost accounting MUST be per tool, not per token: token meters already exist
  everywhere; invocation spend is the gap this profile closes.

Limits of this section:

- Budgets belong to one proxy process. There is no shared or multi-instance
  store (the Redis option above is not built), and two proxies cannot share one
  `budget_file`.
- The journal detects edits and damage. It does not stop someone who can write
  the file from deleting it, which resets the counters. The receipts and the
  audit log are the evidence of what was spent.
- Amounts are in one currency unit; the proxy does not convert.

## 4. Manifest pinning (`mcp3.lock`)

An operator approves the tools an upstream advertises; the signed lockfile
records them and the proxy enforces it. Implemented by `mcpn lock` (CLI,
`lock.rs`), `mcpn-runtime` (`pinning.rs`) and the proxy (`pins.rs`). The lock
is the file below (`mcp3.lock` by default), shown with its real keys:

```json
{
  "v": "mcp3.lock.v1",
  "server": {"name": "http://127.0.0.1:8000/mcp", "fingerprint": "sha256:…"},
  "generated_at_ms": 1794000000000,
  "tools": [
    {"name": "search", "description_sha256": "sha256:…",
     "input_schema_sha256": "sha256:…", "approved_by": "alice",
     "approved_at": "2026-11-14T10:00:00Z",
     "description": "…", "input_schema": {"type": "object"}}
  ],
  "approvals": [
    {"seq": 1, "by": "alice", "at": "2026-11-14T10:00:00Z", "prev": "GENESIS",
     "changes": [{"change": "added", "tool": "search",
                  "to": {"description_sha256": "sha256:…", "input_schema_sha256": "sha256:…"}}]}
  ],
  "issuer_pub": "…",
  "sig": "…"
}
```

- Each tool is identified by its `name` and pinned by two hashes:
  `description_sha256` (the description text) and `input_schema_sha256`
  (canonical JSON of the input schema, keys sorted recursively). Reordering keys
  is not drift; changing a word of the description or any part of the schema is.
  A rename shows as one tool removed and another added. `title`, `annotations`,
  `outputSchema` and `_meta` are not pinned.
- The lock is signed with the issuer key. The proxy loads it only if it verifies
  under `lock_pubkey` (default: `pubkey`). A lock that does not verify, or a
  `lockfile` with no usable key, stops startup. `--hashes-only` leaves the
  description and schema text out of the lock; the hashes still pin.
- An operator changes the lock, not the proxy. `mcpn lock` creates it from the
  upstream's live `tools/list`. `mcpn lock --check` exits `0` when the live
  manifest matches and `2` on drift, listing each change. `mcpn lock --approve`
  appends one approval record (who, when, why, and the added, changed and
  removed tools), linked to the lock it replaces. Approval needs
  `--approved-by` and is never silent. The lock is not recorded automatically
  on first connect.
- The proxy learns the live manifest only from `tools/list` replies that pass
  through it. It does not fetch one. A manifest older than
  `manifest_max_age_secs` (default 60) is not trusted, so calls are refused until
  a client lists tools again. Drift on the upstream is therefore caught at the
  next listing, and calls in the meantime are judged against the last one, for at
  most that many seconds.
- A `tools/call` is refused with `403` and `deny_pinned` (receipted, not
  charged) when the tool is not in the lock, is not in the manifest the proxy
  last saw, is listed more than once, or has drifted. Drift MUST block that tool
  until it is re-approved. Until a manifest has been seen, every `tools/call` is
  refused.
- A `tools/list` reply is filtered before the client sees it: unpinned, drifted
  and duplicated tools are removed from `result.tools`. A reply the proxy cannot
  verify is refused with `502`, including a compressed one. The proxy asks the
  upstream for an unencoded reply. A reply that is an error, rather than a
  listing, passes through and does not replace the manifest the proxy holds.
- `/readyz` reports `"manifest"` as `"not pinned"` (no lock),
  `"awaiting tools/list"` (lock loaded, no manifest seen yet) or `"verified"`.
- Re-approval appends to the approvals list; earlier records are kept. The lock
  is read at startup, so the proxy MUST be restarted after an approval.
- The lockfile is a version-controlled artifact: reviewable in PR, promotable
  through CI, diffable by auditors.
- What this does NOT cover (explicit non-goal): a compromised upstream whose
  *implementation* turns malicious while metadata stays identical. Pinning
  proves *what was advertised*; sandboxing and result inspection bound *what
  it does*.

Limits of this section:

- Pinning does not notice a server whose implementation changes while its
  advertised name, description and schema stay the same.
- The live manifest is held per proxy process and shared by every caller. It is
  lost on restart, so after a restart every call is refused until a client
  lists tools again.
- The lock records the server as a fingerprint of its origin (scheme, host and
  port). A proxy refuses a lock whose fingerprint is not its upstream's. The
  fingerprint is not a TLS identity: it does not check the certificate.

## 5. Delegation chains (L3)

Tokens carry a verifiable lineage for human → orchestrator → sub-agent → tool.
Implemented in `mcpn-auth` (`delegation.rs`) and `mcpn-runtime` (`auth.rs`).
The CLI mints roots and children; the proxy and `mcpn-core` verify and revoke.

- `act`: ordered actor chain, outermost first, of the actors a token was
  delegated through. A root token minted by `mcpn mint` has no `act`; its `cid`
  is the accountable principal. A child inherits `cid`, `client` and `aud` and
  never replaces them.
- `anc`: the `jti` of every ancestor, root first. `dep` is the number of hops
  from the root and always equals `len(anc)`.
- `may_act`: the envelope set on the root and copied into every descendant:
  `actors` (exact names, or a prefix ending in `*`), `scopes` (the ceiling for
  descendants) and `max_depth` (the deepest `dep` the lineage allows). A child
  may only lower `max_depth`. This is an MCP3 shape, not the RFC 8693 claim.
- **Narrowing.** Each hop MUST narrow scopes: at mint (`mcpn delegate`) a
  child's scopes must be held by its parent and inside the ceiling; its actor
  must match `actors` and not already appear in `act`; its `exp` may not exceed
  the parent's; and its depth must fit both the lineage and the depth limit the
  delegator is given (`--delegation-max-depth`, default 8, which should match
  the servers' `delegation_max_depth`). Anything wider is refused. At verify, a
  server checks each delegated token against its own signed claims (scopes
  against the ceiling, actor against `actors`, depth against `max_depth` and
  `delegation_max_depth`). It cannot compare a token with its real parent,
  because it sees one token.
- **Descendant revocation.** A server refuses a token when its own `jti` or any
  id in its `anc` is listed in `revoked_jtis_file`. Revoking a parent therefore
  invalidates every live descendant. No parent→children index is kept: the
  ancestor ids travel inside each signed child. The file is re-read within about
  2 seconds.
- **Depth.** A server accepts chains up to `delegation_max_depth` (1 to 32,
  default 8). A token deeper than that is refused.
- A token that carries `cnf` is refused, whatever its value. A JWT that carries
  `act`, `may_act`, `anc` or `dep` is refused.
- Receipts carry the `act` chain.

Commands: `mcpn mint --may-act-actor ACTOR [--may-act-depth N] [--may-act-scopes S]`
makes a delegable root. `mcpn delegate --key PRIV --parent TOKEN|@FILE --actor
ACTOR --scope S [--ttl SECS] [--max-depth N] [--delegation-max-depth N]
[--revoked-jtis-file FILE]` makes a child. `mcpn revoke --file FILE JTI_OR_TOKEN`
revokes.

Limits of this section:

- DPoP is not implemented. The `cnf.jkt` binding this section calls for, under
  which a stolen bearer MUST fail verification, is absent. Tokens are plain
  bearer tokens, and a token carrying `cnf` is refused rather than accepted.
  An L3 claim cannot be made while this stands.
- The audit log does not carry `act`. Receipts do.
- `mcpn delegate` needs the issuer private key, because the parent must verify
  under it. Whoever can delegate holds the issuer key, and the chain does not
  limit that holder.
- Revocation takes effect only on a server that sets `revoked_jtis_file`. A
  server without it does not honour `mcpn revoke`.
- Tokens minted before `jti` existed carry none and cannot be revoked
  individually.
- Cross-protocol bridging (e.g. carrying the chain into A2A agent-to-agent
  calls) is a documented extension point, not implemented. MCP3 does not
  replace A2A; the chain is the bridge.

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
4. Budgets enforced per tool with persisted counters (`budget_file`). Met for
   one proxy instance. A tool with a cost but no `daily_budget`, and no
   `budget_file`, is metered in memory only. No multi-instance budgets.
5. Lockfile created and approved by an operator with `mcpn lock`, not generated
   on first connect (not met as written). Drift blocks by default (`deny_pinned`)
   until it is approved again.
6. Delegation narrows scopes and revocation cascades (L3). Met, except the
   `cnf.jkt` binding of section 5, which is not implemented, so L3 is not met.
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

Also shipped, enforced by the proxy and set up with the CLI: cost budgets
(section 3: the `[tool_scopes]` table form, `budget_file`, `mcpn_budget_*`
metrics); manifest pinning (section 4: `mcpn lock` with create, `--check` and
`--approve`, the `lockfile` and `lock_pubkey` keys, `tools/list` filtering,
`deny_pinned`); and delegation (section 5: `mcpn mint --may-act-*`, `mcpn
delegate`, `delegation_max_depth`, lineage revocation in both `mcpn-proxy` and
`mcpn-core`, receipts carrying `act`). Budgets and pinning are proxy features;
`mcpn-core` does not enforce them.

Still open: DPoP (`cnf` / `cnf.jkt`) is not implemented, so tokens carrying
`cnf` are refused and the L3 claim is not available. The audit log does not
carry `act`. Budgets live in one proxy process; there is no shared store for
several instances. Pinning does not see `title`, `annotations`, `outputSchema`
or `_meta`, and it cannot see a server that changes behind unchanged metadata.
The lock is created by an operator, not on first connect; section 7, item 5,
records that this is not met. TypeScript verifier: see verifiers/ts.
Receipts are sealed on demand rather than at session close, and
`verify_mcp3.py` verifies sessions (`/seal` output), not stored JSONL chains.
