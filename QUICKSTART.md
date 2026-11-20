# MCP-N Quickstart

First run: keygen -> mint -> serve -> call. Takes about two minutes.

## Install

```bash
cargo install --path rust/mcpn-cli
cargo install --path rust/mcpn-core
cargo install --path rust/mcpn-proxy
```

This puts `mcpn`, `mcpn-core` and `mcpn-proxy` in the same directory, which
must be on your PATH. `mcpn serve` and `mcpn proxy` run the server binary found
next to the CLI, so the CLI alone is not enough. To use server binaries from
somewhere else, set `MCPN_CORE_BIN` / `MCPN_PROXY_BIN`.

## 1. Generate an issuer keypair

```bash
mcpn keygen --priv issuer.key --pub issuer_pub.pem
# wrote private key to issuer.key
# wrote public key to issuer_pub.pem
# pub: <base64url issuing key>
```

Keep `issuer.key` secret. The `.pem` file is what servers verify against.

## 2. Mint a token

```bash
mcpn mint --key issuer.key --cid demo --scope mcp:tools:invoke --ttl 3600 --aud mcpn-core
# eyJjaWQiOiJkZW1vIiwi...        (the token's jti is printed on stderr)
```

`--aud` binds the token to one server: set `jwt_audience = "mcpn-core"` in its
config and tokens minted for any other audience are refused. To revoke a token
while the server runs, set `revoked_jtis_file = "revoked.txt"` and run
`mcpn revoke --file revoked.txt <jti-or-token>`.

## 3. Serve

Copy `rust/mcpn-core/core.toml.example` to `core.toml` (it already points
at `issuer_pub.pem`), validate it, then run:

```bash
mcpn config-check --config core.toml
# {"ok":true,"kind":"core","errors":[],"warnings":[]}
```

```bash
mcpn serve --transport http --config core.toml
```

Behind a proxy instead:

```bash
mcpn proxy --config proxy.toml
```

## 4. Call it

```bash
export TOKEN=$(mcpn mint --key issuer.key --cid demo --ttl 600)
```

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/mcp \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"echo","arguments":{"msg":"hi"}}}'
```

`mcpn doctor --config core.toml` checks the whole setup: config validity,
key files, and port reachability.

## 5. Pin the upstream's tools (optional)

Pinning records each tool's name, description and input schema when you approve
it. The proxy then refuses calls to any tool that is new or has changed, and
hides such tools from `tools/list`. Run these against the upstream itself, not
the proxy. The lock is signed with `issuer.key`; `issuer_pub.pem` verifies it.

Create the lock from the upstream's current tools. It is written to `mcp3.lock`
(use `--lock FILE` to choose another path). Add `--token-file FILE` if the
upstream needs a bearer token, and `--hashes-only` to leave the description and
schema text out of the lock:

```bash
mcpn lock --endpoint http://127.0.0.1:8000/mcp --key issuer.key --approved-by alice --note "first approval"
```

Compare the live tools with the lock. Exit code 0 means no drift. Exit code 2
lists each added, removed or changed tool:

```bash
mcpn lock --check --endpoint http://127.0.0.1:8000/mcp --pub issuer_pub.pem
```

After you review a change, approve it. This appends a record to the lock; it is
never silent:

```bash
mcpn lock --approve --endpoint http://127.0.0.1:8000/mcp --key issuer.key --approved-by alice --note "reviewed the new search description"
```

Add the lock to `proxy.toml`, above the `[tool_scopes]` table:

```toml
lockfile = "mcp3.lock"
lock_pubkey = "issuer_pub.pem"   # optional: defaults to pubkey
```

Restart the proxy. The lock is read at startup, so restart it again after every
approval. Clients must list tools through the proxy before any call is allowed:

```bash
curl -s http://127.0.0.1:8090/readyz
```

The `manifest` field of the reply is `"awaiting tools/list"` until a
`tools/list` passes through the proxy, then `"verified"`.

## 6. Delegate to a sub-agent, then revoke the root (optional)

Revocation needs a revocation file on the server. In `core.toml`, uncomment the
line below and restart the server once:

```toml
revoked_jtis_file = "revoked.txt"
```

Mint a root token that may delegate to agents. Its jti is printed on stderr:

```bash
mcpn mint --key issuer.key --cid alice --scope mcp:tools:invoke --ttl 3600 --aud mcpn-core --may-act-actor 'agent:*' --may-act-depth 2 > root.token
```

`--may-act-actor` names who a child may be issued to: an exact name, or a prefix
ending in `*`. `--may-act-depth` is how many levels of delegation the chain may
have below the root.

Make a child for `agent:planner` that lives 15 minutes. It cannot outlive the
root, and its scopes must be a subset of the root's:

```bash
mcpn delegate --key issuer.key --parent @root.token --actor agent:planner --scope mcp:tools:invoke --ttl 900 --revoked-jtis-file revoked.txt > child.token
```

Call the server with the child token:

```bash
curl -s -H "Authorization: Bearer $(cat child.token)" -H 'Content-Type: application/json' http://127.0.0.1:8080/mcp -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}'
```

Revoke the root. Every child derived from it is revoked too:

```bash
mcpn revoke --file revoked.txt "$(cat root.token)"
```

Within a few seconds, the same call with `child.token` gets `401`. Core accepts
chains up to `delegation_max_depth` (default 8) and refuses deeper ones.

## 7. Daily budget for one tool (optional)

A budget persists its spend in a file, so it survives restarts. Add a top-level
key to `proxy.toml`, above every table:

```toml
budget_file = "budgets.jsonl"
```

Then replace the `echo = "mcp:tools:invoke"` line under `[tool_scopes]` with a
cost table. The tool keeps the default scope, because no `required_scope` is set:

```toml
[tool_scopes.echo]
cost_per_call = 0.01
daily_budget = 0.05
on_budget_exhaust = "block"
```

Each `echo` call costs 0.01. The fifth call uses the whole 0.05. The sixth is
refused with `429` and a `Retry-After` header until 00:00 UTC.

Restart the proxy:

```bash
mcpn proxy --config proxy.toml
```

Make six calls through the proxy with the same token, then read the spend:

```bash
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8090/metrics | grep '^mcpn_budget_'
```

The sixth call, with response headers:

```bash
curl -s -i -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' http://127.0.0.1:8090/mcp -d '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hi"}}}'
```

The counter is shared by every caller of the proxy and resets at 00:00 UTC. Keep
`budgets.jsonl`: deleting it resets the budget. Only one proxy process may use a
given budget file. Set `on_budget_exhaust = "warn"` instead to let calls past the
budget through; they are charged and audited as `budget_warn`.

## Claude Code

Stdio (local core, no auth hop):

```bash
claude mcp add mcpn -- mcpn serve
```

HTTP (core or proxy with bearer auth):

```bash
claude mcp add --transport http mcpn http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer $TOKEN"
```

Or pin it in `.mcp.json`:

```json
{
  "mcpServers": {
    "mcpn": {
      "type": "http",
      "url": "http://127.0.0.1:8080/mcp",
      "headers": { "Authorization": "Bearer ${TOKEN}" }
    }
  }
}
```
