# MCP-N Quickstart

First run: keygen -> mint -> serve -> call. Takes about two minutes.

## Install

```sh
cargo install --path rust/mcpn-cli
```

This puts the `mcpn` binary on your PATH. `mcpn serve` / `mcpn proxy`
find their servers next to the CLI automatically; override with
`MCPN_CORE_BIN` / `MCPN_PROXY_BIN`.

## 1. Generate an issuer keypair

```sh
mcpn keygen --priv issuer.key --pub issuer_pub.pem
# wrote private key to issuer.key
# wrote public key to issuer_pub.pem
# pub: <base64url issuing key>
```

Keep `issuer.key` secret. The `.pem` file is what servers verify against.

## 2. Mint a token

```sh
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

```sh
mcpn config-check --config core.toml
# {"ok":true,"kind":"core","errors":[],"warnings":[]}
mcpn serve --transport http --config core.toml
```

Behind a proxy instead:

```sh
mcpn proxy --config proxy.toml
```

## 4. Call it

```sh
export TOKEN=$(mcpn mint --key issuer.key --cid demo --ttl 600)
curl -s -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  http://127.0.0.1:8080/mcp \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"echo","arguments":{"msg":"hi"}}}'
```

`mcpn doctor --config core.toml` checks the whole setup: config validity,
key files, and port reachability.

## Claude Code

Stdio (local core, no auth hop):

```sh
claude mcp add mcpn -- mcpn serve
```

HTTP (core or proxy with bearer auth):

```sh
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
