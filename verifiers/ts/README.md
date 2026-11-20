# MCP3 TypeScript verifier

An independent verifier for MCP3 evidence. It is written from the wire format,
not shared with the Rust code, so a bug in one implementation does not hide in
the other. It checks:

- **canonical JSON**: sorted keys (by code point), compact, raw UTF-8, the escapes serde_json uses;
- **execution receipts**: `hash` is SHA-256 of the canonical fields without `hash` and `sig`, `sig` is Ed25519 over the raw 32-byte digest, `prev_hash` chains;
- **sealed sessions** (`.mcp3r`, from the proxy's `GET /seal`): a pinned issuer key, a Merkle root over the receipt hashes, and the seal signature;
- **stored receipt chains** (the proxy's `receipts_dir`, one JSON object per line);
- **`mcp3.lock`** files (signature, and drift against a captured `tools/list`);
- **audit logs** (the hash chain, including rotated `audit.<ms>-NNN.log` files).

Node 24 and `node:crypto` only. There are no dependencies and no install or build
step: the `.ts` files run through Node's built-in type stripping.

## Run

```
cd verifiers/ts
node --test              # or: npm test
```

The interop tests run only when `MCPN_BIN_DIR` points at a build of `mcpn` and
`mcpn-proxy`. Without it they are skipped:

```
MCPN_BIN_DIR=../../rust/target/debug node --test
```

## Command line

```
node src/cli.ts session   (--pub KEY | --embedded-key) SESSION.mcp3r
node src/cli.ts receipts  --pub KEY [--genesis] [--prev H] [--head H] [--cid ID]
                          [--allow-empty] [--allow-unterminated] FILE...
node src/cli.ts lock      --pub KEY mcp3.lock
node src/cli.ts lock-diff --pub KEY mcp3.lock TOOLS_LIST.json
node src/cli.ts audit     [--genesis] [--prev H] [--head H]
                          [--allow-empty] [--allow-unterminated] FILE...
```

- `KEY` is the issuer public key: a file or an inline value, SPKI PEM (what
  `mcpn keygen` writes by default) or the raw 32-byte base64url key (`mcpn keygen --format raw`).
- `--embedded-key` trusts the key the seal carries about itself. That proves the
  file is internally consistent, not who sealed it: anyone can seal a forgery
  under a key of their own. It is off unless asked for.
- Files are given oldest first. `--genesis` requires the first record to start
  the chain at `GENESIS`; `--prev H` requires it to continue from `H`; `--head H`
  requires the last record to be `H` (this is what detects a truncated chain).
- `--cid ID` requires every receipt to be for that caller.

Output is one line on stdout, the same shape as `mcpn receipts-verify` and `mcpn audit-verify`:

| command | success (exit 0) | failure (exit 2) |
|---|---|---|
| session | `ok: N receipts, head H, merkle root R, seal valid` | `FAIL: FILE: reason` |
| receipts | `ok: N receipts, head H, merkle root R` | `FAIL: FILE: reason` |
| lock | `ok: lock signature valid, N tools pinned` | `FAIL: FILE: reason` |
| lock-diff | `ok: no drift, N tools match the lock` | `FAIL: TOOLS: drift against LOCK: added a; changed b; removed c` |
| audit | `ok: N records, head H` | `FAIL: FILE: reason` |

Exit codes: **0** ok, **2** verification failure, **1** usage or I/O error (a bad
option, a missing key, an unreadable file). Usage errors go to stderr.

## What is refused

- A torn or unterminated last line in a receipt or audit file **fails**. The proxy
  drops a torn final line when it restarts; the verifier does not repair anything.
  `--allow-unterminated` accepts a complete final line that has no newline.
- An empty file fails unless `--allow-empty` is given: an empty chain verifies nothing.
- Duplicate object keys, lone surrogates, a byte order mark, floats, `NaN`,
  `Infinity`, integers outside the 64-bit range and `-0` are refused in signed
  content. Floats are accepted in `mcp3.lock` files and `tools/list` captures,
  where tool schemas legitimately contain them (see below).
- Keys: a PKCS8 private key, a non-Ed25519 key, a key of the wrong length, base64
  that is not canonical unpadded base64url, a point that is not on the curve, and
  a point of small order (including the identity) are all refused.

## Interop fixtures

`fixtures/` holds files produced by the Rust binaries, which this verifier checks
in `test/fixtures.test.ts` and `test/cli.test.ts` without needing a build:

- `issuer.pub`: the proxy's receipt-signing public key (raw base64url);
- `receipts/alice.jsonl`, `receipts/bob.jsonl`: the per-caller chains as the proxy wrote them;
- `seal-alice.mcp3r`, `seal-bob.mcp3r`: the `GET /seal` responses;
- `audit.log`: the proxy's audit log (including refusals);
- `lock/mcp3.lock`: a lock made by `mcpn lock` from a fake upstream whose schema has floats;
- `lock/tools-list.json`: the upstream's `tools/list` response it was pinned from;
- `py-vectors.json`: canonical-JSON vectors computed by the Python implementation (`scripts/gen-py-vectors.py`).

Regenerate the Rust-made files with:

```
cd rust && cargo build --workspace             # once
cd ../verifiers/ts
MCPN_BIN_DIR=../../rust/target/debug python scripts/regen-fixtures.py   # needs `cryptography`
```

`MCPN_BIN_DIR` defaults to `$CARGO_TARGET_DIR/debug`, else `<repo>/rust/target/debug`.
The script starts `mcpn-proxy` on 127.0.0.1:18710 and a fake upstream on
127.0.0.1:18711 (the interop tests use 18720 and 18721), makes a few calls
(allowed, denied by scope, expired and missing tokens, a listing), fetches
`/seal`, runs `mcpn lock`, copies the outputs, and checks them with `mcpn
receipts-verify`, `mcpn audit-verify` and `mcpn lock --check`. It never copies a
private key or a bearer token. The fixtures total about 11 KB; the script refuses
to write more than 100 KB.

The root `fixtures/session-test.*` files at the repository root are written by
the Rust export test; `test/session.test.ts` and `test/lock.test.ts` verify them.

## Design decisions and limits

- **No type checker was run.** There is no `tsc` in this environment and no network,
  so `node --test` (which strips types at run time) is the only check. Type
  errors that do not affect execution would not be caught.
- **Tests build their own signed fixtures** with `node:crypto` in `testkit/`. The
  verifier never signs. Integers in those fixtures are `BigInt`, because a plain
  JavaScript number canonicalises as a float and is correctly refused.
- **Floats in lock files and `tools/list` captures are accepted** (`allowFloats`),
  printed the way serde_json (ryu) prints them. `mcpn lock` signs the schema text,
  so refusing floats there rejected valid locks. Receipts, seals and audit records
  stay strict.
- **The first receipt's or record's `prev` is not checked unless the start is
  demanded** (`--genesis`, or `--prev`). A chain that starts mid-history verifies
  by itself; to detect a missing beginning, demand `GENESIS`, and to detect
  truncation at the end, give `--head`.
- **Hash spellings.** Receipt hashes are `sha256:<hex>` and audit hashes are bare
  `<hex>`. `--prev` and `--head` accept either spelling, but only the one that
  matches the file's format can succeed.
- **The lock's `approvals` history is signed but not replayed.** The verifier
  checks the signature, the pinned tools and drift. It does not walk the approval
  chain, which `pinning.rs` links by digest.
- **Differences from the Rust library by design.** `verify_session` in Rust takes
  the key from the seal. Here the key must be pinned, or the caller must opt in to
  `--embedded-key`. Rust's `verify_receipt_chain` rejects a torn line (it does not
  parse) but accepts a complete last line that has no newline; this verifier refuses
  that too unless `--allow-unterminated` is given.
- **Not covered:** the Python verifier (`verify_mcp3.py`) and the proxy's live
  behaviour (`live_drive.py`), which are checked elsewhere. Float printing is
  checked on the cases that matter (integers, `1e16`, `1.5e-7`, `-0.0`), not
  exhaustively.
