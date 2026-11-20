// mcp3 TypeScript verifier CLI.
//
//   node src/cli.ts session   (--pub KEY | --embedded-key) SESSION.mcp3r
//   node src/cli.ts receipts  --pub KEY [--genesis] [--prev H] [--head H] [--cid ID] FILE...
//   node src/cli.ts lock      --pub KEY mcp3.lock
//   node src/cli.ts lock-diff --pub KEY mcp3.lock TOOLS_LIST.json
//   node src/cli.ts audit     [--genesis] [--prev H] [--head H] FILE...
//
// Exit codes, as `mcpn`: 0 ok, 2 verification failure, 1 usage or I/O error.
// Output, as `mcpn receipts-verify` / `mcpn audit-verify`: one line,
// `ok: ...` on stdout (0) or `FAIL: <file>: <reason>` on stdout (2).

import { readFileSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";

import { verifyAuditFiles } from "./audit.ts";
import { FileVerifyError, UsageError, VerifyError } from "./errors.ts";
import { parseJson } from "./json.ts";
import type { JsonValue } from "./json.ts";
import { parsePublicKey } from "./keys.ts";
import type { PublicKey } from "./keys.ts";
import { diffLock, pinToolsList, verifyLock } from "./lock.ts";
import { isPrevHash, verifyReceiptFiles, verifySession } from "./receipt.ts";

const HELP = `mcp3 TypeScript verifier (node:crypto only; no shared code with the Rust or Python verifiers)
usage: node src/cli.ts <command> [options]

commands:
  session    verify a sealed session (.mcp3r, from the proxy's GET /seal)
  receipts   verify stored per-caller receipt chain file(s) (receipts_dir JSONL)
  lock       verify the signature of an mcp3.lock
  lock-diff  verify an mcp3.lock, then diff it against a captured tools/list
  audit      verify the hash chain of audit log file(s)

KEY is the issuer public key: a file or an inline value, SPKI PEM or raw 32-byte
base64url (what \`mcpn keygen\` writes and prints).

  session   (--pub KEY | --embedded-key) FILE
              --embedded-key trusts the key inside the seal: integrity only,
              anyone can seal a forgery under their own key.
  receipts  --pub KEY [--genesis] [--prev HASH] [--head HASH] [--cid ID]
            [--allow-empty] [--allow-unterminated] FILE...
  lock      --pub KEY FILE
  lock-diff --pub KEY LOCK TOOLS_JSON    (a bare array, {tools:[..]} or a JSON-RPC response)
  audit     [--genesis] [--prev HASH] [--head HASH] [--allow-empty]
            [--allow-unterminated] FILE...

  --genesis   the first record must start the chain (prev = GENESIS)
  --prev H    the first record must chain from H (continuing an earlier file)
  --head H    the last record's hash must be H (detects truncation)
  --cid ID    every receipt must be for caller ID
  --allow-empty         accept a chain with no records at all (default: failure)
  --allow-unterminated  accept a complete last line with no newline (default: failure)

Files are given oldest first. Output is one line:
  ok: <N> receipts, head <hash>, merkle root <root>      (receipts)
  ok: <N> records, head <hash>                            (audit)
  FAIL: <file>: <reason>                                  (exit 2)
Exit codes: 0 ok, 2 verification failure, 1 usage or I/O error.`;

export interface Io {
  out(line: string): void;
  err(line: string): void;
}

interface Parsed {
  values: Map<string, string>;
  flags: Set<string>;
  positional: string[];
}

const VALUE_OPTS = new Set(["--pub", "--prev", "--head", "--cid"]);
const FLAG_OPTS = new Set(["--genesis", "--allow-empty", "--allow-unterminated", "--embedded-key", "--help", "-h"]);

function parseArgs(args: readonly string[]): Parsed {
  const values = new Map<string, string>();
  const flags = new Set<string>();
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (VALUE_OPTS.has(a)) {
      const v = args[i + 1];
      if (v === undefined) throw new UsageError(`${a} needs a value`);
      if (values.has(a)) throw new UsageError(`${a} given twice`);
      values.set(a, v);
      i++;
    } else if (FLAG_OPTS.has(a)) {
      flags.add(a);
    } else if (a.startsWith("--") && a.length > 2) {
      throw new UsageError(`unknown option ${a}`);
    } else {
      positional.push(a);
    }
  }
  return { values, flags, positional };
}

function readBytes(path: string): Buffer {
  try {
    return readFileSync(path);
  } catch (e) {
    throw new UsageError(`cannot read ${path}: ${(e as Error).message}`);
  }
}

/** Read a file as UTF-8. Invalid UTF-8 is a verification failure of that file, not an I/O error. */
function readText(path: string): string {
  const bytes = readBytes(path);
  try {
    // ignoreBOM: keep a leading BOM so the JSON parser rejects it, as serde_json does.
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new FileVerifyError(path, new VerifyError("utf8", "not valid UTF-8"));
  }
}

function loadKey(arg: string | undefined): PublicKey {
  if (arg === undefined) throw new UsageError("missing --pub KEY");
  let isFile = false;
  try {
    isFile = statSync(arg).isFile();
  } catch {
    isFile = false;
  }
  const text = isFile ? readBytes(arg).toString("utf8") : arg;
  try {
    return parsePublicKey(text);
  } catch (e) {
    if (e instanceof VerifyError) {
      const where = isFile ? arg : "the --pub value (not a file, so read as an inline key)";
      throw new UsageError(`bad key in ${where}: ${e.message}`);
    }
    throw e;
  }
}

function optionalPrev(p: Parsed, name: string): string | undefined {
  const v = p.values.get(name);
  if (v !== undefined && !isPrevHash(v) && !/^[0-9a-f]{64}$/.test(v)) {
    throw new UsageError(`${name} must be GENESIS, GENESIS:epoch-N, sha256:<hex> or <hex>, got ${JSON.stringify(v)}`);
  }
  return v;
}

/**
 * Lock files and tools/list captures may contain floats (a schema's `minimum`,
 * `default` ...): `mcpn lock` signs the schema text as serde_json renders it,
 * and formatF64 renders floats the same way. Receipts, seals and audit records
 * never contain floats, so they stay strict.
 */
const LOCK_FLOATS = true;

function parseFile(path: string, allowFloats = false): JsonValue {
  const text = readText(path);
  try {
    return parseJson(text, { allowFloats });
  } catch (e) {
    if (e instanceof VerifyError) throw new FileVerifyError(path, new VerifyError(e.code, `not valid MCP3 JSON: ${e.message}`));
    throw e;
  }
}

function wrap<T>(file: string, f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof FileVerifyError) throw e;
    if (e instanceof VerifyError) throw new FileVerifyError(file, e);
    throw e;
  }
}

function cmdSession(p: Parsed, io: Io): number {
  if (p.positional.length !== 1) throw new UsageError("session takes exactly one FILE");
  const embedded = p.flags.has("--embedded-key");
  if (embedded === p.values.has("--pub")) throw new UsageError("pass exactly one of --pub KEY or --embedded-key");
  const key = embedded ? undefined : loadKey(p.values.get("--pub"));
  const file = p.positional[0];
  const r = wrap(file, () => verifySession(parseFile(file), { key, trustEmbeddedKey: embedded }));
  const note = r.keySource === "embedded" ? " (key taken from the seal itself: integrity only, not who signed it)" : "";
  io.out(`ok: ${r.receipts} receipts, head ${r.head}, merkle root ${r.merkleRoot}, seal valid${note}`);
  return 0;
}

function cmdReceipts(p: Parsed, io: Io): number {
  if (p.positional.length === 0) throw new UsageError("no receipt files given");
  const key = loadKey(p.values.get("--pub"));
  const expectPrev = p.flags.has("--genesis") ? "GENESIS" : optionalPrev(p, "--prev");
  if (p.flags.has("--genesis") && p.values.has("--prev")) throw new UsageError("--genesis and --prev conflict");
  const files = p.positional.map((name) => ({ name, text: readText(name) }));
  const r = verifyReceiptFiles(files, key, {
    expectPrev,
    expectHead: optionalPrev(p, "--head"),
    cid: p.values.get("--cid"),
    allowEmpty: p.flags.has("--allow-empty"),
    allowUnterminated: p.flags.has("--allow-unterminated"),
  });
  io.out(`ok: ${r.receipts} receipts, head ${r.head ?? "-"}, merkle root ${r.merkleRoot ?? "-"}`);
  return 0;
}

function cmdLock(p: Parsed, io: Io): number {
  if (p.positional.length !== 1) throw new UsageError("lock takes exactly one FILE");
  const key = loadKey(p.values.get("--pub"));
  const file = p.positional[0];
  const r = wrap(file, () => verifyLock(parseFile(file, LOCK_FLOATS), key));
  io.out(`ok: lock signature valid, ${r.tools.length} tools pinned`);
  return 0;
}

function cmdLockDiff(p: Parsed, io: Io): number {
  if (p.positional.length !== 2) throw new UsageError("lock-diff takes LOCK and TOOLS_JSON");
  const key = loadKey(p.values.get("--pub"));
  const [lockFile, toolsFile] = p.positional;
  const lock = wrap(lockFile, () => verifyLock(parseFile(lockFile, LOCK_FLOATS), key));
  const live = wrap(toolsFile, () => pinToolsList(parseFile(toolsFile, true)));
  const drift = diffLock(lock.tools, live);
  if (drift.length > 0) {
    const kinds: Array<"added" | "changed" | "removed"> = ["added", "changed", "removed"];
    const parts = kinds
      .map((k) => ({ k, names: drift.filter((d) => d.kind === k).map((d) => d.name) }))
      .filter((x) => x.names.length > 0)
      .map((x) => `${x.k} ${x.names.join(", ")}`);
    io.out(`FAIL: ${toolsFile}: drift against ${lockFile}: ${parts.join("; ")}`);
    return 2;
  }
  io.out(`ok: no drift, ${live.length} tools match the lock`);
  return 0;
}

function cmdAudit(p: Parsed, io: Io): number {
  if (p.positional.length === 0) throw new UsageError("no audit log files given");
  const expectPrev = p.flags.has("--genesis") ? "GENESIS" : optionalPrev(p, "--prev");
  if (p.flags.has("--genesis") && p.values.has("--prev")) throw new UsageError("--genesis and --prev conflict");
  const files = p.positional.map((name) => ({ name, text: readText(name) }));
  const r = verifyAuditFiles(files, {
    expectPrev,
    expectHead: optionalPrev(p, "--head"),
    allowEmpty: p.flags.has("--allow-empty"),
    allowUnterminated: p.flags.has("--allow-unterminated"),
  });
  io.out(`ok: ${r.records} records, head ${r.head ?? "-"}`);
  return 0;
}

/** Run the CLI. Returns the exit code; writes through `io` (so tests can capture it). */
export function run(argv: readonly string[], io: Io): number {
  const [cmd, ...rest] = argv;
  if (cmd === undefined) {
    io.err(HELP);
    return 1;
  }
  if (cmd === "--help" || cmd === "-h" || cmd === "help") {
    io.out(HELP);
    return 0;
  }
  const handlers: Record<string, (p: Parsed, io: Io) => number> = {
    session: cmdSession,
    receipts: cmdReceipts,
    lock: cmdLock,
    "lock-diff": cmdLockDiff,
    audit: cmdAudit,
  };
  const handler = Object.hasOwn(handlers, cmd) ? handlers[cmd] : undefined;
  if (handler === undefined) {
    io.err(`error: unknown command ${JSON.stringify(cmd)}\n${HELP}`);
    return 1;
  }
  try {
    const parsed = parseArgs(rest);
    if (parsed.flags.has("--help") || parsed.flags.has("-h")) {
      io.out(HELP);
      return 0;
    }
    return handler(parsed, io);
  } catch (e) {
    if (e instanceof FileVerifyError) {
      io.out(`FAIL: ${e.file}: ${e.message}`);
      return 2;
    }
    if (e instanceof VerifyError) {
      io.out(`FAIL: ${e.message}`);
      return 2;
    }
    if (e instanceof UsageError) {
      io.err(`error: ${e.message}`);
      return 1;
    }
    io.err(`error: ${e instanceof Error ? e.message : String(e)}`);
    return 1;
  }
}

const entry = process.argv[1];
if (entry !== undefined && resolve(entry) === fileURLToPath(import.meta.url)) {
  const code = run(process.argv.slice(2), {
    out: (s) => process.stdout.write(s + "\n"),
    err: (s) => process.stderr.write(s + "\n"),
  });
  process.exitCode = code;
}
