// Interop with the Rust binaries. Skipped unless MCPN_BIN_DIR points at a build
// (mcpn, mcpn-proxy). When it runs, it makes fresh keys, a fresh proxy, a fresh
// chain, seal and audit log, and a fresh signed lock, and checks that this
// verifier and the Rust CLI agree on every one of them.

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import type { ChildProcess } from "node:child_process";
import { createHash, createPrivateKey, sign as edSign } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { verifyAuditFiles } from "../src/audit.ts";
import { FileVerifyError, VerifyError } from "../src/errors.ts";
import { parseJson } from "../src/json.ts";
import type { JsonObject, JsonValue } from "../src/json.ts";
import { parsePublicKey } from "../src/keys.ts";
import { diffLock, pinToolsList, verifyLock } from "../src/lock.ts";
import { verifyReceiptFiles, verifySession } from "../src/receipt.ts";

const BIN_DIR = process.env["MCPN_BIN_DIR"];
const SKIP = BIN_DIR === undefined || BIN_DIR === "" ? "set MCPN_BIN_DIR to a directory with mcpn and mcpn-proxy" : false;
const EXE = process.platform === "win32" ? ".exe" : "";
const PROXY_PORT = 18720;
const UPSTREAM_PORT = 18721;
const PROXY = `http://127.0.0.1:${PROXY_PORT}`;
const UPSTREAM = `http://127.0.0.1:${UPSTREAM_PORT}`;
const CALLERS = { alice: "interop-alice", bob: "interop-bob" };

const BASE_TOOLS: JsonValue[] = [
  {
    name: "echo",
    description: "Echo the message back",
    inputSchema: { type: "object", properties: { msg: { type: "string", maxLength: 100 } }, required: ["msg"] },
  },
  { name: "admin", description: "Administrative no-op", inputSchema: { type: "object", properties: {} } },
  {
    name: "scale",
    description: "Scale a ratio",
    inputSchema: { type: "object", properties: { ratio: { type: "number", minimum: 0.5, default: 1.25 } } },
  },
];

let liveTools: JsonValue[] = BASE_TOOLS;

function bin(name: string): string {
  const p = join(BIN_DIR ?? "", name + EXE);
  if (!existsSync(p)) throw new Error(`${p} not found (MCPN_BIN_DIR is set, so this is an error, not a skip)`);
  return p;
}

/**
 * Async on purpose: the fake upstream runs in this process, and `mcpn lock`
 * fetches from it. spawnSync would block this event loop and deadlock.
 */
function runMcpn(dir: string, args: string[]): Promise<{ status: number; out: string; err: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(bin("mcpn"), args, { cwd: dir });
    let out = "";
    let err = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => (out += d));
    child.stderr.on("data", (d: string) => (err += d));
    const timer = setTimeout(() => child.kill(), 60_000);
    child.on("error", (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ status: code ?? -1, out, err });
    });
  });
}

function mint(priv: KeyObject, cid: string, scopes: string[], ttl = 600): string {
  const now = Math.floor(Date.now() / 1000);
  const seg = Buffer.from(JSON.stringify({ cid, scopes, nbf: now, exp: now + ttl })).toString("base64url");
  return seg + "." + edSign(null, Buffer.from(seg), priv).toString("base64url");
}

function startUpstream(): Promise<Server> {
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    if (req.method !== "POST") {
      res.writeHead(404).end();
      return;
    }
    let body = "";
    req.on("data", (c: Buffer) => (body += c.toString("utf8")));
    req.on("end", () => {
      const msg = parseJson(body) as JsonObject;
      const method = msg["method"];
      if (method === "notifications/initialized") {
        res.writeHead(202).end();
        return;
      }
      let result: JsonValue;
      if (method === "initialize") {
        result = { protocolVersion: "2025-11-25", capabilities: { tools: {} }, serverInfo: { name: "interop-upstream", version: "1.0.0" } };
      } else if (method === "tools/list") {
        result = { tools: liveTools };
      } else {
        result = { content: [{ type: "text", text: "ok" }], isError: false };
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: Number(msg["id"] ?? 0), result }));
    });
  });
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(UPSTREAM_PORT, "127.0.0.1", () => resolve(server));
  });
}

interface Ctx {
  dir: string;
  pubText: string;
  proxy: ChildProcess;
  upstream: Server;
  seal: string;
  sealedAlice: JsonObject;
  receiptsAlice: string;
  auditLog: string;
  tokenKey: KeyObject;
}

let ctxPromise: Promise<Ctx> | undefined;
const procs: Array<{ kill(): void }> = [];

async function waitHealthy(url: string, timeoutMs = 30_000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url);
      if (r.status === 200) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error(`${url} never came up`);
}

async function setup(): Promise<Ctx> {
  const dir = mkdtempSync(join(tmpdir(), "mcp3-ts-interop-"));
  const keygenRaw = await runMcpn(dir, ["keygen", "--format", "raw", "--priv", "issuer.seed", "--pub", "issuer.pub"]);
  assert.equal(keygenRaw.status, 0, keygenRaw.err);
  const keygenPem = await runMcpn(dir, ["keygen", "--format", "pem", "--priv", "token.key", "--pub", "token_pub.pem"]);
  assert.equal(keygenPem.status, 0, keygenPem.err);
  const tokenKey = createPrivateKey(readFileSync(join(dir, "token.key"))) as KeyObject;

  const receipts = join(dir, "receipts");
  mkdirSync(receipts);
  const auditLog = join(dir, "proxy-audit.log");
  const fwd = (p: string) => p.replace(/\\/g, "/");
  writeFileSync(
    join(dir, "proxy.toml"),
    [
      `listen = "127.0.0.1:${PROXY_PORT}"`,
      `upstream = "${UPSTREAM}"`,
      `pubkey = "${fwd(join(dir, "token_pub.pem"))}"`,
      `audit_log = "${fwd(auditLog)}"`,
      `allowed_upstream_hosts = ["127.0.0.1"]`,
      `allowed_paths = ["/mcp"]`,
      `issuer_key = "${fwd(join(dir, "issuer.seed"))}"`,
      `receipts_dir = "${fwd(receipts)}"`,
      `[tool_scopes]`,
      `admin = "mcp:admin"`,
      "",
    ].join("\n"),
  );

  const upstream = await startUpstream();
  const log = openSync(join(dir, "proxy.out"), "w");
  const proxy = spawn(bin("mcpn-proxy"), ["--config", join(dir, "proxy.toml")], { cwd: dir, stdio: ["ignore", log, log] });
  closeSync(log);
  procs.push({ kill: () => proxy.kill() });
  await waitHealthy(PROXY + "/healthz");

  const invoke = mint(tokenKey, CALLERS.alice, ["mcp:tools:invoke"]);
  const admin = mint(tokenKey, CALLERS.alice, ["mcp:tools:invoke", "mcp:admin"]);
  const bobInvoke = mint(tokenKey, CALLERS.bob, ["mcp:tools:invoke"]);
  const rpc = (id: number, name: string, args: JsonValue) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
  // Returns the status; the body is read so the keep-alive socket is released.
  const post = async (body: unknown, token?: string): Promise<number> => {
    const r = await fetch(PROXY + "/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
        ...(token ? { Authorization: "Bearer " + token } : {}),
      },
      body: JSON.stringify(body),
    });
    await r.arrayBuffer();
    return r.status;
  };
  assert.equal(await post(rpc(1, "echo", { msg: "hi" }), invoke), 200);
  assert.equal(await post(rpc(2, "admin", {}), invoke), 403);
  assert.equal(await post(rpc(3, "admin", {}), admin), 200);
  assert.equal(await post(rpc(4, "echo", { msg: "bob" }), bobInvoke), 200);
  assert.equal(await post(rpc(5, "echo", { msg: "anon" })), 401);

  const seal = await fetch(PROXY + "/seal", { headers: { Authorization: "Bearer " + invoke } });
  assert.equal(seal.status, 200);
  const sealText = await seal.text();
  const anonSeal = await fetch(PROXY + "/seal");
  assert.equal(anonSeal.status, 401);
  await anonSeal.arrayBuffer();

  // Let the audit writer thread finish before the process is stopped.
  let last = -1;
  for (let i = 0; i < 50; i++) {
    const size = existsSync(auditLog) ? readFileSync(auditLog).length : 0;
    if (size === last && size > 0) break;
    last = size;
    await new Promise((r) => setTimeout(r, 150));
  }
  proxy.kill();
  await new Promise((r) => proxy.once("exit", r));

  const aliceFile = join(receipts, createHash("sha256").update(CALLERS.alice).digest("hex").slice(0, 32) + ".jsonl");
  assert.ok(existsSync(aliceFile), "the proxy wrote alice's chain file");
  const pubText = readFileSync(join(dir, "issuer.pub"), "utf8");

  const lock = await runMcpn(dir, [
    "lock",
    "--endpoint",
    UPSTREAM + "/mcp",
    "--key",
    join(dir, "issuer.seed"),
    "--approved-by",
    "interop",
    "--server-name",
    "interop-upstream",
    "--lock",
    join(dir, "mcp3.lock"),
  ]);
  assert.equal(lock.status, 0, lock.err + lock.out);

  return {
    dir,
    pubText,
    proxy,
    upstream,
    seal: sealText,
    sealedAlice: parseJson(sealText) as JsonObject,
    receiptsAlice: readFileSync(aliceFile, "utf8"),
    auditLog: readFileSync(auditLog, "utf8"),
    tokenKey,
  };
}

function ctx(): Promise<Ctx> {
  ctxPromise ??= setup();
  return ctxPromise;
}

after(async () => {
  for (const p of procs) p.kill();
  const c = ctxPromise ? await ctxPromise.catch(() => undefined) : undefined;
  if (c) {
    c.upstream.closeAllConnections();
    await new Promise<void>((r) => c.upstream.close(() => r()));
    rmSync(c.dir, { recursive: true, force: true });
  }
});

const key = async () => parsePublicKey((await ctx()).pubText);

test("interop: the proxy's sealed session verifies in TS, and carries the decisions that were made", { skip: SKIP }, async () => {
  const c = await ctx();
  const r = verifySession(c.sealedAlice, { key: await key() });
  assert.equal(r.receipts, 3);
  const decisions = (c.sealedAlice["receipts"] as JsonObject[]).map((x) => x["decision"]);
  assert.deepEqual(decisions, ["allow", "deny_scope", "allow"]);
});

test("interop: the stored chain verifies in TS and mcpn receipts-verify prints the same head and merkle root", { skip: SKIP }, async () => {
  const c = await ctx();
  const path = join(c.dir, "alice-copy.jsonl");
  writeFileSync(path, c.receiptsAlice);
  const rust = await runMcpn(c.dir, ["receipts-verify", "--pub", join(c.dir, "issuer.pub"), "--genesis", path]);
  assert.equal(rust.status, 0, rust.out + rust.err);
  const m = /^ok: (\d+) receipts, head (\S+), merkle root (\S+)$/.exec(rust.out.trim());
  assert.ok(m, `mcpn output: ${rust.out}`);
  const ts = verifyReceiptFiles([{ name: "alice-copy.jsonl", text: c.receiptsAlice }], await key(), {
    expectPrev: "GENESIS",
    cid: CALLERS.alice,
  });
  assert.equal(String(ts.receipts), m[1]);
  assert.equal(ts.head, m[2]);
  assert.equal(ts.merkleRoot, m[3]);
  // and the seal the proxy served carries the same root
  assert.equal(c.sealedAlice["merkle_root"], m[3]);
});

test("interop: the audit log verifies in TS and mcpn audit-verify prints the same count and head", { skip: SKIP }, async () => {
  const c = await ctx();
  const path = join(c.dir, "audit-copy.log");
  writeFileSync(path, c.auditLog);
  const rust = await runMcpn(c.dir, ["audit-verify", "--genesis", path]);
  assert.equal(rust.status, 0, rust.out + rust.err);
  const m = /^ok: (\d+) records, head ([0-9a-f]{64})$/.exec(rust.out.trim());
  assert.ok(m, `mcpn output: ${rust.out}`);
  const ts = verifyAuditFiles([{ name: "audit-copy.log", text: c.auditLog }], { expectPrev: "GENESIS" });
  assert.equal(String(ts.records), m[1]);
  assert.equal(ts.head, m[2]);
});

test("interop: edited, torn and reordered copies fail in both implementations", { skip: SKIP }, async () => {
  const c = await ctx();
  const lines = c.receiptsAlice.split("\n").filter((l) => l !== "");

  const edited = c.receiptsAlice.replace('"decision":"allow"', '"decision":"deny_scope"');
  const torn = c.receiptsAlice.slice(0, c.receiptsAlice.length - 20);
  const reordered = [lines[1], lines[0], lines[2]].join("\n") + "\n";
  const cases: Array<[string, string]> = [
    ["edited", edited],
    ["torn", torn],
    ["reordered", reordered],
  ];
  for (const [name, text] of cases) {
    const path = join(c.dir, `${name}.jsonl`);
    writeFileSync(path, text);
    const rust = await runMcpn(c.dir, ["receipts-verify", "--pub", join(c.dir, "issuer.pub"), "--genesis", path]);
    assert.equal(rust.status, 2, `mcpn accepted the ${name} chain: ${rust.out}`);
    assert.throws(
      () => verifyReceiptFiles([{ name, text }], parsePublicKey(c.pubText), { expectPrev: "GENESIS" }),
      (e: unknown) => e instanceof FileVerifyError && e instanceof VerifyError,
      `TS accepted the ${name} chain`,
    );
  }

  const auditEdited = c.auditLog.replace('"status":200', '"status":201');
  assert.throws(() => verifyAuditFiles([{ name: "edited", text: auditEdited }], { expectPrev: "GENESIS" }), FileVerifyError);
  const auditPath = join(c.dir, "audit-edited.log");
  writeFileSync(auditPath, auditEdited);
  assert.equal((await runMcpn(c.dir, ["audit-verify", "--genesis", auditPath])).status, 2);
});

test("interop: a sealed session with an edited decision fails in TS", { skip: SKIP }, async () => {
  const c = await ctx();
  const edited = c.seal.replace('"decision":"allow"', '"decision":"deny_scope"');
  assert.throws(() => verifySession(parseJson(edited), { key: parsePublicKey(c.pubText) }), VerifyError);
});

test("interop: mcpn lock writes a signed lock with floats in its schemas; TS verifies it and sees no drift", { skip: SKIP }, async () => {
  const c = await ctx();
  const lockText = readFileSync(join(c.dir, "mcp3.lock"), "utf8");
  assert.ok(/"minimum": 0\.5/.test(lockText), "the Rust lock carries the float");
  assert.throws(() => parseJson(lockText), VerifyError, "strict parsing refuses the float");
  const lock = verifyLock(parseJson(lockText, { allowFloats: true }), await key());
  assert.equal(lock.tools.length, 3);
  const capture = await fetch(UPSTREAM + "/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
  });
  const live = pinToolsList(parseJson(await capture.text(), { allowFloats: true }));
  assert.deepEqual(diffLock(lock.tools, live), []);
  const check = await runMcpn(c.dir, ["lock", "--check", "--endpoint", UPSTREAM + "/mcp", "--pub", join(c.dir, "issuer.pub"), "--lock", join(c.dir, "mcp3.lock")]);
  assert.equal(check.status, 0, check.out + check.err);
});

test("interop: a drifted upstream is reported by mcpn lock --check and by the TS diff alike", { skip: SKIP }, async () => {
  const c = await ctx();
  const saved = liveTools;
  liveTools = [
    { ...(BASE_TOOLS[0] as JsonObject), description: "Echo the message back, now verbose" },
    BASE_TOOLS[1],
  ];
  try {
    const check = await runMcpn(c.dir, ["lock", "--check", "--endpoint", UPSTREAM + "/mcp", "--pub", join(c.dir, "issuer.pub"), "--lock", join(c.dir, "mcp3.lock")]);
    assert.equal(check.status, 2, check.out + check.err);
    assert.match(check.out, /drift/);
    const lock = verifyLock(parseJson(readFileSync(join(c.dir, "mcp3.lock"), "utf8"), { allowFloats: true }), await key());
    const capture = await fetch(UPSTREAM + "/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }),
    });
    const drift = diffLock(lock.tools, pinToolsList(parseJson(await capture.text(), { allowFloats: true })));
    assert.deepEqual(drift, [
      { kind: "changed", name: "echo" },
      { kind: "removed", name: "scale" },
    ]);
  } finally {
    liveTools = saved;
  }
});
