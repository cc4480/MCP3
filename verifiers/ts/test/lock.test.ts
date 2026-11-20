// mcp3.lock: signature, tamper checks, and drift against a captured tools/list.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { VerifyError } from "../src/errors.ts";
import { canonicalString, digestOf, parseJson } from "../src/json.ts";
import type { JsonObject, JsonValue } from "../src/json.ts";
import { parsePublicKey } from "../src/keys.ts";
import { diffLock, pinToolsList, toolEntry, verifyLock } from "../src/lock.ts";
import { buildLock, keyFromSeed, pinnedEntry, signDigest } from "../testkit/crypto.ts";
import { ROOT_FIXTURES } from "../testkit/paths.ts";

const key = keyFromSeed("mcp3-lock-test-seed-000000000001");
const other = keyFromSeed("mcp3-lock-test-seed-000000000002");

const SCHEMA: JsonValue = { type: "object", properties: { q: { type: "string" } } };
const TOOLS: JsonObject[] = [
  pinnedEntry("scrape", "Scrape a page", SCHEMA),
  pinnedEntry("search", "Search the web", SCHEMA),
];

function lockErr(fn: () => unknown, code: string, pattern?: RegExp): void {
  assert.throws(
    fn,
    (e: unknown) => e instanceof VerifyError && e.code === code && (pattern === undefined || pattern.test(e.message)),
    `expected VerifyError ${code}`,
  );
}

test("the root fixture lock (written by the Rust export test) verifies", () => {
  const lock = parseJson(readFileSync(join(ROOT_FIXTURES, "session-test.lock"), "utf8"));
  const pub = parsePublicKey(readFileSync(join(ROOT_FIXTURES, "session-test.pub"), "utf8"));
  const r = verifyLock(lock, pub);
  assert.equal(r.tools.length, 1);
  assert.equal(r.tools[0].name, "echo");
});

test("a lock signed by the trusted key verifies and pins its tools", () => {
  const lock = buildLock(key, TOOLS);
  const r = verifyLock(lock, key.pub);
  assert.deepEqual(
    r.tools.map((t) => t.name),
    ["scrape", "search"],
  );
});

test("tampering with any signed field fails the signature", () => {
  const lock = buildLock(key, TOOLS);
  lockErr(() => verifyLock({ ...lock, server: { fingerprint: "sha256:" + "cd".repeat(32), name: "evil" } }, key.pub), "bad_signature");
  const tools = (lock["tools"] as JsonObject[]).map((t) => ({ ...t }));
  tools[0]["description_sha256"] = "sha256:" + "00".repeat(32);
  lockErr(() => verifyLock({ ...lock, tools }, key.pub), "bad_signature");
  lockErr(() => verifyLock({ ...lock, sig: signDigest(other, digestOf({ v: 1n })) }, key.pub), "bad_signature");
});

test("issuer_pub is a label, not a trust anchor: a lock naming another key is refused", () => {
  const lock = buildLock(other, TOOLS);
  lockErr(() => verifyLock(lock, key.pub), "key_mismatch");
});

test("a lock with the wrong version, or without sig/issuer_pub, is a shape error", () => {
  const lock = buildLock(key, TOOLS);
  lockErr(() => verifyLock({ ...lock, v: "mcp3.lock.v0" }, key.pub), "shape");
  const { sig: _s, ...nosig } = lock;
  lockErr(() => verifyLock(nosig, key.pub), "shape");
  const { issuer_pub: _p, ...nopub } = lock;
  lockErr(() => verifyLock(nopub, key.pub), "shape");
});

test("a pinned tool listed twice in the lock is refused", () => {
  const lock = buildLock(key, [TOOLS[0], TOOLS[0]]);
  lockErr(() => verifyLock(lock, key.pub), "shape", /pinned twice/);
});

test("extra fields in the lock (approvals, policy notes) are signed and tolerated", () => {
  const lock = buildLock(key, TOOLS, { approved_by: "ci", approvals: [] });
  assert.equal(verifyLock(lock, key.pub).tools.length, 2);
  lockErr(() => verifyLock({ ...lock, approved_by: "mallory" }, key.pub), "bad_signature");
});

test("lock-diff: an unchanged manifest reports no drift, however its keys and tools are ordered", () => {
  const live = pinToolsList([
    { inputSchema: SCHEMA, description: "Search the web", name: "search" },
    { name: "scrape", inputSchema: SCHEMA, description: "Scrape a page" },
  ]);
  const lock = verifyLock(buildLock(key, TOOLS), key.pub);
  assert.deepEqual(diffLock(lock.tools, live), []);
});

test("lock-diff reports added, changed and removed tools, sorted by kind then name", () => {
  const lock = verifyLock(buildLock(key, TOOLS), key.pub);
  const live = pinToolsList({
    result: {
      tools: [
        { name: "search", description: "Search the web, now with images", inputSchema: SCHEMA },
        { name: "fetch", description: "Fetch a URL", inputSchema: SCHEMA },
        { name: "scrape", description: "Scrape a page", inputSchema: { type: "object" } },
      ],
    },
  });
  assert.deepEqual(diffLock(lock.tools, live), [
    { kind: "added", name: "fetch" },
    { kind: "changed", name: "scrape" },
    { kind: "changed", name: "search" },
  ]);
  const gone = pinToolsList([{ name: "search", description: "Search the web", inputSchema: SCHEMA }]);
  assert.deepEqual(diffLock(lock.tools, gone), [{ kind: "removed", name: "scrape" }]);
});

test("a changed input schema is drift even when the description is identical", () => {
  const lock = verifyLock(buildLock(key, TOOLS), key.pub);
  const live = pinToolsList([
    { name: "search", description: "Search the web", inputSchema: { type: "object" } },
    { name: "scrape", description: "Scrape a page", inputSchema: SCHEMA },
  ]);
  assert.deepEqual(diffLock(lock.tools, live), [{ kind: "changed", name: "search" }]);
});

test("tools/list captures: bare array, {tools}, JSON-RPC response all pin the same hashes", () => {
  const tool = { name: "echo", description: "Echo back", inputSchema: { type: "object" } };
  const a = pinToolsList([tool]);
  const b = pinToolsList({ tools: [tool] });
  const c = pinToolsList({ jsonrpc: "2.0", id: 1, result: { tools: [tool] } });
  assert.deepEqual(a, b);
  assert.deepEqual(a, c);
  assert.deepEqual(a[0], toolEntry("echo", "Echo back", { type: "object" }));
});

test("a missing or null description is the empty string, and a missing inputSchema is null (as in pinning.rs)", () => {
  const live = pinToolsList([{ name: "bare" }, { name: "nulls", description: null, inputSchema: null }]);
  assert.deepEqual(live[0], toolEntry("bare", "", null));
  assert.deepEqual(live[1], toolEntry("nulls", "", null));
  // and the same hashes as a lock written with the explicit empty values
  assert.equal(live[0].inputSchemaSha256, pinnedEntry("bare", "", null)["input_schema_sha256"]);
  assert.equal(live[0].descriptionSha256, pinnedEntry("bare", "", null)["description_sha256"]);
});

test("description hashes are over the UTF-8 bytes of the description", () => {
  const text = "Recherche d'informations: café, 日本語 😀";
  const live = pinToolsList([{ name: "u", description: text, inputSchema: {} }]);
  const want = "sha256:" + createHash("sha256").update(Buffer.from(text, "utf8")).digest("hex");
  assert.equal(live[0].descriptionSha256, want);
});

test("tools/list captures that cannot be pinned are refused", () => {
  const refuse = (doc: JsonValue, pattern: RegExp) => assert.throws(() => pinToolsList(doc), (e: unknown) => e instanceof VerifyError && pattern.test(e.message));
  refuse({ nope: 1 }, /no tools array/);
  refuse([{ description: "no name" }], /no string name/);
  refuse([{ name: "" }], /no string name/);
  refuse([{ name: "a", description: 7 }], /non-string description/);
  refuse([{ name: "a" }, { name: "a" }], /listed twice/);
  refuse(["not an object"], /not an object/);
});

test("a schema with floats (minimum: 0.5) is a valid signed lock: parsed with allowFloats, as mcpn lock writes it", () => {
  const floatSchema: JsonValue = { type: "object", properties: { ratio: { type: "number", minimum: 0.5, default: 1.25 } } };
  const floatTools: JsonObject[] = [
    { ...pinnedEntry("ratio", "Scale by a ratio", floatSchema), input_schema: floatSchema },
  ];
  const lock = buildLock(key, floatTools);
  const text = canonicalString(lock) + "\n";
  assert.ok(text.includes('"minimum":0.5'), "the float is in the file");
  assert.throws(() => parseJson(text), VerifyError, "strict parsing refuses it");
  const r = verifyLock(parseJson(text, { allowFloats: true }), key.pub);
  assert.equal(r.tools[0].name, "ratio");
  // A tools/list capture with the same float hashes to the pinned value.
  const capture = JSON.stringify({ tools: [{ name: "ratio", description: "Scale by a ratio", inputSchema: floatSchema }] });
  assert.deepEqual(diffLock(r.tools, pinToolsList(parseJson(capture, { allowFloats: true }))), []);
});

test("the root fixture lock is unchanged by a matching manifest (a Rust-written lock, checked end to end)", () => {
  const lock = parseJson(readFileSync(join(ROOT_FIXTURES, "session-test.lock"), "utf8"));
  const pub = parsePublicKey(readFileSync(join(ROOT_FIXTURES, "session-test.pub"), "utf8"));
  const pinned = verifyLock(lock, pub).tools;
  const live = pinToolsList([{ name: "echo", description: "Echo back the input message", inputSchema: { type: "object" } }]);
  assert.deepEqual(diffLock(pinned, live), []);
});
