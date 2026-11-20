// The interop fixtures in verifiers/ts/fixtures, made by scripts/regen-fixtures.py
// from the Rust binaries. These tests need no binaries: they run on the copies.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { verifyAuditFiles } from "../src/audit.ts";
import { FileVerifyError, VerifyError } from "../src/errors.ts";
import { parseJson } from "../src/json.ts";
import type { JsonObject, JsonValue } from "../src/json.ts";
import { parsePublicKey } from "../src/keys.ts";
import { diffLock, pinToolsList, verifyLock } from "../src/lock.ts";
import { verifyReceiptFiles, verifySession } from "../src/receipt.ts";
import { TS_FIXTURES } from "../testkit/paths.ts";

const f = (...parts: string[]): string => join(TS_FIXTURES, ...parts);
const read = (...parts: string[]): string => readFileSync(f(...parts), "utf8");
const issuer = () => parsePublicKey(read("issuer.pub"));
const seal = (name: string): JsonObject => parseJson(read(`seal-${name}.mcp3r`)) as JsonObject;

function linesOf(text: string): string[] {
  return text.split("\n").filter((l) => l !== "");
}

test("issuer.pub is the raw base64url key the Rust keygen printed", () => {
  const text = read("issuer.pub");
  assert.match(text, /^[A-Za-z0-9_-]{43}\n$/);
  assert.equal(issuer().b64u, text.trim());
});

test("alice's stored chain verifies from GENESIS, as the proxy wrote it", () => {
  const r = verifyReceiptFiles([{ name: "alice.jsonl", text: read("receipts", "alice.jsonl") }], issuer(), {
    expectPrev: "GENESIS",
    cid: "fixture-alice",
  });
  assert.equal(r.receipts, 3);
});

test("bob's stored chain verifies and is a separate chain from alice's", () => {
  const r = verifyReceiptFiles([{ name: "bob.jsonl", text: read("receipts", "bob.jsonl") }], issuer(), {
    expectPrev: "GENESIS",
    cid: "fixture-bob",
  });
  assert.equal(r.receipts, 1);
  assert.throws(
    () => verifyReceiptFiles([{ name: "bob.jsonl", text: read("receipts", "bob.jsonl") }], issuer(), { cid: "fixture-alice" }),
    (e: unknown) => e instanceof FileVerifyError && e.code === "cid_mismatch",
  );
});

test("the sealed session for alice verifies and its receipts are exactly the stored chain", () => {
  const s = seal("alice");
  const r = verifySession(s, { key: issuer() });
  assert.equal(r.receipts, 3);
  const stored = linesOf(read("receipts", "alice.jsonl")).map((l) => parseJson(l) as JsonObject);
  const sealed = s["receipts"] as JsonObject[];
  assert.equal(sealed.length, stored.length);
  for (let i = 0; i < stored.length; i++) {
    assert.equal(sealed[i]["hash"], stored[i]["hash"], `receipt ${i} hash`);
  }
  assert.equal(r.head, stored[2]["hash"]);
});

test("the sealed session for bob verifies", () => {
  assert.equal(verifySession(seal("bob"), { key: issuer() }).receipts, 1);
});

test("the denied call is on the chain as deny_scope, with no receipt for the anonymous calls", () => {
  const stored = linesOf(read("receipts", "alice.jsonl")).map((l) => parseJson(l) as JsonObject);
  assert.deepEqual(
    stored.map((r) => r["decision"]),
    ["allow", "deny_scope", "allow"],
  );
});

test("the audit log verifies from GENESIS and records the refusals as well as the allowed calls", () => {
  const text = read("audit.log");
  const r = verifyAuditFiles([{ name: "audit.log", text }], { expectPrev: "GENESIS" });
  assert.equal(r.records, 8);
  const decisions = linesOf(text).map((l) => (parseJson(l) as JsonObject)["decision"]);
  assert.ok(decisions.includes("deny_scope"));
  assert.ok(decisions.includes("deny_unauthorized"));
});

test("the lock verifies: the float schema members (minimum 0.5, default 1.25) are inside the signed bytes", () => {
  const text = read("lock", "mcp3.lock");
  assert.ok(text.includes('"minimum": 0.5') || text.includes('"minimum":0.5'), "the lock carries a float");
  assert.throws(() => parseJson(text), VerifyError, "strict parsing refuses it");
  const r = verifyLock(parseJson(text, { allowFloats: true }), issuer());
  assert.deepEqual(r.tools.map((t) => t.name).sort(), ["admin", "echo", "scale"]);
});

test("the captured tools/list (a JSON-RPC response) matches the lock: no drift", () => {
  const lock = verifyLock(parseJson(read("lock", "mcp3.lock"), { allowFloats: true }), issuer());
  const live = pinToolsList(parseJson(read("lock", "tools-list.json"), { allowFloats: true }));
  assert.deepEqual(diffLock(lock.tools, live), []);
});

test("a changed upstream tool is reported as drift against the real lock", () => {
  const lock = verifyLock(parseJson(read("lock", "mcp3.lock"), { allowFloats: true }), issuer());
  const capture = parseJson(read("lock", "tools-list.json"), { allowFloats: true }) as JsonObject;
  const tools = ((capture["result"] as JsonObject)["tools"] as JsonObject[]);
  // The captured JSON-RPC response, edited: scale's description changes, admin is
  // removed, fetch is added. (No JSON.stringify round trip: the response has bigint ids.)
  const drifted: JsonValue[] = tools
    .filter((t) => t["name"] !== "admin")
    .map((t) => (t["name"] === "scale" ? { ...t, description: "Scale a ratio, now with rounding" } : t));
  drifted.push({ name: "fetch", description: "Fetch a URL", inputSchema: { type: "object" } });
  const live = pinToolsList(drifted);
  assert.deepEqual(diffLock(lock.tools, live), [
    { kind: "added", name: "fetch" },
    { kind: "changed", name: "scale" },
    { kind: "removed", name: "admin" },
  ]);
});

test("tampering with the stored chain is caught, and so is truncating it against the sealed head", () => {
  const text = read("receipts", "alice.jsonl");
  const key = issuer();
  assert.throws(
    () => verifyReceiptFiles([{ name: "t", text: text.replace('"decision":"allow"', '"decision":"deny_scope"') }], key),
    (e: unknown) => e instanceof FileVerifyError && e.code === "hash_mismatch",
  );
  const lines = linesOf(text);
  const sealedHead = (seal("alice")["receipts"] as JsonObject[])[2]["hash"] as string;
  assert.throws(
    () => verifyReceiptFiles([{ name: "t", text: lines.slice(0, 2).join("\n") + "\n" }], key, {
      expectPrev: "GENESIS",
      expectHead: sealedHead,
    }),
    (e: unknown) => e instanceof FileVerifyError && e.code === "head_mismatch",
  );
});

test("tampering with a sealed file is caught by the seal", () => {
  const text = read("seal-alice.mcp3r");
  const edited = text.replace('"decision":"allow"', '"decision":"deny_scope"');
  assert.notEqual(edited, text);
  assert.throws(() => verifySession(parseJson(edited), { key: issuer() }), (e: unknown) => e instanceof VerifyError);
});
