// Sealed sessions (session.mcp3r.v1): the root fixtures and every way a seal
// can be wrong.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { FileVerifyError, UsageError, VerifyError } from "../src/errors.ts";
import { digestOf, parseJson } from "../src/json.ts";
import type { JsonObject, JsonValue } from "../src/json.ts";
import { parsePublicKey } from "../src/keys.ts";
import { merkleRoot, verifySession } from "../src/receipt.ts";
import { buildChain, buildSeal, keyFromSeed, merkleByHand, signedReceipt, receiptFields } from "../testkit/crypto.ts";
import { ROOT_FIXTURES } from "../testkit/paths.ts";

const key = keyFromSeed("mcp3-session-test-seed-000000001");
const other = keyFromSeed("mcp3-session-test-seed-000000002");

function expectCode(fn: () => unknown, code: string, pattern?: RegExp): void {
  assert.throws(
    fn,
    (e: unknown) => e instanceof VerifyError && e.code === code && (pattern === undefined || pattern.test(e.message)),
    `expected VerifyError ${code}`,
  );
}

function clone(v: JsonObject): JsonObject {
  return parseJson(JSON.stringify(v, (_k, x) => (typeof x === "bigint" ? Number(x) : x))) as JsonObject;
}

test("root fixture fixtures/session-test.mcp3r verifies against its pinned issuer key", () => {
  const seal = parseJson(readFileSync(join(ROOT_FIXTURES, "session-test.mcp3r"), "utf8"));
  const pub = parsePublicKey(readFileSync(join(ROOT_FIXTURES, "session-test.pub"), "utf8"));
  const r = verifySession(seal, { key: pub });
  assert.equal(r.receipts, 2);
  assert.equal(r.keySource, "pinned");
  assert.equal(r.merkleRoot, (seal as JsonObject)["merkle_root"]);
  assert.equal(r.head.startsWith("sha256:"), true);
});

test("root fixture: tampering a decision in the stored file is rejected", () => {
  const text = readFileSync(join(ROOT_FIXTURES, "session-test.mcp3r"), "utf8");
  assert.ok(text.includes('"decision":"allow"'), "fixture has an allow decision to tamper");
  const seal = parseJson(text.replace('"decision":"allow"', '"decision":"deny_scope"'));
  const pub = parsePublicKey(readFileSync(join(ROOT_FIXTURES, "session-test.pub"), "utf8"));
  expectCode(() => verifySession(seal, { key: pub }), "hash_mismatch");
});

test("a tampered decision with its hash recomputed still fails the signature", () => {
  const { receipts } = buildChain(key, 2);
  const forged = clone(receipts[0]);
  forged["decision"] = "deny_scope";
  const { sig } = forged as { sig: string };
  const body = { ...forged };
  delete body["hash"];
  delete body["sig"];
  forged["hash"] = "sha256:" + digestOf(body).toString("hex");
  forged["sig"] = sig;
  const seal = buildSeal(key, [forged, receipts[1]]);
  expectCode(() => verifySession(seal, { key: key.pub }), "bad_signature");
});

test("a reordered chain is rejected at the first out-of-place receipt", () => {
  const { receipts } = buildChain(key, 3);
  const seal = buildSeal(key, [receipts[1], receipts[0], receipts[2]]);
  expectCode(() => verifySession(seal, { key: key.pub }), "chain_broken", /index 0/);
});

test("a receipt removed from the end is caught by the Merkle root", () => {
  const { receipts } = buildChain(key, 3);
  const full = buildSeal(key, receipts);
  const truncated = { ...full, receipts: receipts.slice(0, 2) };
  expectCode(() => verifySession(truncated, { key: key.pub }), "root_mismatch");
});

test("a receipt removed from the front, re-sealed honestly, fails the chain start", () => {
  const { receipts } = buildChain(key, 3);
  const seal = buildSeal(key, receipts.slice(1));
  expectCode(() => verifySession(seal, { key: key.pub }), "chain_broken", /index 0/);
});

test("a seal made by another key is refused against the pinned key", () => {
  const { receipts } = buildChain(other, 2);
  const seal = buildSeal(other, receipts);
  expectCode(() => verifySession(seal, { key: key.pub }), "key_mismatch");
});

test("a valid chain sealed under the pinned key verifies; the same chain with another pinned key fails", () => {
  const { receipts } = buildChain(key, 2);
  const seal = buildSeal(key, receipts);
  assert.equal(verifySession(seal, { key: key.pub }).receipts, 2);
  expectCode(() => verifySession(seal, { key: other.pub }), "key_mismatch");
});

test("seal signature tampering: a flipped signature byte, an edited root, an extra field", () => {
  const { receipts } = buildChain(key, 2);
  const seal = buildSeal(key, receipts);

  const sig = Buffer.from(seal["sig"] as string, "base64url");
  sig[10] ^= 0x40;
  expectCode(
    () => verifySession({ ...seal, sig: sig.toString("base64url") }, { key: key.pub }),
    "bad_signature",
  );

  const otherRoot = "sha256:" + "00".repeat(32);
  expectCode(() => verifySession({ ...seal, merkle_root: otherRoot }, { key: key.pub }), "root_mismatch");

  // The seal signature covers every field except sig, so an unknown field is part of what was signed.
  expectCode(() => verifySession({ ...seal, note: "added later" }, { key: key.pub }), "bad_signature");
});

test("the trusted key comes from the caller; the embedded one needs an explicit opt-in", () => {
  const { receipts } = buildChain(key, 2);
  const seal = buildSeal(key, receipts);
  assert.throws(() => verifySession(seal, {}), UsageError);
  const r = verifySession(seal, { trustEmbeddedKey: true });
  assert.equal(r.keySource, "embedded");
  assert.equal(r.receipts, 2);
});

test("merkle roots for 1, 2, 3 and 5 leaves match the written-out rule", () => {
  for (const n of [1, 2, 3, 5]) {
    const { receipts } = buildChain(key, n);
    const hashes = receipts.map((r) => r.hash as string);
    assert.equal(merkleRoot(hashes), merkleByHand(hashes), `${n} leaves`);
    assert.equal(verifySession(buildSeal(key, receipts), { key: key.pub }).receipts, n);
  }
});

test("merkle root: one leaf is the leaf; an odd node is paired with itself; order matters", () => {
  const h = (c: string): string => "sha256:" + c.repeat(64);
  assert.equal(merkleRoot([h("a")]), h("a"));
  const abc = merkleRoot([h("a"), h("b"), h("c")]);
  const acb = merkleRoot([h("a"), h("c"), h("b")]);
  assert.notEqual(abc, acb);
  assert.throws(() => merkleRoot([]), VerifyError);
  assert.throws(() => merkleRoot(["sha256:xyz"]), VerifyError);
});

test("a seal with no receipts, a wrong version, or a missing signature is a shape error", () => {
  const { receipts } = buildChain(key, 1);
  const seal = buildSeal(key, receipts);
  expectCode(() => verifySession({ ...seal, receipts: [] }, { key: key.pub }), "shape");
  expectCode(() => verifySession({ ...seal, v: "session.mcp3r.v0" }, { key: key.pub }), "shape");
  const { sig: _sig, ...unsigned } = seal;
  expectCode(() => verifySession(unsigned, { key: key.pub }), "shape");
});

test("a receipt with a wrong version or missing signature is refused inside a seal", () => {
  const r = signedReceipt(key, receiptFields("GENESIS"));
  const wrongV = signedReceipt(key, receiptFields("GENESIS", { v: "execution.receipt.v0" }));
  expectCode(() => verifySession(buildSeal(key, [wrongV]), { key: key.pub }), "shape", /receipt 0/);
  const { sig: _s, ...nosig } = r;
  expectCode(() => verifySession(buildSeal(key, [nosig as JsonObject]), { key: key.pub }), "shape");
});

test("a chain may start at GENESIS:epoch-N, but only as its first receipt", () => {
  const first = signedReceipt(key, receiptFields("GENESIS:epoch-3"));
  const second = signedReceipt(key, receiptFields(first["hash"] as string));
  assert.equal(verifySession(buildSeal(key, [first, second]), { key: key.pub }).receipts, 2);

  const third = signedReceipt(key, receiptFields("GENESIS:epoch-4"));
  expectCode(() => verifySession(buildSeal(key, [first, third]), { key: key.pub }), "chain_broken");
});

test("the pinned key and the seal's issuer_pub must agree byte for byte", () => {
  const { receipts } = buildChain(key, 1);
  const seal = buildSeal(key, receipts);
  const bad: JsonValue = { ...seal, issuer_pub: "AAAA" };
  assert.throws(() => verifySession(bad, { key: key.pub }), VerifyError);
});

test("FileVerifyError carries the file name (used by the CLI report)", () => {
  const e = new FileVerifyError("x.mcp3r", new VerifyError("hash_mismatch", "hash mismatch"));
  assert.equal(e.file, "x.mcp3r");
  assert.equal(e.code, "hash_mismatch");
  assert.ok(e instanceof VerifyError);
});
