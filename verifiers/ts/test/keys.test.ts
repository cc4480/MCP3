import { test } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes } from "node:crypto";

import { VerifyError } from "../src/errors.ts";
import { b64uDecode, b64uEncode, isWeakOrInvalidPoint, parsePublicKey, publicKeyFromRaw, verifySignature } from "../src/keys.ts";
import { keyFromSeed, signDigest } from "../testkit/crypto.ts";

const key = keyFromSeed("mcp3-keys-test-seed-000000000001");

function refused(fn: () => unknown, pattern?: RegExp): void {
  assert.throws(fn, (e: unknown) => e instanceof VerifyError && (pattern === undefined || pattern.test(e.message)));
}

test("base64url round-trips, unpadded", () => {
  for (let n = 0; n < 40; n++) {
    const bytes = randomBytes(n);
    const s = b64uEncode(bytes);
    assert.ok(!s.includes("=") && !s.includes("+") && !s.includes("/"), "unpadded URL alphabet only");
    assert.deepEqual(b64uDecode(s), bytes);
  }
});

test("base64url decoding is strict: one canonical spelling per byte string", () => {
  refused(() => b64uDecode("AA=="), /canonical unpadded/);
  refused(() => b64uDecode("AB+/"), /canonical unpadded/);
  refused(() => b64uDecode(" AAAA"), /canonical unpadded/);
  refused(() => b64uDecode("AAAA\n"), /canonical unpadded/);
  refused(() => b64uDecode("A"), /canonical unpadded/);
  // 43 chars with non-zero bits in the last character's padding: same bytes, different spelling.
  const zeroKey = "A".repeat(43);
  assert.deepEqual(b64uDecode(zeroKey), Buffer.alloc(32));
  refused(() => b64uDecode(zeroKey.slice(0, 42) + "B"), /canonical unpadded/);
});

test("raw 32-byte public key (mcpn keygen --format raw) is accepted", () => {
  const parsed = parsePublicKey(key.pub.b64u);
  assert.deepEqual(parsed.raw, key.pub.raw);
  assert.equal(parsed.b64u, key.pub.b64u);
});

test("a raw key with surrounding whitespace (a trailing newline from a file) is accepted", () => {
  assert.deepEqual(parsePublicKey(key.pub.b64u + "\n").raw, key.pub.raw);
  assert.deepEqual(parsePublicKey("  " + key.pub.b64u + "\r\n").raw, key.pub.raw);
});

test("raw keys of the wrong length are refused", () => {
  refused(() => parsePublicKey(b64uEncode(randomBytes(31))), /32 bytes, got 31/);
  refused(() => parsePublicKey(b64uEncode(randomBytes(33))), /32 bytes, got 33/);
  refused(() => parsePublicKey(b64uEncode(randomBytes(0))), /32 bytes/);
  refused(() => publicKeyFromRaw(randomBytes(16)), /32 bytes, got 16/);
});

test("a standard-base64 key with padding is refused", () => {
  const std = key.pub.raw.toString("base64");
  assert.ok(std.endsWith("="), "the 32-byte key needs padding in standard base64");
  refused(() => parsePublicKey(std), /canonical unpadded/);
});

test("SPKI PEM public key (mcpn keygen default) is accepted", () => {
  const pem = createPublicKey(key.priv).export({ type: "spki", format: "pem" }).toString();
  assert.ok(pem.startsWith("-----BEGIN PUBLIC KEY-----"));
  assert.deepEqual(parsePublicKey(pem).raw, key.pub.raw);
});

test("SPKI PEM with CRLF line endings is accepted", () => {
  const pem = createPublicKey(key.priv).export({ type: "spki", format: "pem" }).toString();
  assert.deepEqual(parsePublicKey(pem.replace(/\n/g, "\r\n")).raw, key.pub.raw);
});

test("a PEM file with more than one block is refused, not silently truncated", () => {
  const pem = createPublicKey(key.priv).export({ type: "spki", format: "pem" }).toString();
  const other = createPublicKey(keyFromSeed("mcp3-keys-test-seed-000000000002").priv).export({ type: "spki", format: "pem" }).toString();
  refused(() => parsePublicKey(pem + other), /single/);
});

test("a private key is refused even though it contains the public half", () => {
  const pkcs8 = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), key.seed]),
    format: "der",
    type: "pkcs8",
  }).export({ type: "pkcs8", format: "pem" }).toString();
  refused(() => parsePublicKey(pkcs8), /private key/);
});

test("an RSA public key is refused: only Ed25519 is accepted", () => {
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString();
  refused(() => parsePublicKey(rsa), /rsa/);
});

test("anything that is neither a key nor base64url is refused", () => {
  refused(() => parsePublicKey("not a key"));
  refused(() => parsePublicKey("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"));
  refused(() => parsePublicKey(""));
});

test("signatures: a valid one passes; wrong length, wrong key, bad encoding fail", () => {
  const digest = randomBytes(32);
  const sig = signDigest(key, digest);
  verifySignature(key.pub, digest, sig);

  refused(() => verifySignature(key.pub, digest, b64uEncode(randomBytes(63))), /bad signature/);
  refused(() => verifySignature(key.pub, digest, b64uEncode(randomBytes(65))), /bad signature/);

  const other = keyFromSeed("mcp3-keys-test-seed-000000000002");
  refused(() => verifySignature(other.pub, digest, sig), /bad signature/);

  const flipped = Buffer.from(sig, "base64url");
  flipped[0] ^= 1;
  refused(() => verifySignature(key.pub, digest, b64uEncode(flipped)), /bad signature/);

  refused(() => verifySignature(key.pub, digest, sig + "=="), /canonical unpadded/);
});

test("points of small order, non-canonical encodings and off-curve values are refused as keys", () => {
  // The eight points of small order (identity, order 2, order 4, and the order-8 pairs), their
  // sign-bit variants, and a non-canonical y >= p. A forger can use these to make signatures
  // that verify for any message, so a pinned or embedded key must never be one of them.
  const weak = [
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  ];
  for (const h of weak) {
    assert.equal(isWeakOrInvalidPoint(Buffer.from(h, "hex")), true, `refused: ${h}`);
    refused(() => publicKeyFromRaw(Buffer.from(h, "hex")), /small order|not a valid/);
    refused(() => parsePublicKey(b64uEncode(Buffer.from(h, "hex"))), /small order|not a valid/);
  }
});

test("the Ed25519 base point and ordinary keys are accepted (the check does not over-refuse)", () => {
  const base = Buffer.from("5866666666666666666666666666666666666666666666666666666666666666", "hex");
  assert.equal(isWeakOrInvalidPoint(base), false);
  assert.equal(publicKeyFromRaw(base).raw.length, 32);
  for (let i = 1; i <= 25; i++) {
    assert.equal(isWeakOrInvalidPoint(keyFromSeed(Buffer.alloc(32, i)).pub.raw), false, `seed ${i}`);
  }
});
