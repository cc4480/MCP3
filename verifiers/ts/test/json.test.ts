// Strict parsing and canonical JSON. The golden vector below is the interop
// contract with the Rust code.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

import {
  JsonError,
  canonicalBytes,
  canonicalString,
  digestOf,
  formatF64,
  parseJson,
} from "../src/json.ts";
import { VerifyError } from "../src/errors.ts";
import { verifyReceipt } from "../src/receipt.ts";
import { keyFromSeed, signDigest } from "../testkit/crypto.ts";
import { REPO_ROOT, TS_FIXTURES } from "../testkit/paths.ts";

// --- golden vector ------------------------------------------------------------
// COPIED from rust/mcpn-runtime/src/receipt.rs (the `golden_vector_pinned_bytes`
// test). They must match it: the drift guard below reads that file and fails if
// the two ever disagree.
const GOLDEN_SEED = "mcp3-golden-vector-seed-00000001";
const GOLDEN_BYTES =
  '{"act":["user:alice"],"args_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","cid":"golden","decision":"allow","policy_version":"1","prev_hash":"GENESIS","result_hash":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","tool":"search","ts_ms":1700000000000,"v":"execution.receipt.v1"}';
const GOLDEN_HASH = "sha256:4340dc7c4bb4d41e149c99ce3d1c8cc2f399207fa9b8e4c1382e25a345cc7be8";
const GOLDEN_SIG = "bUNBvsNCBI6xo_Y9mdbSbzNiDR6prnrxT6squDDMf_OTNOyD2oJn2NG1tQH5uh-uTkUM0sBoNMeWfNZlJ1XFCQ";

function rejects(text: string, pattern: RegExp): void {
  assert.throws(
    () => parseJson(text),
    (e: unknown) => e instanceof JsonError && pattern.test((e as Error).message),
    `expected ${JSON.stringify(text)} to be refused`,
  );
}

test("golden vector: canonical bytes, hash and signature reproduce the Rust constants", () => {
  const parsed = parseJson(GOLDEN_BYTES);
  assert.equal(canonicalString(parsed), GOLDEN_BYTES, "canonical bytes");
  assert.equal("sha256:" + digestOf(parsed).toString("hex"), GOLDEN_HASH, "hash");
  const key = keyFromSeed(GOLDEN_SEED);
  assert.equal(signDigest(key, digestOf(parsed)), GOLDEN_SIG, "signature over the raw digest");
  const receipt = parseJson(GOLDEN_BYTES.replace(/\}$/, `,"hash":"${GOLDEN_HASH}","sig":"${GOLDEN_SIG}"}`));
  verifyReceipt(receipt, key.pub);
});

test("golden constants still match rust/mcpn-runtime/src/receipt.rs", (t) => {
  const rs = join(REPO_ROOT, "rust", "mcpn-runtime", "src", "receipt.rs");
  if (!existsSync(rs)) {
    t.skip("rust source not present");
    return;
  }
  const src = readFileSync(rs, "utf8");
  const bytes = /const GOLDEN_BYTES: &str = r#"(.*?)"#;/.exec(src)?.[1];
  const hash = /const GOLDEN_HASH: &str = "([^"]*)";/.exec(src)?.[1];
  const sig = /const GOLDEN_SIG: &str = "([^"]*)";/.exec(src)?.[1];
  const seed = /const GOLDEN_SEED: \[u8; 32\] = \*b"([^"]*)";/.exec(src)?.[1];
  assert.equal(bytes, GOLDEN_BYTES);
  assert.equal(hash, GOLDEN_HASH);
  assert.equal(sig, GOLDEN_SIG);
  assert.equal(seed, GOLDEN_SEED);
});

test("sorted keys, compact separators", () => {
  const v = parseJson('{ "b" : 1, "a" : {"d":2,"c":[3,{"y":1,"x":2}]} }');
  assert.equal(canonicalString(v), '{"a":{"c":[3,{"x":2,"y":1}],"d":2},"b":1}');
});

test("keys sort by code point, not UTF-16 unit", () => {
  // U+FF5E sorts before U+1F600 by code point; UTF-16 would put the surrogate pair first.
  const v = parseJson('{"\\ud83d\\ude00":2,"\\uff5e":1}');
  assert.equal(canonicalString(v), '{"～":1,"\u{1F600}":2}');
});

test("non-ASCII is emitted raw as UTF-8", () => {
  const v = parseJson('{"tool":"日本語-café","note":"emoji \\ud83d\\ude00 and \\u00e9"}');
  const canon = canonicalString(v);
  assert.equal(canon, '{"note":"emoji \u{1F600} and é","tool":"日本語-café"}');
  const bytes = canonicalBytes(v);
  assert.ok(Buffer.from(bytes).includes(Buffer.from([0xc3, 0xa9])), "e-acute is the two UTF-8 bytes c3 a9");
  assert.ok(!canon.includes("\\u"), "no \\u escapes for non-ASCII");
});

test("only quote, backslash and control characters are escaped, as serde_json does", () => {
  const v = parseJson('"\\u0001\\b\\t\\n\\f\\r\\"\\\\\\/\\u007f\\u2028\\u001f"');
  assert.equal(canonicalString(v), '"\\u0001\\b\\t\\n\\f\\r\\"\\\\/\u007f \\u001f"');
});

test("integers are exact: u64 and i64 extremes, and beyond 2^53", () => {
  const v = parseJson('{"max_u64":18446744073709551615,"min_i64":-9223372036854775808,"big53":9007199254740993}');
  assert.equal((v as Record<string, unknown>)["max_u64"], 18446744073709551615n);
  assert.equal((v as Record<string, unknown>)["big53"], 9007199254740993n);
  assert.equal(
    canonicalString(v),
    '{"big53":9007199254740993,"max_u64":18446744073709551615,"min_i64":-9223372036854775808}',
  );
});

test("integers outside 64 bits and -0 are refused", () => {
  rejects("18446744073709551616", /64-bit/);
  rejects("-9223372036854775809", /64-bit/);
  rejects("-0", /-0/);
});

test("floats, NaN and Infinity are refused in signed content by default", () => {
  for (const text of ["1.5", "1.0", "1e3", "1E3", "NaN", "Infinity", "-Infinity", '{"a":0.1}']) {
    assert.throws(() => parseJson(text), JsonError, `default parse must refuse ${text}`);
  }
});

test("floats parse only with allowFloats, and print the way serde_json prints them", () => {
  assert.equal(canonicalString(parseJson("[1.5, 2]", { allowFloats: true })), "[1.5,2]");
  assert.equal(canonicalString(parseJson("1.0", { allowFloats: true })), "1.0");
  assert.throws(() => parseJson("NaN", { allowFloats: true }), JsonError, "NaN is never JSON");
});

test("formatF64 matches serde_json (ryu) on the cases that matter", () => {
  const cases: Array<[number, string]> = [
    [1, "1.0"],
    [0.5, "0.5"],
    [0.1, "0.1"],
    [100, "100.0"],
    [123456.789, "123456.789"],
    [1e15, "1000000000000000.0"],
    [1e16, "1e16"],
    [1e21, "1e21"],
    [1.5e-7, "1.5e-7"],
    [-0, "-0.0"],
    [-2.5, "-2.5"],
  ];
  for (const [x, want] of cases) assert.equal(formatF64(x), want, `formatF64(${x})`);
  assert.throws(() => formatF64(Number.NaN), VerifyError);
  assert.throws(() => formatF64(Number.POSITIVE_INFINITY), VerifyError);
});

test("duplicate keys are refused at any depth, including __proto__", () => {
  rejects('{"a":1,"a":2}', /duplicate key/);
  rejects('{"x":{"a":1,"a":1}}', /duplicate key/);
  rejects('[{"k":1,"k":1}]', /duplicate key/);
  rejects('{"__proto__":1,"__proto__":2}', /duplicate key/);
});

test("__proto__ is an ordinary key on a prototype-free object", () => {
  const v = parseJson('{"__proto__":{"x":1}}') as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(v), null);
  assert.equal(canonicalString(v as never), '{"__proto__":{"x":1}}');
});

test("lone surrogates are refused, escaped or raw", () => {
  rejects('"\\ud800"', /surrogate/);
  rejects('"\\udc00"', /surrogate/);
  rejects('"\\ud83d\\u0041"', /surrogate/);
  assert.throws(() => parseJson('"\uD800"'), JsonError, "raw lone surrogate in the input text");
});

test("a byte order mark before the text is refused", () => {
  rejects("﻿{}", /byte order mark/);
});

test("nesting: 128 containers parse, 129 are refused", () => {
  assert.doesNotThrow(() => parseJson("[".repeat(128) + "]".repeat(128)));
  rejects("[".repeat(129) + "]".repeat(129), /nesting too deep/);
});

test("strict syntax: leading zeros, plus sign, trailing commas, comments, trailing text", () => {
  for (const text of ["01", "+1", "[1,]", '{"a":1,}', "// c\n{}", "{} x", "", "   ", "tru", '"\\x41"', "[1 2]", '"\u0001"']) {
    assert.throws(() => parseJson(text), JsonError, `must refuse ${JSON.stringify(text)}`);
  }
});

test("whitespace around the value is accepted", () => {
  assert.equal(canonicalString(parseJson(' \t\r\n{ "k" : "" } \n')), '{"k":""}');
});

test("py-vectors.json: the Python implementation's canonical bytes, hashes and signatures", () => {
  const vectors = JSON.parse(readFileSync(join(TS_FIXTURES, "py-vectors.json"), "utf8")) as {
    seed_utf8: string;
    cases: Array<{ name: string; input: string; canonical: string; sha256: string; sig: string }>;
  };
  assert.ok(vectors.cases.length >= 5, "vector file has cases");
  const key = keyFromSeed(vectors.seed_utf8);
  for (const c of vectors.cases) {
    const canon = canonicalString(parseJson(c.input));
    assert.equal(canon, c.canonical, `${c.name}: canonical`);
    const digest = createHash("sha256").update(canon, "utf8").digest();
    assert.equal(digest.toString("hex"), c.sha256, `${c.name}: sha256`);
    assert.equal(signDigest(key, digest), c.sig, `${c.name}: signature`);
  }
});
