// Stored receipt chains: the per-caller JSONL files the proxy writes to receipts_dir.

import { test } from "node:test";
import assert from "node:assert/strict";

import { FileVerifyError, VerifyError } from "../src/errors.ts";
import { verifyReceiptChain, verifyReceiptFiles } from "../src/receipt.ts";
import { buildChain, keyFromSeed, merkleByHand, signedReceipt, receiptFields } from "../testkit/crypto.ts";

const key = keyFromSeed("mcp3-receipts-test-seed-00000001");
const other = keyFromSeed("mcp3-receipts-test-seed-00000002");

function fileCode(fn: () => unknown, code: string, pattern?: RegExp): void {
  assert.throws(
    fn,
    (e: unknown) =>
      e instanceof FileVerifyError &&
      e.code === code &&
      (pattern === undefined || pattern.test(e.message)),
    `expected FileVerifyError ${code}`,
  );
}

const one = (name: string, text: string) => [{ name, text }];

test("a clean stored chain verifies: count, head and merkle root", () => {
  const { receipts, text } = buildChain(key, 3);
  const r = verifyReceiptFiles(one("alice.jsonl", text), key.pub, { expectPrev: "GENESIS" });
  assert.equal(r.receipts, 3);
  assert.equal(r.head, receipts[2].hash);
  assert.equal(r.merkleRoot, merkleByHand(receipts.map((x) => x.hash as string)));
});

test("a torn last line (a crash mid-write) FAILS, even though the lines before it are fine", () => {
  const { text } = buildChain(key, 3);
  const torn = text.slice(0, text.length - 12);
  fileCode(() => verifyReceiptFiles(one("alice.jsonl", torn), key.pub), "json", /torn write/);
});

test("a complete last line with no newline FAILS unless explicitly allowed", () => {
  const { receipts, text } = buildChain(key, 2);
  const unterminated = text.replace(/\n$/, "");
  fileCode(() => verifyReceiptFiles(one("a.jsonl", unterminated), key.pub), "unterminated");
  const r = verifyReceiptFiles(one("a.jsonl", unterminated), key.pub, { allowUnterminated: true });
  assert.equal(r.head, receipts[1].hash);
});

test("CRLF line endings verify", () => {
  const { text } = buildChain(key, 3);
  const r = verifyReceiptFiles(one("crlf.jsonl", text.replace(/\n/g, "\r\n")), key.pub, { expectPrev: "GENESIS" });
  assert.equal(r.receipts, 3);
});

test("trailing blank lines (LF, CRLF, spaces) are accepted", () => {
  const { text } = buildChain(key, 2);
  const r = verifyReceiptFiles(one("a.jsonl", text + "\n\n   \r\n\r\n"), key.pub);
  assert.equal(r.receipts, 2);
  const r2 = verifyReceiptFiles(one("a.jsonl", text.replace(/\n/g, "\r\n") + "  "), key.pub, { allowUnterminated: true });
  assert.equal(r2.receipts, 2);
});

test("an empty file fails unless --allow-empty", () => {
  fileCode(() => verifyReceiptFiles(one("empty.jsonl", ""), key.pub), "empty");
  fileCode(() => verifyReceiptFiles(one("blank.jsonl", "\n  \n"), key.pub), "empty");
  const r = verifyReceiptFiles(one("empty.jsonl", ""), key.pub, { allowEmpty: true });
  assert.equal(r.receipts, 0);
  assert.equal(r.head, undefined);
});

test("a UTF-8 byte order mark before the first receipt is a failure", () => {
  const { text } = buildChain(key, 1);
  fileCode(() => verifyReceiptFiles(one("bom.jsonl", "﻿" + text), key.pub), "json");
});

test("GENESIS: a chain must start at GENESIS when demanded", () => {
  const { text } = buildChain(key, 2);
  verifyReceiptFiles(one("a.jsonl", text), key.pub, { expectPrev: "GENESIS" });
  const { text: mid } = buildChain(key, 2, { start: "sha256:" + "ab".repeat(32) });
  fileCode(() => verifyReceiptFiles(one("mid.jsonl", mid), key.pub, { expectPrev: "GENESIS" }), "chain_broken");
  // Without the demand, the first prev_hash is accepted and reported.
  const r = verifyReceiptFiles(one("mid.jsonl", mid), key.pub);
  assert.equal(r.receipts, 2);
});

test("GENESIS:epoch-N starts a chain after an in-memory rollover; a demanded GENESIS refuses it", () => {
  const { text } = buildChain(key, 2, { start: "GENESIS:epoch-7" });
  const r = verifyReceiptFiles(one("epoch.jsonl", text), key.pub);
  assert.equal(r.receipts, 2);
  fileCode(() => verifyReceiptFiles(one("epoch.jsonl", text), key.pub, { expectPrev: "GENESIS" }), "chain_broken");
});

test("a GENESIS:epoch-N marker in the middle of a chain is a break", () => {
  const first = signedReceipt(key, receiptFields("GENESIS"));
  const jump = signedReceipt(key, receiptFields("GENESIS:epoch-2"));
  const text = [first, jump].map((r) => JSON.stringify(r, (_k, x) => (typeof x === "bigint" ? Number(x) : x)) + "\n").join("");
  fileCode(() => verifyReceiptFiles(one("bad.jsonl", text), key.pub), "chain_broken", /line 2/);
});

test("--prev continues a chain from an earlier file; --head detects a truncated or extended chain", () => {
  const { receipts } = buildChain(key, 4);
  const lines = receipts.map((r) => JSON.stringify(r, (_k, x) => (typeof x === "bigint" ? Number(x) : x)) + "\n");
  const a = lines.slice(0, 2).join("");
  const b = lines.slice(2).join("");
  const head = receipts[3].hash as string;

  const whole = verifyReceiptFiles([{ name: "a", text: a }, { name: "b", text: b }], key.pub, {
    expectPrev: "GENESIS",
    expectHead: head,
  });
  assert.equal(whole.receipts, 4);
  assert.equal(whole.head, head);

  // The second file alone, continuing from the first file's head.
  const cont = verifyReceiptFiles(one("b", b), key.pub, { expectPrev: receipts[1].hash as string, expectHead: head });
  assert.equal(cont.receipts, 2);

  fileCode(
    () => verifyReceiptFiles(one("b", b), key.pub, { expectPrev: "sha256:" + "00".repeat(32) }),
    "chain_broken",
  );
  fileCode(
    () => verifyReceiptFiles([{ name: "a", text: a }, { name: "b", text: b }], key.pub, {
      expectPrev: "GENESIS",
      expectHead: receipts[2].hash as string,
    }),
    "head_mismatch",
    /truncated or extended/,
  );
});

test("dropping the last complete line is only caught when the expected head is given", () => {
  const { receipts, text } = buildChain(key, 3);
  const truncated = text.split("\n").slice(0, 2).join("\n") + "\n";
  const shorter = verifyReceiptFiles(one("t", truncated), key.pub, { expectPrev: "GENESIS" });
  assert.equal(shorter.receipts, 2, "a shorter chain is still a valid chain");
  fileCode(
    () => verifyReceiptFiles(one("t", truncated), key.pub, { expectPrev: "GENESIS", expectHead: receipts[2].hash as string }),
    "head_mismatch",
  );
});

test("a tampered decision is caught by the hash; a reordered file by the chain", () => {
  const { text } = buildChain(key, 3);
  fileCode(
    () => verifyReceiptFiles(one("t", text.replace('"decision":"allow"', '"decision":"deny_scope"')), key.pub),
    "hash_mismatch",
  );
  const lines = text.split("\n").filter((l) => l !== "");
  const reordered = [lines[1], lines[0], lines[2]].join("\n") + "\n";
  fileCode(() => verifyReceiptFiles(one("r", reordered), key.pub), "chain_broken", /line 2/);
});

test("a deleted middle line breaks the chain", () => {
  const { text } = buildChain(key, 3);
  const lines = text.split("\n").filter((l) => l !== "");
  fileCode(() => verifyReceiptFiles(one("d", [lines[0], lines[2]].join("\n") + "\n"), key.pub), "chain_broken");
});

test("a wrong issuer key fails every receipt's signature", () => {
  const { text } = buildChain(key, 2);
  fileCode(() => verifyReceiptFiles(one("a", text), other.pub), "bad_signature");
});

test("--cid: every receipt must be for the named caller", () => {
  const { text } = buildChain(key, 2, { cid: "alice" });
  verifyReceiptFiles(one("a", text), key.pub, { cid: "alice" });
  fileCode(() => verifyReceiptFiles(one("a", text), key.pub, { cid: "bob" }), "cid_mismatch");
});

test("a failing file in a multi-file run is named in the error", () => {
  const { text } = buildChain(key, 2);
  const bad = text.replace('"decision":"allow"', '"decision":"x"');
  fileCode(
    () => verifyReceiptFiles([{ name: "good.jsonl", text }, { name: "bad.jsonl", text: bad }], key.pub),
    "hash_mismatch",
  );
  try {
    verifyReceiptFiles([{ name: "good.jsonl", text }, { name: "bad.jsonl", text: bad }], key.pub);
    assert.fail("should throw");
  } catch (e) {
    assert.equal((e as FileVerifyError).file, "bad.jsonl");
  }
});

test("chain summary for one text: merkle root only when there are receipts", () => {
  const { text } = buildChain(key, 1);
  const s = verifyReceiptChain(text, key.pub, { expectPrev: "GENESIS" });
  assert.equal(s.receipts, 1);
  assert.equal(s.firstPrev, "GENESIS");
  const empty = verifyReceiptChain("", key.pub);
  assert.equal(empty.merkleRoot, undefined);
  assert.throws(() => verifyReceiptChain(text, key.pub, { expectPrev: "bogus" }), VerifyError);
});
