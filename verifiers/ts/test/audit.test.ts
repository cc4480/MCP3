// The audit log's hash chain (audit.<ms>-NNN.log rotation, JSONL records).

import { test } from "node:test";
import assert from "node:assert/strict";

import { FileVerifyError, VerifyError } from "../src/errors.ts";
import { verifyAuditChain, verifyAuditFiles } from "../src/audit.ts";
import { buildAudit } from "../testkit/crypto.ts";

function auditErr(fn: () => unknown, code: string, pattern?: RegExp): void {
  assert.throws(
    fn,
    (e: unknown) => e instanceof VerifyError && e.code === code && (pattern === undefined || pattern.test(e.message)),
    `expected VerifyError ${code}`,
  );
}

test("a written chain verifies: record count, first prev and head", () => {
  const { text, head } = buildAudit(5);
  const s = verifyAuditChain(text, { expectPrev: "GENESIS" });
  assert.equal(s.records, 5);
  assert.equal(s.firstPrev, "GENESIS");
  assert.equal(s.head, head);
});

test("an edited record is caught: its hash no longer matches", () => {
  const { text } = buildAudit(4);
  const lines = text.split("\n");
  lines[1] = lines[1].replace('"status":200', '"status":500');
  auditErr(() => verifyAuditChain(lines.join("\n")), "hash_mismatch", /record was modified/);
});

test("a deleted record breaks the chain", () => {
  const { text } = buildAudit(4);
  const lines = text.split("\n").filter((l) => l !== "");
  auditErr(() => verifyAuditChain([lines[0], lines[2], lines[3]].join("\n") + "\n"), "chain_broken");
});

test("reordered records break the chain", () => {
  const { text } = buildAudit(3);
  const lines = text.split("\n").filter((l) => l !== "");
  auditErr(() => verifyAuditChain([lines[1], lines[0], lines[2]].join("\n") + "\n"), "chain_broken", /line 2/);
});

test("a torn last line (crash mid-write) is a failure", () => {
  const { text } = buildAudit(3);
  auditErr(() => verifyAuditChain(text.slice(0, text.length - 9)), "json", /torn write/);
});

test("a complete last line with no newline fails unless allowUnterminated", () => {
  const { text, head } = buildAudit(2);
  const bare = text.replace(/\n$/, "");
  auditErr(() => verifyAuditChain(bare), "unterminated");
  assert.equal(verifyAuditChain(bare, { allowUnterminated: true }).head, head);
});

test("CRLF and trailing blank lines are accepted", () => {
  const { text } = buildAudit(3);
  assert.equal(verifyAuditChain(text.replace(/\n/g, "\r\n") + "\r\n\r\n").records, 3);
});

test("the first record's prev must be GENESIS or a 64-hex hash; a wrong expectPrev breaks it", () => {
  const { text } = buildAudit(2);
  const lines = text.split("\n");
  const first = JSON.parse(lines[0]) as Record<string, unknown>;
  first["prev"] = "not-a-hash";
  auditErr(() => verifyAuditChain(JSON.stringify(first) + "\n" + lines[1] + "\n"), "shape", /malformed prev/);
  auditErr(() => verifyAuditChain(text, { expectPrev: "f".repeat(64) }), "chain_broken");
});

test("a GENESIS prev in the middle of a chain is a break", () => {
  const a = buildAudit(1);
  const b = buildAudit(1); // starts from GENESIS again
  auditErr(() => verifyAuditChain(a.text + b.text), "chain_broken");
});

test("malformed records: not an object, no hash, no prev", () => {
  auditErr(() => verifyAuditChain("[1,2]\n"), "shape", /not an object/);
  auditErr(() => verifyAuditChain('{"prev":"GENESIS"}\n'), "shape", /missing hash/);
  auditErr(() => verifyAuditChain('{"hash":"' + "a".repeat(64) + '"}\n'), "shape", /missing prev/);
});

test("audit records are strict JSON: a float in a record is refused", () => {
  auditErr(() => verifyAuditChain('{"hash":"x","latency_ms":1.5,"prev":"GENESIS"}\n'), "json");
});

test("rotated files verify in order and continue the chain across files", () => {
  const s1 = buildAudit(3);
  const s2 = buildAudit(2, s1.head);
  const s3 = buildAudit(4, s2.head);
  const files = [
    { name: "audit.1000-001.log", text: s1.text },
    { name: "audit.2000-002.log", text: s2.text },
    { name: "audit.log", text: s3.text },
  ];
  const r = verifyAuditFiles(files, { expectPrev: "GENESIS", expectHead: s3.head });
  assert.equal(r.records, 9);
  assert.equal(r.head, s3.head);
});

test("rotated files out of order, or with one missing, fail", () => {
  const s1 = buildAudit(2);
  const s2 = buildAudit(2, s1.head);
  const reversed = [
    { name: "audit.2000-002.log", text: s2.text },
    { name: "audit.1000-001.log", text: s1.text },
  ];
  // Without a demanded start, the first file is accepted mid-chain and the
  // break shows up in the second one, the file that does not follow.
  assert.throws(
    () => verifyAuditFiles(reversed),
    (e: unknown) => e instanceof FileVerifyError && e.file === "audit.1000-001.log" && e.code === "chain_broken",
  );
  // Demanding GENESIS names the file that starts too late.
  assert.throws(
    () => verifyAuditFiles(reversed, { expectPrev: "GENESIS" }),
    (e: unknown) => e instanceof FileVerifyError && e.file === "audit.2000-002.log" && e.code === "chain_broken",
  );
  // A missing first file is only caught when the start is demanded.
  assert.equal(verifyAuditFiles([{ name: "audit.2000-002.log", text: s2.text }]).records, 2);
  assert.throws(
    () => verifyAuditFiles([{ name: "audit.2000-002.log", text: s2.text }], { expectPrev: "GENESIS" }),
    (e: unknown) => e instanceof FileVerifyError && e.code === "chain_broken",
  );
});

test("the expected head detects a log that was cut short or extended", () => {
  const s1 = buildAudit(2);
  const s2 = buildAudit(2, s1.head);
  const files = [
    { name: "a", text: s1.text },
    { name: "b", text: s2.text },
  ];
  assert.throws(
    () => verifyAuditFiles(files, { expectPrev: "GENESIS", expectHead: s1.head }),
    (e: unknown) => e instanceof FileVerifyError && e.code === "head_mismatch",
  );
});

test("an empty log fails unless allowEmpty; an empty file among rotated ones is fine", () => {
  assert.throws(
    () => verifyAuditFiles([{ name: "audit.log", text: "" }]),
    (e: unknown) => e instanceof FileVerifyError && e.code === "empty",
  );
  assert.equal(verifyAuditFiles([{ name: "audit.log", text: "" }], { allowEmpty: true }).records, 0);
  const s1 = buildAudit(2);
  const s2 = buildAudit(1, s1.head);
  const r = verifyAuditFiles([
    { name: "a", text: s1.text },
    { name: "b", text: "" },
    { name: "c", text: s2.text },
  ]);
  assert.equal(r.records, 3);
});
