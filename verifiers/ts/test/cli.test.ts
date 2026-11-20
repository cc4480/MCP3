// The command line: exit codes (0 ok, 2 verification failure, 1 usage or I/O)
// and the one-line `ok:` / `FAIL:` output, as `mcpn receipts-verify` prints it.

import { test, after } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { CLI, ROOT_FIXTURES, TS_FIXTURES } from "../testkit/paths.ts";

const scratch = mkdtempSync(join(tmpdir(), "mcp3-ts-cli-"));
after(() => rmSync(scratch, { recursive: true, force: true }));

interface Result {
  code: number;
  out: string;
  err: string;
}

function cli(...args: string[]): Result {
  const r = spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", timeout: 60_000 });
  return { code: r.status ?? -1, out: r.stdout, err: r.stderr };
}

function fx(...parts: string[]): string {
  return join(TS_FIXTURES, ...parts);
}

function tmp(name: string, text: string): string {
  const p = join(scratch, name);
  writeFileSync(p, text);
  return p;
}

/** The single output line, checked to start with ok: or FAIL:. */
function verdict(r: Result): string {
  const lines = r.out.split("\n").filter((l) => l !== "");
  assert.equal(lines.length, 1, `one output line, got: ${JSON.stringify(r.out)}`);
  assert.match(lines[0], /^(ok: |FAIL: )/);
  return lines[0];
}

const SESSION_PUB = join(ROOT_FIXTURES, "session-test.pub");
const SESSION = join(ROOT_FIXTURES, "session-test.mcp3r");
const LOCK = join(ROOT_FIXTURES, "session-test.lock");

test("session: the root fixture verifies (exit 0, ok: line)", () => {
  const r = cli("session", "--pub", SESSION_PUB, SESSION);
  assert.equal(r.code, 0, r.err);
  assert.match(verdict(r), /^ok: 2 receipts, head sha256:[0-9a-f]{64}, merkle root sha256:[0-9a-f]{64}, seal valid$/);
});

test("session: the pinned key may be given inline, and the embedded-key mode says it is integrity only", () => {
  const key = readFileSync(SESSION_PUB, "utf8").trim();
  const inline = cli("session", "--pub", key, SESSION);
  assert.equal(inline.code, 0, inline.err);
  const embedded = cli("session", "--embedded-key", SESSION);
  assert.equal(embedded.code, 0, embedded.err);
  assert.match(verdict(embedded), /integrity only/);
});

test("session: a tampered file is a verification failure (exit 2, FAIL: line)", () => {
  const text = readFileSync(SESSION, "utf8").replace('"decision":"allow"', '"decision":"deny_scope"');
  const r = cli("session", "--pub", SESSION_PUB, tmp("tampered.mcp3r", text));
  assert.equal(r.code, 2);
  assert.match(verdict(r), /^FAIL: .*tampered\.mcp3r: .*hash mismatch/);
});

test("session: a valid key that is not the seal's issuer is a verification failure (exit 2)", () => {
  // The regenerated issuer key is a real Ed25519 key, just not the one that sealed the root fixture.
  const r = cli("session", "--pub", fx("issuer.pub"), SESSION);
  assert.equal(r.code, 2);
  assert.match(verdict(r), /does not match the trusted key/);
});

test("a malformed key is a usage error (exit 1), not a verification failure", () => {
  const r = cli("lock", "--pub", "AAAA", LOCK);
  assert.equal(r.code, 1);
  assert.match(r.err, /bad key/);
  assert.equal(r.out, "");
});

test("session: usage errors exit 1 with the reason on stderr", () => {
  const both = cli("session", "--pub", SESSION_PUB, "--embedded-key", SESSION);
  assert.equal(both.code, 1);
  assert.match(both.err, /exactly one of --pub KEY or --embedded-key/);
  const neither = cli("session", SESSION);
  assert.equal(neither.code, 1);
  const noFile = cli("session", "--pub", SESSION_PUB);
  assert.equal(noFile.code, 1);
});

test("receipts: a stored chain verifies and prints count, head and merkle root", () => {
  const r = cli(
    "receipts",
    "--pub",
    fx("issuer.pub"),
    "--genesis",
    "--cid",
    "fixture-alice",
    fx("receipts", "alice.jsonl"),
  );
  assert.equal(r.code, 0, r.err);
  assert.match(verdict(r), /^ok: 3 receipts, head sha256:[0-9a-f]{64}, merkle root sha256:[0-9a-f]{64}$/);
});

test("receipts: a torn last line FAILS (exit 2) and names the file", () => {
  const text = readFileSync(fx("receipts", "alice.jsonl"), "utf8");
  const path = tmp("torn.jsonl", text.slice(0, text.length - 25));
  const r = cli("receipts", "--pub", fx("issuer.pub"), path);
  assert.equal(r.code, 2);
  assert.match(verdict(r), /^FAIL: .*torn\.jsonl: .*torn write/);
});

test("receipts: CRLF and trailing blank lines verify; an empty file fails unless --allow-empty", () => {
  const text = readFileSync(fx("receipts", "bob.jsonl"), "utf8");
  const crlf = tmp("crlf.jsonl", text.replace(/\n/g, "\r\n") + "\r\n\r\n");
  const ok = cli("receipts", "--pub", fx("issuer.pub"), crlf);
  assert.equal(ok.code, 0, ok.err);
  assert.match(verdict(ok), /^ok: 1 receipts/);

  const empty = tmp("empty.jsonl", "");
  const no = cli("receipts", "--pub", fx("issuer.pub"), empty);
  assert.equal(no.code, 2);
  assert.match(verdict(no), /^FAIL: .*empty\.jsonl: no receipts/);
  const yes = cli("receipts", "--pub", fx("issuer.pub"), "--allow-empty", empty);
  assert.equal(yes.code, 0);
  assert.match(verdict(yes), /^ok: 0 receipts, head -, merkle root -$/);
});

test("receipts: --head detects a truncated chain (exit 2)", () => {
  const sealed = JSON.parse(readFileSync(fx("seal-alice.mcp3r"), "utf8")) as { receipts: Array<{ hash: string }> };
  const head = sealed.receipts[2].hash;
  const lines = readFileSync(fx("receipts", "alice.jsonl"), "utf8").split("\n").filter((l) => l !== "");
  const short = tmp("short.jsonl", lines.slice(0, 2).join("\n") + "\n");
  const r = cli("receipts", "--pub", fx("issuer.pub"), "--genesis", "--head", head, short);
  assert.equal(r.code, 2);
  assert.match(verdict(r), /head_mismatch|does not match the expected head/);
});

test("receipts: continuation with --prev across two files", () => {
  const sealed = JSON.parse(readFileSync(fx("seal-alice.mcp3r"), "utf8")) as { receipts: Array<{ hash: string }> };
  const lines = readFileSync(fx("receipts", "alice.jsonl"), "utf8").split("\n").filter((l) => l !== "");
  const a = tmp("part1.jsonl", lines.slice(0, 2).join("\n") + "\n");
  const b = tmp("part2.jsonl", lines.slice(2).join("\n") + "\n");
  const ok = cli("receipts", "--pub", fx("issuer.pub"), "--genesis", "--head", sealed.receipts[2].hash, a, b);
  assert.equal(ok.code, 0, ok.err);
  assert.match(verdict(ok), /^ok: 3 receipts/);
  const wrongPrev = cli("receipts", "--pub", fx("issuer.pub"), "--prev", "sha256:" + "11".repeat(32), b);
  assert.equal(wrongPrev.code, 2);
  const prevOk = cli("receipts", "--pub", fx("issuer.pub"), "--prev", sealed.receipts[1].hash, b);
  assert.equal(prevOk.code, 0, prevOk.err);
});

test("receipts: a malformed --prev is a usage error (exit 1); --genesis and --prev conflict", () => {
  const bad = cli("receipts", "--pub", fx("issuer.pub"), "--prev", "nope", fx("receipts", "bob.jsonl"));
  assert.equal(bad.code, 1);
  const conflict = cli("receipts", "--pub", fx("issuer.pub"), "--genesis", "--prev", "GENESIS", fx("receipts", "bob.jsonl"));
  assert.equal(conflict.code, 1);
});

test("receipts: an unreadable file is an I/O error (exit 1), not a verification failure", () => {
  const r = cli("receipts", "--pub", fx("issuer.pub"), join(scratch, "does-not-exist.jsonl"));
  assert.equal(r.code, 1);
  assert.match(r.err, /cannot read/);
});

test("lock: the signature verifies (fixture written by mcpn lock, with floats in its schemas)", () => {
  const r = cli("lock", "--pub", fx("issuer.pub"), fx("lock", "mcp3.lock"));
  assert.equal(r.code, 0, r.err);
  assert.equal(verdict(r), "ok: lock signature valid, 3 tools pinned");
});

test("lock: a tampered lock fails (exit 2)", () => {
  const text = readFileSync(fx("lock", "mcp3.lock"), "utf8").replace('"name": "fixture-upstream"', '"name": "evil"');
  const r = cli("lock", "--pub", fx("issuer.pub"), tmp("evil.lock", text));
  assert.equal(r.code, 2);
  assert.match(verdict(r), /^FAIL: .*evil\.lock: bad signature/);
});

test("lock-diff: the captured tools/list matches (exit 0); a drifted one reports the change (exit 2)", () => {
  const same = cli("lock-diff", "--pub", fx("issuer.pub"), fx("lock", "mcp3.lock"), fx("lock", "tools-list.json"));
  assert.equal(same.code, 0, same.err);
  assert.equal(verdict(same), "ok: no drift, 3 tools match the lock");

  const drifted = readFileSync(fx("lock", "tools-list.json"), "utf8").replace("Scale a ratio", "Scale a ratio, rounded");
  const path = tmp("drifted-tools.json", drifted);
  const r = cli("lock-diff", "--pub", fx("issuer.pub"), fx("lock", "mcp3.lock"), path);
  assert.equal(r.code, 2);
  assert.match(verdict(r), /^FAIL: .*drifted-tools\.json: drift against .*mcp3\.lock: changed scale$/);
});

test("audit: the fixture log verifies (exit 0); an edited copy fails (exit 2)", () => {
  const ok = cli("audit", "--genesis", fx("audit.log"));
  assert.equal(ok.code, 0, ok.err);
  assert.match(verdict(ok), /^ok: 8 records, head [0-9a-f]{64}$/);

  const edited = readFileSync(fx("audit.log"), "utf8").replace('"status":200', '"status":201');
  const r = cli("audit", "--genesis", tmp("audit-edited.log", edited));
  assert.equal(r.code, 2);
  assert.match(verdict(r), /^FAIL: .*audit-edited\.log: .*record was modified/);
});

test("audit: rotated files in order verify; a missing --genesis start is not caught without it", () => {
  const lines = readFileSync(fx("audit.log"), "utf8").split("\n").filter((l) => l !== "");
  const a = tmp("audit.1-001.log", lines.slice(0, 3).join("\n") + "\n");
  const b = tmp("audit.log", lines.slice(3).join("\n") + "\n");
  const ok = cli("audit", "--genesis", a, b);
  assert.equal(ok.code, 0, ok.err);
  assert.match(verdict(ok), /^ok: 8 records/);
  const reversed = cli("audit", b, a);
  assert.equal(reversed.code, 2);
});

test("help, no arguments, unknown commands and unknown options", () => {
  assert.equal(cli("--help").code, 0);
  const none = cli();
  assert.equal(none.code, 1);
  assert.match(none.err, /usage: node src\/cli\.ts/);
  assert.equal(cli("frobnicate").code, 1);
  assert.equal(cli("receipts", "--pub", fx("issuer.pub"), "--nope", "x").code, 1);
});
