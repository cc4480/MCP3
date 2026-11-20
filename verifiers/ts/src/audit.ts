// The hash chain of the proxy's JSONL audit log (`mcpn audit-verify`).
//
// Each record is a JSON object. `hash` = hex(SHA-256(canonical JSON of the
// record WITHOUT `hash`)) with no `sha256:` prefix, and `prev` = the previous
// record's `hash` (`GENESIS` for the very first record ever written). The log
// rotates to audit.<unix-ms>-NNN.log files; the chain continues across them
// (and across restarts), so verify the files oldest first.
//
// Rust parses each line into a serde_json::Value (keys kept sorted) and
// re-serializes it to hash it; this does the same with its own parser and
// canonical writer. Records never contain floats, so a float is rejected
// rather than risk re-printing it differently.

import { FileVerifyError, VerifyError } from "./errors.ts";
import { isObject, parseJson, sha256Hex, canonicalBytes, without } from "./json.ts";
import type { JsonValue } from "./json.ts";
import { splitLines } from "./lines.ts";
import type { InputFile } from "./receipt.ts";

export const AUDIT_GENESIS = "GENESIS";
const AUDIT_PREV_RE = /^(?:GENESIS|[0-9a-f]{64})$/;

export interface AuditOptions {
  /** The first record's `prev` must equal this (`GENESIS` demands a log from its very start). */
  expectPrev?: string;
  /** Accept a final line with no newline (a complete one). Default: a failure (torn write). */
  allowUnterminated?: boolean;
}

export interface AuditSummary {
  records: number;
  firstPrev: string | undefined;
  /** `hash` of the last record (or `expectPrev` when there are none). */
  head: string | undefined;
}

export function verifyAuditChain(text: string, opts: AuditOptions = {}): AuditSummary {
  let prev: string | undefined = opts.expectPrev;
  let firstPrev: string | undefined;
  let records = 0;
  for (const line of splitLines(text).lines) {
    if (line.blank) continue;
    const n = line.n;
    const torn = line.unterminated ? " (last line has no newline: torn write?)" : "";
    let v: JsonValue;
    try {
      v = parseJson(line.text);
    } catch (e) {
      throw new VerifyError("json", `line ${n}: not JSON: ${(e as Error).message}${torn}`);
    }
    if (!isObject(v)) throw new VerifyError("shape", `line ${n}: not an object`);
    const hash = v["hash"];
    if (typeof hash !== "string") throw new VerifyError("shape", `line ${n}: missing hash`);
    const recPrev = v["prev"];
    if (typeof recPrev !== "string") throw new VerifyError("shape", `line ${n}: missing prev`);
    if (prev !== undefined && recPrev !== prev) {
      throw new VerifyError("chain_broken", `line ${n}: chain broken (prev ${recPrev} does not match previous hash ${prev})`);
    }
    if (prev === undefined && !AUDIT_PREV_RE.test(recPrev)) {
      throw new VerifyError("shape", `line ${n}: malformed prev ${JSON.stringify(recPrev)}`);
    }
    if (sha256Hex(canonicalBytes(without(v, ["hash"]))) !== hash) {
      throw new VerifyError("hash_mismatch", `line ${n}: record was modified (hash mismatch)${torn}`);
    }
    if (line.unterminated && opts.allowUnterminated !== true) {
      throw new VerifyError("unterminated", `line ${n}: last line has no newline (torn write?); pass allowUnterminated to accept a complete one`);
    }
    firstPrev ??= recPrev;
    prev = hash;
    records++;
  }
  return { records, firstPrev, head: prev };
}

export interface AuditFilesOptions extends AuditOptions {
  /** The final head the log must end on; detects truncation. */
  expectHead?: string;
  /** Accept zero records overall. Default: an empty log verifies nothing and fails. */
  allowEmpty?: boolean;
}

export interface AuditFilesResult {
  records: number;
  head: string | undefined;
}

/** Verify consecutive audit files, oldest first. */
export function verifyAuditFiles(files: readonly InputFile[], opts: AuditFilesOptions = {}): AuditFilesResult {
  let prev: string | undefined = opts.expectPrev;
  let total = 0;
  for (const f of files) {
    try {
      const s = verifyAuditChain(f.text, { expectPrev: prev, allowUnterminated: opts.allowUnterminated });
      total += s.records;
      if (s.head !== undefined) prev = s.head;
    } catch (e) {
      if (e instanceof VerifyError) throw new FileVerifyError(f.name, e);
      throw e;
    }
  }
  if (total === 0 && opts.allowEmpty !== true) {
    throw new FileVerifyError(
      files.length > 0 ? files[0].name : "(no files)",
      new VerifyError("empty", "no records (an empty log verifies nothing; pass allowEmpty to accept it)"),
    );
  }
  if (opts.expectHead !== undefined && prev !== opts.expectHead) {
    throw new FileVerifyError(
      files.length > 0 ? files[files.length - 1].name : "(no files)",
      new VerifyError("head_mismatch", `log head ${prev ?? "-"} does not match the expected head ${opts.expectHead} (truncated or extended?)`),
    );
  }
  return { records: total, head: prev };
}
