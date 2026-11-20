// Execution receipts (`execution.receipt.v1`), sealed sessions
// (`session.mcp3r.v1`) and stored per-caller receipt chains.
//
// Wire format (see rust/mcpn-runtime/src/receipt.rs):
//   * a receipt is a JSON object carrying `hash` and `sig` next to its fields;
//     hash = "sha256:" + hex(SHA-256(canonical JSON of the object WITHOUT
//     hash and sig)); sig = base64url(Ed25519 over the raw 32-byte digest).
//   * receipts chain through `prev_hash`: `GENESIS` (or `GENESIS:epoch-N` after
//     an in-memory rollover) for the first, the previous receipt's `hash` after.
//   * a session seal adds a Merkle root over the receipt hashes and a
//     signature over canonical {issuer_pub, merkle_root, receipts, v}.
//
// Unknown fields are not rejected: they are part of the canonical bytes, so
// they are hashed and signed like any other field. Only a wrong `v` is refused.

import { FileVerifyError, shapeError, UsageError, VerifyError } from "./errors.ts";
import { digestOf, isObject, parseJson, sha256, without } from "./json.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { b64uDecode, publicKeyFromRaw, verifySignature } from "./keys.ts";
import type { PublicKey } from "./keys.ts";
import { splitLines } from "./lines.ts";

export const RECEIPT_V1 = "execution.receipt.v1";
export const SESSION_V1 = "session.mcp3r.v1";
export const GENESIS = "GENESIS";

const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const PREV_RE = /^(?:sha256:[0-9a-f]{64}|GENESIS(?::epoch-[0-9]+)?)$/;
const CHAIN_START_RE = /^GENESIS(?::epoch-[0-9]+)?$/;

export function isHash(s: string): boolean {
  return HASH_RE.test(s);
}

/** `GENESIS`, `GENESIS:epoch-N` or a `sha256:<hex>` receipt hash. */
export function isPrevHash(s: string): boolean {
  return PREV_RE.test(s);
}

export interface VerifiedReceipt {
  fields: JsonObject;
  hash: string;
  prevHash: string;
}

/** Verify one receipt object: shape, `v`, hash, signature. */
export function verifyReceipt(v: JsonValue, key: PublicKey): VerifiedReceipt {
  if (!isObject(v)) throw shapeError("not an object");
  const hash = v["hash"];
  const sig = v["sig"];
  if (typeof hash !== "string" || typeof sig !== "string") throw shapeError("missing hash/sig");
  const fields = without(v, ["hash", "sig"]);
  if (fields["v"] !== RECEIPT_V1) throw shapeError("bad v (not " + RECEIPT_V1 + ")");
  const d = digestOf(fields);
  if (hash !== "sha256:" + d.toString("hex")) throw new VerifyError("hash_mismatch", "hash mismatch");
  verifySignature(key, d, sig);
  const prev = fields["prev_hash"];
  if (typeof prev !== "string" || !PREV_RE.test(prev)) throw shapeError("missing or malformed prev_hash");
  return { fields, hash, prevHash: prev };
}

/** Merkle root over receipt hashes: SHA-256(left || right), odd node paired with itself. */
export function merkleRoot(hashes: readonly string[]): string {
  if (hashes.length === 0) throw shapeError("no receipts");
  let level: Buffer[] = hashes.map((h) => {
    if (!HASH_RE.test(h)) throw shapeError("bad leaf hash");
    return Buffer.from(h.slice("sha256:".length), "hex");
  });
  while (level.length > 1) {
    const next: Buffer[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const l = level[i];
      const r = i + 1 < level.length ? level[i + 1] : l;
      next.push(sha256(Buffer.concat([l, r])));
    }
    level = next;
  }
  return "sha256:" + level[0].toString("hex");
}

export interface SessionOptions {
  /** The issuer key to trust. The seal's own `issuer_pub` must equal it. */
  key?: PublicKey;
  /**
   * Trust the key the seal carries about itself. That only proves the file is
   * internally consistent (nobody edited it after sealing); anyone can seal a
   * forged session under a key of their own. Off unless asked for.
   */
  trustEmbeddedKey?: boolean;
}

export interface SessionResult {
  receipts: number;
  head: string;
  merkleRoot: string;
  keySource: "pinned" | "embedded";
}

/** Full offline verification of a sealed session. Throws VerifyError on any problem. */
export function verifySession(seal: JsonValue, opts: SessionOptions): SessionResult {
  if (!isObject(seal)) throw shapeError("not an object");
  if (seal["v"] !== SESSION_V1) throw shapeError("bad v (not " + SESSION_V1 + ")");
  const issuerPub = seal["issuer_pub"];
  if (typeof issuerPub !== "string") throw shapeError("missing issuer_pub");
  const embedded = publicKeyFromRaw(b64uDecode(issuerPub, "issuer_pub"));
  let key: PublicKey;
  let keySource: "pinned" | "embedded";
  if (opts.key !== undefined) {
    if (!embedded.raw.equals(opts.key.raw)) {
      throw new VerifyError("key_mismatch", "issuer_pub in the seal does not match the trusted key");
    }
    key = opts.key;
    keySource = "pinned";
  } else if (opts.trustEmbeddedKey === true) {
    key = embedded;
    keySource = "embedded";
  } else {
    throw new UsageError("no trusted issuer key given (pass a key, or explicitly trust the seal's own key)");
  }
  const receipts = seal["receipts"];
  if (!Array.isArray(receipts)) throw shapeError("missing receipts");
  if (receipts.length === 0) throw shapeError("no receipts");
  let prev = GENESIS;
  const hashes: string[] = [];
  for (let i = 0; i < receipts.length; i++) {
    let r: VerifiedReceipt;
    try {
      r = verifyReceipt(receipts[i], key);
    } catch (e) {
      if (e instanceof VerifyError) throw new VerifyError(e.code, `receipt ${i}: ${e.message}`);
      throw e;
    }
    // The first receipt starts the chain: GENESIS, or GENESIS:epoch-N after an
    // in-memory rollover. Every later one must chain from the one before it.
    const startsChain = i === 0 && CHAIN_START_RE.test(r.prevHash);
    if (!startsChain && r.prevHash !== prev) {
      throw new VerifyError("chain_broken", `chain broken at index ${i}`);
    }
    prev = r.hash;
    hashes.push(r.hash);
  }
  const root = merkleRoot(hashes);
  const wantRoot = seal["merkle_root"];
  if (typeof wantRoot !== "string") throw shapeError("missing merkle_root");
  if (root !== wantRoot) throw new VerifyError("root_mismatch", "merkle root mismatch");
  const sig = seal["sig"];
  if (typeof sig !== "string") throw shapeError("missing sig");
  verifySignature(key, digestOf(without(seal, ["sig"])), sig);
  return { receipts: receipts.length, head: prev, merkleRoot: root, keySource };
}

export interface ChainOptions {
  /** The first receipt's `prev_hash` must equal this (`GENESIS` demands a chain from its very start). */
  expectPrev?: string;
  /** Every receipt's signed `cid` must equal this. */
  cid?: string;
  /** Accept a final line with no newline (a complete one). Default: that is a failure (torn write). */
  allowUnterminated?: boolean;
}

export interface ChainSummary {
  receipts: number;
  /** `prev_hash` of the first receipt. */
  firstPrev: string | undefined;
  /** `hash` of the last receipt (or `expectPrev` if there are none). */
  head: string | undefined;
  /** Merkle root over every receipt hash in the file, as a seal would carry it. */
  merkleRoot: string | undefined;
}

/**
 * Verify one persisted receipt chain: one receipt JSON object per line, as the
 * proxy's `receipts_dir` writes them. Errors name the offending line. Blank
 * lines (and CRLF endings) are tolerated; a half-written or unterminated last
 * line is a failure.
 */
export function verifyReceiptChain(text: string, key: PublicKey, opts: ChainOptions = {}): ChainSummary {
  let prev: string | undefined = opts.expectPrev;
  let firstPrev: string | undefined;
  const hashes: string[] = [];
  const lines = splitLines(text);
  for (const line of lines.lines) {
    if (line.blank) continue;
    const n = line.n;
    const torn = line.unterminated ? " (last line has no newline: torn write?)" : "";
    let v: JsonValue;
    try {
      v = parseJson(line.text);
    } catch (e) {
      throw new VerifyError("json", `line ${n}: not JSON: ${(e as Error).message}${torn}`);
    }
    let r: VerifiedReceipt;
    try {
      r = verifyReceipt(v, key);
    } catch (e) {
      if (e instanceof VerifyError) throw new VerifyError(e.code, `line ${n}: ${e.message}${torn}`);
      throw e;
    }
    if (prev !== undefined && r.prevHash !== prev) {
      throw new VerifyError(
        "chain_broken",
        `line ${n}: chain broken (prev_hash ${r.prevHash} does not match previous hash ${prev})`,
      );
    }
    if (opts.cid !== undefined && r.fields["cid"] !== opts.cid) {
      throw new VerifyError("cid_mismatch", `line ${n}: receipt cid is not ${JSON.stringify(opts.cid)}`);
    }
    if (line.unterminated && opts.allowUnterminated !== true) {
      throw new VerifyError("unterminated", `line ${n}: last line has no newline (torn write?); pass allowUnterminated to accept a complete one`);
    }
    firstPrev ??= r.prevHash;
    prev = r.hash;
    hashes.push(r.hash);
  }
  return {
    receipts: hashes.length,
    firstPrev,
    head: prev,
    merkleRoot: hashes.length === 0 ? undefined : merkleRoot(hashes),
  };
}

export interface ChainFilesOptions extends ChainOptions {
  /** The final head the chain must end on; detects truncation. */
  expectHead?: string;
  /** Accept zero receipts overall. Default: an empty chain verifies nothing and fails. */
  allowEmpty?: boolean;
}

export interface ChainFilesResult {
  receipts: number;
  head: string | undefined;
  /** Merkle root of the last file that had receipts (what `mcpn receipts-verify` prints). */
  merkleRoot: string | undefined;
}

export interface InputFile {
  name: string;
  text: string;
}

/** Verify consecutive chain files, oldest first, each continuing from the previous head. */
export function verifyReceiptFiles(files: readonly InputFile[], key: PublicKey, opts: ChainFilesOptions = {}): ChainFilesResult {
  let prev: string | undefined = opts.expectPrev;
  let total = 0;
  let root: string | undefined;
  for (const f of files) {
    try {
      const s = verifyReceiptChain(f.text, key, {
        expectPrev: prev,
        cid: opts.cid,
        allowUnterminated: opts.allowUnterminated,
      });
      total += s.receipts;
      if (s.head !== undefined) prev = s.head;
      if (s.merkleRoot !== undefined) root = s.merkleRoot;
    } catch (e) {
      if (e instanceof VerifyError) throw new FileVerifyError(f.name, e);
      throw e;
    }
  }
  const last = files.length > 0 ? files[files.length - 1].name : "(no files)";
  if (total === 0 && opts.allowEmpty !== true) {
    throw new FileVerifyError(
      files.length > 0 ? files[0].name : "(no files)",
      new VerifyError("empty", "no receipts (an empty chain verifies nothing; pass allowEmpty to accept it)"),
    );
  }
  if (opts.expectHead !== undefined && prev !== opts.expectHead) {
    throw new FileVerifyError(
      last,
      new VerifyError("head_mismatch", `chain head ${prev ?? "-"} does not match the expected head ${opts.expectHead} (truncated or extended?)`),
    );
  }
  return { receipts: total, head: prev, merkleRoot: root };
}
