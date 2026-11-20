// Manifest lockfiles (`mcp3.lock`, `mcp3.lock.v1`) and drift against `tools/list`.
//
// Wire format (see rust/mcpn-runtime/src/receipt.rs: lock_body / sign_lock /
// verify_lock / tool_entry / diff_lock):
//   * the lock is a JSON object; `sig` is Ed25519 over SHA-256 of the canonical
//     JSON of the object WITHOUT `sig` and WITHOUT `issuer_pub`. issuer_pub is
//     a label, not covered by the signature, so it is never trusted: the key
//     comes from the caller, and the label must agree with it.
//   * each pinned tool carries description_sha256 and input_schema_sha256:
//       description_sha256  = "sha256:" + hex(SHA-256(UTF-8 bytes of description))
//       input_schema_sha256 = "sha256:" + hex(SHA-256(canonical JSON of inputSchema))
//
// Extra fields anywhere in the lock (approved_by, policy_version ...) are part
// of the signed bytes and are tolerated.

import { shapeError, VerifyError } from "./errors.ts";
import { canonicalBytes, digestOf, isObject, sha256Hex, without } from "./json.ts";
import type { JsonObject, JsonValue } from "./json.ts";
import { b64uDecode, verifySignature } from "./keys.ts";
import type { PublicKey } from "./keys.ts";

export const LOCK_V1 = "mcp3.lock.v1";

const HASH_RE = /^sha256:[0-9a-f]{64}$/;

export interface PinnedTool {
  name: string;
  descriptionSha256: string;
  inputSchemaSha256: string;
}

export interface Drift {
  kind: "added" | "removed" | "changed";
  name: string;
}

/** Hash a tool the way `tool_entry` does: name + description + canonical inputSchema. */
export function toolEntry(name: string, description: string, inputSchema: JsonValue): PinnedTool {
  return {
    name,
    descriptionSha256: "sha256:" + sha256Hex(Buffer.from(description, "utf8")),
    inputSchemaSha256: "sha256:" + sha256Hex(canonicalBytes(inputSchema)),
  };
}

export interface LockResult {
  /** The signed body (everything except `sig` and `issuer_pub`). */
  body: JsonObject;
  tools: PinnedTool[];
}

/** Verify a lock's signature under the trusted key and validate its tools array. */
export function verifyLock(lock: JsonValue, key: PublicKey): LockResult {
  if (!isObject(lock)) throw shapeError("not an object");
  const sig = lock["sig"];
  const issuerPub = lock["issuer_pub"];
  if (typeof sig !== "string" || typeof issuerPub !== "string") throw shapeError("missing sig/issuer_pub");
  if (lock["v"] !== LOCK_V1) throw shapeError("bad v (not " + LOCK_V1 + ")");
  if (!b64uDecode(issuerPub, "issuer_pub").equals(key.raw)) {
    throw new VerifyError("key_mismatch", "issuer_pub in the lock does not match the trusted key");
  }
  const body = without(lock, ["sig", "issuer_pub"]);
  verifySignature(key, digestOf(body), sig);
  return { body, tools: pinnedToolsOf(body) };
}

function pinnedToolsOf(body: JsonObject): PinnedTool[] {
  const tools = body["tools"];
  if (!Array.isArray(tools)) throw shapeError("lock has no tools array");
  const seen = new Set<string>();
  return tools.map((t, i) => {
    if (!isObject(t)) throw shapeError(`tools[${i}] is not an object`);
    const name = t["name"];
    const d = t["description_sha256"];
    const s = t["input_schema_sha256"];
    if (typeof name !== "string") throw shapeError(`tools[${i}] has no name`);
    if (typeof d !== "string" || !HASH_RE.test(d)) throw shapeError(`tool ${JSON.stringify(name)} has a bad description_sha256`);
    if (typeof s !== "string" || !HASH_RE.test(s)) throw shapeError(`tool ${JSON.stringify(name)} has a bad input_schema_sha256`);
    if (seen.has(name)) throw shapeError(`tool ${JSON.stringify(name)} is pinned twice`);
    seen.add(name);
    return { name, descriptionSha256: d, inputSchemaSha256: s };
  });
}

/**
 * Pick the tools array out of a `tools/list` capture: a bare array, a
 * `{tools: [...]}` result, or a whole JSON-RPC response `{result: {tools: [...]}}`.
 * Each tool needs a non-empty string `name`. As in `live_tool` in
 * rust/mcpn-runtime/src/pinning.rs, an absent or null `description` counts as
 * the empty string and an absent `inputSchema` counts as null, so the same
 * manifest pins the same hashes in both implementations. Anything else is an
 * error. Names must be unique. Parse the capture with `allowFloats: true`.
 */
export function pinToolsList(doc: JsonValue): PinnedTool[] {
  let list: JsonValue | undefined;
  if (Array.isArray(doc)) list = doc;
  else if (isObject(doc)) {
    const result = doc["result"];
    if (isObject(result) && Array.isArray(result["tools"])) list = result["tools"];
    else if (Array.isArray(doc["tools"])) list = doc["tools"];
  }
  if (list === undefined || !Array.isArray(list)) {
    throw shapeError("tools/list capture has no tools array (expected [..], {tools:[..]} or {result:{tools:[..]}})");
  }
  const seen = new Set<string>();
  return list.map((t, i) => {
    if (!isObject(t)) throw shapeError(`tools[${i}] is not an object`);
    const name = t["name"];
    if (typeof name !== "string" || name === "") throw shapeError(`tools[${i}] has no string name`);
    const raw = t["description"];
    const description = raw === undefined || raw === null ? "" : raw;
    if (typeof description !== "string") throw shapeError(`tool ${JSON.stringify(name)} has a non-string description`);
    const schema = t["inputSchema"] === undefined ? null : t["inputSchema"];
    if (seen.has(name)) throw shapeError(`tool ${JSON.stringify(name)} is listed twice`);
    seen.add(name);
    return toolEntry(name, description, schema);
  });
}

const KIND_ORDER = { added: 0, changed: 1, removed: 2 } as const;

/** Diff live tools against the lock's pinned tools. Empty = no drift. Sorted by kind, then name. */
export function diffLock(pinned: readonly PinnedTool[], live: readonly PinnedTool[]): Drift[] {
  const byName = new Map(pinned.map((p) => [p.name, p]));
  const out: Drift[] = [];
  for (const l of live) {
    const p = byName.get(l.name);
    if (p === undefined) out.push({ kind: "added", name: l.name });
    else if (p.descriptionSha256 !== l.descriptionSha256 || p.inputSchemaSha256 !== l.inputSchemaSha256) {
      out.push({ kind: "changed", name: l.name });
    }
  }
  const liveNames = new Set(live.map((l) => l.name));
  for (const p of pinned) {
    if (!liveNames.has(p.name)) out.push({ kind: "removed", name: p.name });
  }
  out.sort((a, b) => KIND_ORDER[a.kind] - KIND_ORDER[b.kind] || (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  return out;
}
