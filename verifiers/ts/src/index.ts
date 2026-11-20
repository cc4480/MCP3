// Library entry point: everything the CLI uses, for embedding in other tools.
export { FileVerifyError, UsageError, VerifyError } from "./errors.ts";
export {
  JsonError,
  canonicalBytes,
  canonicalString,
  digestOf,
  formatF64,
  parseJson,
  sha256,
  sha256Hex,
} from "./json.ts";
export type { JsonObject, JsonValue, ParseOptions } from "./json.ts";
export { b64uDecode, b64uEncode, parsePublicKey, publicKeyFromRaw, verifySignature } from "./keys.ts";
export type { PublicKey } from "./keys.ts";
export {
  GENESIS,
  RECEIPT_V1,
  SESSION_V1,
  merkleRoot,
  verifyReceipt,
  verifyReceiptChain,
  verifyReceiptFiles,
  verifySession,
} from "./receipt.ts";
export type { ChainSummary, InputFile, SessionResult } from "./receipt.ts";
export { LOCK_V1, diffLock, pinToolsList, toolEntry, verifyLock } from "./lock.ts";
export type { Drift, PinnedTool } from "./lock.ts";
export { verifyAuditChain, verifyAuditFiles } from "./audit.ts";
export type { AuditSummary } from "./audit.ts";
