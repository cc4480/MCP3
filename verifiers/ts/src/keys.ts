// Strict base64url and Ed25519 public keys / signatures, on node:crypto only.

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import type { KeyObject } from "node:crypto";

import { VerifyError } from "./errors.ts";

const B64U_RE = /^[A-Za-z0-9_-]*$/;

export function b64uEncode(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/**
 * Decode unpadded base64url, strictly. Buffer.from(s, "base64url") would also
 * accept padding, whitespace, the standard +/ alphabet and non-zero trailing
 * bits, so the decoded bytes are re-encoded and must give back the input: only
 * the one canonical spelling of each byte string passes (what Rust's
 * URL_SAFE_NO_PAD decoder accepts).
 */
export function b64uDecode(s: string, what = "base64url value"): Buffer {
  if (!B64U_RE.test(s) || s.length % 4 === 1) {
    throw new VerifyError("base64", `${what} is not canonical unpadded base64url`);
  }
  const bytes = Buffer.from(s, "base64url");
  if (bytes.toString("base64url") !== s) {
    throw new VerifyError("base64", `${what} is not canonical unpadded base64url`);
  }
  return bytes;
}

export interface PublicKey {
  object: KeyObject;
  /** The raw 32-byte Ed25519 public key. */
  raw: Buffer;
  /** The same, as unpadded base64url (how receipts and locks carry it). */
  b64u: string;
}

// --- curve arithmetic, only for the key check below ---------------------------
// Edwards25519: -x^2 + y^2 = 1 + d x^2 y^2 over GF(2^255 - 19). The verifier
// never signs or multiplies by secrets; this exists only to recognise points of
// small order, which a key must never be (a forger can use them).

const P = (1n << 255n) - 19n;

function modPow(base: bigint, exp: bigint, m: bigint): bigint {
  let r = 1n;
  let b = base % m;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) r = (r * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return r;
}

const modInv = (a: bigint): bigint => modPow(((a % P) + P) % P, P - 2n, P);
const D = (((P - 121665n) % P) * modInv(121666n)) % P;
const SQRT_M1 = modPow(2n, (P - 1n) / 4n, P);

type Point = readonly [bigint, bigint];

function edAdd(a: Point, b: Point): Point {
  const [x1, y1] = a;
  const [x2, y2] = b;
  const t = (((D * x1) % P) * x2 % P * y1 % P * y2) % P;
  const x3 = ((x1 * y2 + y1 * x2) % P) * modInv(1n + t) % P;
  const y3 = ((y1 * y2 + x1 * x2) % P) * modInv(((1n - t) % P + P) % P) % P;
  return [x3, y3];
}

/**
 * True when the 32 bytes are not a point of the prime-order subgroup: a
 * non-canonical or off-curve encoding, or one of the eight points of small
 * order (multiplying by 8 gives the identity). RFC 8032 section 5.1.3 decoding.
 */
export function isWeakOrInvalidPoint(raw: Uint8Array): boolean {
  let y = 0n;
  for (let i = 31; i >= 0; i--) y = (y << 8n) | BigInt(raw[i]);
  const sign = Number(y >> 255n);
  y &= (1n << 255n) - 1n;
  if (y >= P) return true;
  const u = (y * y - 1n + P) % P;
  const v = (((D * y) % P) * y + 1n) % P;
  const uv7 = (u * modPow(v, 7n, P)) % P;
  let x = (((u * modPow(v, 3n, P)) % P) * modPow(uv7, (P - 5n) / 8n, P)) % P;
  const vx2 = (v * x % P * x) % P;
  if (vx2 !== u) {
    if (vx2 !== (P - u) % P) return true;
    x = (x * SQRT_M1) % P;
  }
  if (x === 0n && sign === 1) return true;
  if (Number(x & 1n) !== sign) x = (P - x) % P;
  let pt: Point = [x, y];
  for (let i = 0; i < 3; i++) pt = edAdd(pt, pt);
  return pt[0] === 0n && pt[1] === 1n;
}

export function publicKeyFromRaw(raw: Uint8Array): PublicKey {
  if (raw.length !== 32) {
    throw new VerifyError("key", `Ed25519 public key must be 32 bytes, got ${raw.length}`);
  }
  if (isWeakOrInvalidPoint(raw)) {
    throw new VerifyError("key", "not a valid Ed25519 public key (off the curve, non-canonical, or of small order)");
  }
  const b64u = b64uEncode(raw);
  let object: KeyObject;
  try {
    object = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: b64u }, format: "jwk" });
  } catch (e) {
    throw new VerifyError("key", `not an Ed25519 public key: ${(e as Error).message}`);
  }
  return { object, raw: Buffer.from(raw), b64u };
}

/**
 * Parse an issuer public key. Accepted: SPKI PEM ("BEGIN PUBLIC KEY", the file
 * `mcpn keygen` writes by default) or the raw 32-byte key as unpadded
 * base64url (`mcpn keygen --format raw`, and the `pub:` line it prints).
 * Anything else is an error: a key of the wrong length, another algorithm, or a
 * private key (never accepted, even though it contains the public half).
 */
export function parsePublicKey(text: string): PublicKey {
  const t = text.trim();
  if (t.includes("PRIVATE KEY")) {
    throw new VerifyError("key", "this is a private key; pass the issuer PUBLIC key");
  }
  if (t.includes("-----BEGIN")) {
    // Exactly one block: node would silently read only the first of several.
    const blocks = t.split("-----BEGIN").length - 1;
    const ends = t.split("-----END").length - 1;
    if (blocks !== 1 || ends !== 1 || !t.startsWith("-----BEGIN PUBLIC KEY-----") || !t.endsWith("-----END PUBLIC KEY-----")) {
      throw new VerifyError("key", "expected a single 'BEGIN PUBLIC KEY' (SPKI) PEM block");
    }
    let object: KeyObject;
    try {
      object = createPublicKey(t);
    } catch (e) {
      throw new VerifyError("key", `bad PEM public key: ${(e as Error).message}`);
    }
    if (object.asymmetricKeyType !== "ed25519") {
      throw new VerifyError("key", `public key is ${String(object.asymmetricKeyType)}, not Ed25519`);
    }
    const jwk = object.export({ format: "jwk" });
    if (typeof jwk.x !== "string") throw new VerifyError("key", "cannot read the Ed25519 key");
    return publicKeyFromRaw(b64uDecode(jwk.x, "key"));
  }
  const raw = b64uDecode(t, "public key");
  if (raw.length !== 32) {
    throw new VerifyError("key", `raw public key must be 32 bytes, got ${raw.length}`);
  }
  return publicKeyFromRaw(raw);
}

/**
 * Verify an Ed25519 signature (`sigB64u`, 64 bytes) over a 32-byte digest.
 * Throws VerifyError("bad_signature") on any failure.
 */
export function verifySignature(key: PublicKey, digest: Uint8Array, sigB64u: string, what = "signature"): void {
  const sig = b64uDecode(sigB64u, what);
  if (sig.length !== 64) {
    throw new VerifyError("bad_signature", "bad signature");
  }
  let ok = false;
  try {
    ok = cryptoVerify(null, digest, key.object, sig);
  } catch {
    ok = false;
  }
  if (!ok) throw new VerifyError("bad_signature", "bad signature");
}
