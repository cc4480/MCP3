// Strict JSON parsing and MCP3 canonical serialization, from scratch.
//
// Canonical JSON (the byte rule every MCP3 verifier implements; see
// rust/mcpn-runtime/src/receipt.rs and verify_mcp3.py):
//   * object keys sorted recursively, by UTF-8 byte order (= Unicode code point
//     order; NOT JavaScript's default UTF-16 code unit order),
//   * separators "," and ":" with no whitespace,
//   * UTF-8, non-ASCII emitted raw; only `"`, `\` and control characters
//     (< 0x20) are escaped, as serde_json does: \b \t \n \f \r, else \u00xx
//     with lowercase hex,
//   * integers in decimal.
//
// Why a hand-written parser instead of JSON.parse:
//   * JSON.parse silently keeps the last of two duplicate keys. A verifier must
//     treat duplicate keys as ambiguous, i.e. as a failure.
//   * JSON.parse turns every number into a double, which loses integers above
//     2^53 and cannot tell `1` from `1.0`. Integers here are bigint, so what is
//     hashed is exactly what was written.
//   * JSON.parse accepts lone surrogate escapes (serde_json rejects them).
//
// Floats must not appear in signed content: JavaScript, Python and Rust print
// them differently. They are rejected by default. The places they are legitimate
// are tool schemas (minimum, default, multipleOf ...): `mcp3.lock` files carry
// the schema text and the tools/list captures are hashed for drift checks, so
// those are parsed with `allowFloats` and floats are printed the way Rust's
// serde_json prints them (formatF64). Receipts, seals and audit records stay strict.

import { createHash } from "node:crypto";

import { VerifyError } from "./errors.ts";

export type JsonObject = { [key: string]: JsonValue };
/** `number` means a JSON float; every JSON integer is a `bigint`. */
export type JsonValue = null | boolean | string | bigint | number | JsonValue[] | JsonObject;

export interface ParseOptions {
  /** Accept non-integer numbers (default false: signed content has none). */
  allowFloats?: boolean;
  /** Maximum container nesting (default 128, serde_json's recursion limit). */
  maxDepth?: number;
}

export class JsonError extends VerifyError {
  constructor(message: string) {
    super("json", message);
    this.name = "JsonError";
  }
}

export const MAX_DEPTH = 128;
const U64_MAX = 18446744073709551615n;
const I64_MIN = -9223372036854775808n;
const NUMBER_RE = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;

export function isObject(v: JsonValue | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function parseJson(text: string, opts: ParseOptions = {}): JsonValue {
  if (text.charCodeAt(0) === 0xfeff) {
    throw new JsonError("byte order mark before the JSON text");
  }
  if (!text.isWellFormed()) {
    throw new JsonError("input is not well-formed Unicode (lone surrogate)");
  }
  const allowFloats = opts.allowFloats === true;
  const maxDepth = opts.maxDepth ?? MAX_DEPTH;
  const n = text.length;
  let i = 0;

  const fail = (msg: string): never => {
    throw new JsonError(`${msg} at offset ${i}`);
  };

  const skipWs = (): void => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x0a || c === 0x0d || c === 0x09) i++;
      else break;
    }
  };

  const literal = (word: string, value: JsonValue): JsonValue => {
    if (!text.startsWith(word, i)) return fail(`invalid literal, expected ${word}`);
    i += word.length;
    return value;
  };

  const hex4 = (): number => {
    const h = text.slice(i, i + 4);
    if (!/^[0-9a-fA-F]{4}$/.test(h)) return fail("bad \\u escape");
    i += 4;
    return parseInt(h, 16);
  };

  const parseString = (): string => {
    i++; // opening quote
    let out = "";
    let start = i;
    for (;;) {
      if (i >= n) return fail("unterminated string");
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(start, i);
        i++;
        return out;
      }
      if (c < 0x20) return fail("raw control character in string");
      if (c !== 0x5c) {
        i++;
        continue;
      }
      out += text.slice(start, i);
      i++;
      const e = text[i];
      i++;
      switch (e) {
        case '"': out += '"'; break;
        case "\\": out += "\\"; break;
        case "/": out += "/"; break;
        case "b": out += "\b"; break;
        case "f": out += "\f"; break;
        case "n": out += "\n"; break;
        case "r": out += "\r"; break;
        case "t": out += "\t"; break;
        case "u": {
          const hi = hex4();
          if (hi >= 0xd800 && hi <= 0xdbff) {
            if (text[i] !== "\\" || text[i + 1] !== "u") return fail("lone high surrogate escape");
            i += 2;
            const lo = hex4();
            if (lo < 0xdc00 || lo > 0xdfff) return fail("high surrogate escape not followed by a low surrogate");
            out += String.fromCharCode(hi, lo);
          } else if (hi >= 0xdc00 && hi <= 0xdfff) {
            return fail("lone low surrogate escape");
          } else {
            out += String.fromCharCode(hi);
          }
          break;
        }
        default:
          i--;
          return fail("invalid escape");
      }
      start = i;
    }
  };

  const parseNumber = (): JsonValue => {
    NUMBER_RE.lastIndex = i;
    const m = NUMBER_RE.exec(text);
    if (m === null) return fail("invalid number");
    const tok = m[0];
    i += tok.length;
    if (!/[.eE]/.test(tok)) {
      if (tok === "-0") {
        // serde_json reads `-0` as the float -0.0, so it is not an integer.
        if (!allowFloats) return fail("`-0` is not an integer (floats are not allowed in signed content)");
        return -0;
      }
      const b = BigInt(tok);
      if (b <= U64_MAX && b >= I64_MIN) return b;
      if (!allowFloats) return fail("integer outside the 64-bit range (floats are not allowed in signed content)");
    } else if (!allowFloats) {
      return fail(`float ${tok} is not allowed in signed content (use integers and decimal strings)`);
    }
    const f = Number(tok);
    if (!Number.isFinite(f)) return fail("number out of range");
    return f;
  };

  const parseArray = (depth: number): JsonValue[] => {
    if (depth > maxDepth) fail("nesting too deep");
    i++; // [
    const arr: JsonValue[] = [];
    skipWs();
    if (text[i] === "]") {
      i++;
      return arr;
    }
    for (;;) {
      arr.push(parseValue(depth));
      skipWs();
      const d = text[i];
      if (d === ",") {
        i++;
        continue;
      }
      if (d === "]") {
        i++;
        return arr;
      }
      return fail("expected ',' or ']'");
    }
  };

  const parseObject = (depth: number): JsonObject => {
    if (depth > maxDepth) fail("nesting too deep");
    i++; // {
    // Null prototype: a "__proto__" key is an ordinary key, never an accessor.
    const obj: JsonObject = Object.create(null);
    skipWs();
    if (text[i] === "}") {
      i++;
      return obj;
    }
    for (;;) {
      skipWs();
      if (text[i] !== '"') return fail("expected a string key");
      const key = parseString();
      if (Object.hasOwn(obj, key)) return fail(`duplicate key ${quote(key)}`);
      skipWs();
      if (text[i] !== ":") return fail("expected ':'");
      i++;
      obj[key] = parseValue(depth);
      skipWs();
      const d = text[i];
      if (d === ",") {
        i++;
        continue;
      }
      if (d === "}") {
        i++;
        return obj;
      }
      return fail("expected ',' or '}'");
    }
  };

  const parseValue = (depth: number): JsonValue => {
    skipWs();
    if (i >= n) return fail("unexpected end of input");
    const c = text[i];
    switch (c) {
      case "{": return parseObject(depth + 1);
      case "[": return parseArray(depth + 1);
      case '"': return parseString();
      case "t": return literal("true", true);
      case "f": return literal("false", false);
      case "n": return literal("null", null);
      default:
        if (c === "-" || (c >= "0" && c <= "9")) return parseNumber();
        return fail(`unexpected character ${quote(c)}`);
    }
  };

  const value = parseValue(0);
  skipWs();
  if (i < n) fail("trailing characters after the JSON value");
  return value;
}

// --- canonical serialization -------------------------------------------------

/** String comparison by code point (= UTF-8 byte order). */
export function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const x = a.codePointAt(i) as number;
    const y = b.codePointAt(j) as number;
    if (x !== y) return x < y ? -1 : 1;
    i += x > 0xffff ? 2 : 1;
    j += y > 0xffff ? 2 : 1;
  }
  if (i >= a.length && j >= b.length) return 0;
  return i >= a.length ? -1 : 1;
}

/** A JSON string literal exactly as serde_json writes it. */
export function quote(s: string): string {
  if (!s.isWellFormed()) {
    throw new VerifyError("json", "cannot serialize a string with a lone surrogate");
  }
  let out = '"';
  let start = 0;
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    let esc: string | undefined;
    if (c === 0x22) esc = '\\"';
    else if (c === 0x5c) esc = "\\\\";
    else if (c < 0x20) {
      if (c === 0x08) esc = "\\b";
      else if (c === 0x09) esc = "\\t";
      else if (c === 0x0a) esc = "\\n";
      else if (c === 0x0c) esc = "\\f";
      else if (c === 0x0d) esc = "\\r";
      else esc = "\\u00" + c.toString(16).padStart(2, "0");
    }
    if (esc !== undefined) {
      out += s.slice(start, k) + esc;
      start = k + 1;
    }
  }
  return out + s.slice(start) + '"';
}

/**
 * A finite double the way Rust's serde_json prints it (the `ryu` crate): the
 * shortest digits that round-trip, always with a fraction or an exponent, and
 * an exponent form with no "+" outside the range 1e-5 .. 1e16.
 *   1.0 -> "1.0", 0.5 -> "0.5", 1e16 -> "1e16", 1.5e-7 -> "1.5e-7", -0 -> "-0.0".
 * JavaScript's own String(1.0) is "1" and String(1e21) is "1e+21", so this has
 * to be done by hand.
 */
export function formatF64(x: number): string {
  if (!Number.isFinite(x)) throw new VerifyError("json", "cannot serialize a non-finite number");
  if (x === 0) return Object.is(x, -0) ? "-0.0" : "0.0";
  const sign = x < 0 ? "-" : "";
  // toExponential() with no argument yields the shortest round-trip digits.
  const [mant, exp] = Math.abs(x).toExponential().split("e");
  const digits = mant.replace(".", "");
  const length = digits.length;
  const kk = parseInt(exp, 10) + 1; // 10^(kk-1) <= |x| < 10^kk
  const k = kk - length; // |x| = digits * 10^k
  let body: string;
  if (k >= 0 && kk <= 16) {
    body = digits + "0".repeat(k) + ".0";
  } else if (kk > 0 && kk <= 16) {
    body = digits.slice(0, kk) + "." + digits.slice(kk);
  } else if (kk > -5 && kk <= 0) {
    body = "0." + "0".repeat(-kk) + digits;
  } else if (length === 1) {
    body = digits + "e" + String(kk - 1);
  } else {
    body = digits[0] + "." + digits.slice(1) + "e" + String(kk - 1);
  }
  return sign + body;
}

function write(v: JsonValue, out: string[]): void {
  if (v === null) out.push("null");
  else if (typeof v === "boolean") out.push(v ? "true" : "false");
  else if (typeof v === "string") out.push(quote(v));
  else if (typeof v === "bigint") out.push(v.toString());
  else if (typeof v === "number") out.push(formatF64(v));
  else if (Array.isArray(v)) {
    out.push("[");
    for (let k = 0; k < v.length; k++) {
      if (k > 0) out.push(",");
      write(v[k], out);
    }
    out.push("]");
  } else {
    const keys = Object.keys(v).sort(compareCodePoints);
    out.push("{");
    for (let k = 0; k < keys.length; k++) {
      if (k > 0) out.push(",");
      out.push(quote(keys[k]), ":");
      write(v[keys[k]], out);
    }
    out.push("}");
  }
}

export function canonicalString(v: JsonValue): string {
  const out: string[] = [];
  write(v, out);
  return out.join("");
}

export function canonicalBytes(v: JsonValue): Uint8Array {
  return Buffer.from(canonicalString(v), "utf8");
}

export function sha256(bytes: Uint8Array): Buffer {
  return createHash("sha256").update(bytes).digest();
}

export function sha256Hex(bytes: Uint8Array): string {
  return sha256(bytes).toString("hex");
}

/** SHA-256 of the canonical bytes of a value. */
export function digestOf(v: JsonValue): Buffer {
  return sha256(canonicalBytes(v));
}

/** A copy of an object without the named keys (prototype-free, like parsed objects). */
export function without(obj: JsonObject, drop: readonly string[]): JsonObject {
  const out: JsonObject = Object.create(null);
  for (const k of Object.keys(obj)) {
    if (!drop.includes(k)) out[k] = obj[k];
  }
  return out;
}
