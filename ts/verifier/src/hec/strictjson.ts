/**
 * Strict JSON for the derived `legacy_step_id` (a port of
 * `opentine._hec._strict_json`): a body must be the v3 canonical JSON
 * (SPEC 0.2) of what it parses to, or derivation is refused (`derive`); the
 * hash is over the v2 canonical form (SPEC 0.3). Work is metered before any
 * tree is built: the body is charged, its structural tokens counted and
 * costed against `PARSE_MAX` per derivation.
 */

import { createHash } from "node:crypto";
import { bytesEqual, canonicalJson } from "../canon.js";
import { canonicalPiecesV2 } from "../canon2.js";
import { isObject, KERNEL, parseBytes, type JObject, type JValue } from "../json.js";
import { HecError } from "./core.js";

export const MAX_JSON_DEPTH = 512;
export const EVENT_TOKENS = 200_000;
const TOK_MIN = 200_000;
const TOK_MAX = 16_000_000;
/** Worst-case parsed-tree bytes per structural token. */
export const TOKEN_COST = 64;
/** Parsed-tree bytes one derivation may build (~1M tokens), for every reader alike. */
export const PARSE_MAX = 64 * 1024 * 1024;

/** The work meter a derivation charges (`_decode_util.Ctx`). */
export interface Meter {
  work: number;
  mem: number;
  budget: number;
  /** Structural tokens parsed in this decode, and how many may be. */
  tokens: number;
  tokenCap: number;
  /** Bytes of the v2 forms kept (`forms.ts`). */
  forms: number;
}

export function charge(meter: Meter, nbytes: number): void {
  meter.work += nbytes;
  if (meter.work > meter.budget) throw new HecError("limit", "hashed bytes");
}

/** Meter the parsed trees one derivation reads (`PARSE_MAX`), before any is built. */
export function hold(meter: Meter, ntokens: number): void {
  meter.mem += ntokens * TOKEN_COST;
  if (meter.mem > PARSE_MAX) throw new HecError("limit", "parsed JSON of one derivation exceeds PARSE_MAX");
}

/** Structural tokens of *body*, -1 past the depth or token cap; a NUL byte counts 0. */
export function tokens(body: Uint8Array, maxTokens: number): number {
  let depth = 0;
  let count = 0;
  let inStr = false;
  let skip = -1;
  for (let p = 0; p < body.length; p++) {
    const c = body[p];
    if (c === 0) return 0;
    if (p === skip) continue;
    if (inStr) {
      if (c === 0x5c) skip = p + 1;
      else if (c === 0x22) inStr = false;
      continue;
    }
    if (c === 0x22) inStr = true;
    else if (c === 0x5b || c === 0x7b) {
      depth++;
      count++;
    } else if (c === 0x2c || c === 0x3a) count++;
    else if (c === 0x5d || c === 0x7d) {
      count++;
      depth--;
    } else continue;
    if (depth > MAX_JSON_DEPTH || count > maxTokens) return -1;
  }
  return count;
}

/** Parse a body under OpenTine's reader rules; anything else is `derive`. */
export function load(body: Uint8Array, meter: Meter, blob = false): JObject {
  charge(meter, body.length);
  const budget = blob ? Math.min(TOK_MAX, Math.max(TOK_MIN, body.length)) : EVENT_TOKENS;
  const n = tokens(body, budget);
  if (n < 0) throw new HecError("derive", "JSON nested too deeply or too many tokens");
  hold(meter, n + 1);
  meter.tokens += n + 1;
  if (meter.tokens > meter.tokenCap) throw new HecError("limit", "parsed JSON tokens");
  let value: JValue;
  try {
    value = parseBytes(body, KERNEL, "body");
    if (!bytesEqual(canonicalJson(value), body)) throw new Error("not canonical");
  } catch (exc) {
    throw new HecError("derive", `not canonical JSON: ${(exc as Error).message}`);
  }
  if (!isObject(value)) throw new HecError("derive", "body is not an object");
  return value;
}

/** sha256 over text and byte pieces, each charged to the meter before it is hashed. */
export class V2Hash {
  private readonly sha = createHash("sha256");
  constructor(private readonly meter: Meter) {}

  text = (piece: string): void => {
    charge(this.meter, piece.length);
    this.sha.update(piece, "latin1");
  };

  raw = (piece: Uint8Array): void => {
    charge(this.meter, piece.length);
    this.sha.update(piece);
  };

  value(v: JValue): void {
    canonicalPiecesV2(v, this.text);
  }

  digest(): string {
    return this.sha.digest("hex");
  }
}

/** sha256 hex of the v2 canonical form; the form is never built whole. */
export function hashV2(value: JValue, meter: Meter): string {
  const h = new V2Hash(meter);
  h.value(value);
  return h.digest();
}
