/**
 * HEC core (SPEC "TINEPACK6", HEC1): reason-coded refusals, decoder limits,
 * canonical varints and bounds-checked stream readers. A port of
 * `opentine._hec._core`; every value here is normative.
 */

export const MAGIC = Uint8Array.from([0x48, 0x45, 0x43, 0x31]); // "HEC1"
export const STREAMS = [
  "head", "type", "nholes", "litlen", "gap", "code", "arg", "rel", "abs",
  "lit0", "lit1", "lit2", "lit3", "unit", "opaque", "aux",
] as const;
export type StreamName = (typeof STREAMS)[number];
export const N_LIT = 4;
export const C_UNIT_NEW = 0;
export const C_UNIT_REF = 1;
export const C_UNIT_PREFIX = 2;
export const C_UNIT_EXT = 3;
export const C_FIELD0 = 4;
/** Bytes charged to `maxUnitBytes` per stored unit, besides its length. */
export const UNIT_OVERHEAD = 32;
/** Derive/hash work allowed per declared output byte (plus `workSlack`). */
export const HASH_WORK_FACTOR = 8;
/**
 * Structural tokens one decode may parse, and holes it may fill: a fixed part,
 * plus an allowance per byte of the pack itself (never of the declared output).
 */
export const TOKEN_BASE = 2 ** 22;
export const HOLE_BASE = 2 ** 22;
export const WORK_PER_INPUT_BYTE = 32;
/** Kept v2 forms that are not the body itself: bytes of one, and of all in one decode. */
export const FORM_MAX = 2 ** 20;
export const FORMS_MAX = 2 ** 25;
export const DEFAULT_OUTPUT_BUDGET = 2 ** 32;
export const STREAM_SLACK = 2 ** 16;

/** Every reason code a decode can answer (frozen, SPEC "TINEPACK6"). */
export const REASON_CODES = [
  "header", "budget", "limit", "truncated", "trailing", "bad-varint", "backend",
  "grammar", "bad-ref", "bad-code", "derive", "duplicate", "size-mismatch", "want-mismatch",
] as const;
export type ReasonCode = (typeof REASON_CODES)[number];

/** A reason-coded refusal: `code` is stable, the message is for people. */
export class HecError extends Error {
  constructor(
    readonly code: ReasonCode,
    detail = "",
  ) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "HecError";
  }
}

export interface Limits {
  maxOutputBytes: number;
  workSlack: number;
  maxObjects: number;
  maxHolesPerObject: number;
  maxTypes: number;
  maxTypeDesc: number;
  maxUnitBytes: number;
  maxAuxBytes: number;
  maxHashedBytes: number;
  maxStreamBytes: number;
  maxWindowLog: number;
}

/** `Limits(...)` with Python's defaults; derived caps follow the output budget. */
export function limits(overrides: Partial<Limits> = {}): Limits {
  const maxOutputBytes = overrides.maxOutputBytes ?? DEFAULT_OUTPUT_BUDGET;
  return {
    workSlack: 2 ** 20,
    maxObjects: 2 ** 22,
    maxHolesPerObject: 2 ** 20,
    maxTypes: 4096,
    maxTypeDesc: 1024,
    maxUnitBytes: 2 ** 28,
    maxAuxBytes: 2 ** 24,
    maxHashedBytes: 4 * maxOutputBytes,
    maxStreamBytes: 2 * maxOutputBytes + STREAM_SLACK,
    maxWindowLog: 27,
    ...overrides,
    maxOutputBytes,
  };
}

/** Canonical unsigned LEB128 (writer side, for tests and serializations). */
export function uv(n: number): Uint8Array {
  const out: number[] = [];
  while (n >= 0x80) {
    out.push((n % 0x80) | 0x80);
    n = Math.floor(n / 0x80);
  }
  out.push(n);
  return Uint8Array.from(out);
}

/**
 * Bounds-checked cursor over one stream. Varints are read as numbers: a value
 * past 2**53 loses precision, which is safe wherever it is compared with a
 * budget, a count or a length (it is over all of them), and the 2**63 bound
 * is decided by length alone (nine bytes hold 63 bits; a tenth byte is too
 * large or too long). Where one varint is compared with another (a gap with
 * the literal length left) both are read with `uvx`, exactly.
 */
export class Reader {
  p = 0;
  constructor(
    readonly b: Uint8Array,
    readonly name: string,
  ) {}

  uv(): number {
    const { b } = this;
    let p = this.p;
    if (p >= b.length) throw new HecError("truncated", this.name);
    let c = b[p++];
    if (c < 0x80) {
      this.p = p;
      return c;
    }
    let v = c & 0x7f;
    let scale = 0x80;
    for (let count = 2; ; count++) {
      if (p >= b.length) throw new HecError("truncated", this.name);
      c = b[p++];
      v += (c & 0x7f) * scale;
      scale *= 0x80;
      if (c < 0x80) {
        if (c === 0) throw new HecError("bad-varint", "overlong in " + this.name);
        if (count >= 10) throw new HecError("bad-varint", "too large in " + this.name);
        this.p = p;
        return v;
      }
      if (count >= 10) throw new HecError("bad-varint", "too long in " + this.name);
    }
  }

  /** `uv()` exactly: a bigint when the value is past 2**53. */
  uvx(): number | bigint {
    const start = this.p;
    const v = this.uv();
    if (v <= Number.MAX_SAFE_INTEGER) return v;
    let big = 0n;
    for (let i = this.p - 1; i >= start; i--) big = (big << 7n) | BigInt(this.b[i] & 0x7f);
    return big;
  }

  take(k: number): Uint8Array {
    const q = this.p + k;
    if (q > this.b.length) throw new HecError("truncated", this.name);
    const out = this.b.subarray(this.p, q);
    this.p = q;
    return out;
  }

  byte(): number {
    if (this.p >= this.b.length) throw new HecError("truncated", this.name);
    return this.b[this.p++];
  }

  done(): boolean {
    return this.p === this.b.length;
  }
}

/** Cap on the summed raw size of every stream but head and aux. */
export function streamBound(totalOut: number, nObj: number): number {
  return 2 * totalOut + 3 * nObj + STREAM_SLACK;
}

/** The head holds three varints and at most `maxTypes` descriptors. */
export function headCap(l: Limits): number {
  return 27 + l.maxTypes * (l.maxTypeDesc + 2);
}
