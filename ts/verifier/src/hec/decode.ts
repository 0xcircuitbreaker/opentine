/**
 * The HEC1 decoder (a port of `opentine._hec._decode`): one forward pass,
 * all or nothing, every identifier recomputed from the rebuilt bytes, so
 * decoding is verification. A link names a strictly earlier object, so there
 * is no recursion and no cycle; every hole emits at least one byte; output
 * never exceeds the declared total; every stream is consumed exactly.
 */

import { read } from "./container.js";
import {
  C_FIELD0, C_UNIT_NEW, C_UNIT_PREFIX, C_UNIT_REF, HASH_WORK_FACTOR, HecError, HOLE_BASE, Reader,
  STREAMS, TOKEN_BASE, UNIT_OVERHEAD, WORK_PER_INPUT_BYTE, type Limits, type StreamName,
} from "./core.js"; // prettier-ignore
import { checkWant, readHead, type Want } from "./head.js";
import { F_HEX, F_LEGACY, legacyStepId, N_FIELDS, NAME, objectId, type Ctx, type Obj } from "./opentine1.js";
import { charge } from "./strictjson.js";

const ascii = (text: string) => Buffer.from(text, "latin1");
const concat = (parts: Uint8Array[]) => Buffer.concat(parts);

function unitHole(code: number, arg: Reader, unit: Reader, units: Uint8Array[], room: number): Uint8Array {
  if (code === C_UNIT_NEW) {
    const piece = unit.take(arg.uv());
    units.push(piece);
    return piece;
  }
  const d = arg.uv();
  const k = code === C_UNIT_REF ? 0 : arg.uv(); // both read before either is checked
  if (!(d >= 1 && d <= units.length)) throw new HecError("bad-ref", "unit distance");
  const src = units[units.length - d];
  if (code === C_UNIT_REF) return src;
  let piece: Uint8Array;
  if (code === C_UNIT_PREFIX) {
    if (k > src.length) throw new HecError("bad-ref", "prefix longer than unit");
    piece = src.subarray(0, k);
  } else {
    if (src.length + k > room) throw new HecError("size-mismatch", "more output than declared");
    piece = concat([src, unit.take(k)]);
  }
  units.push(piece);
  return piece;
}

/** a - b for varints read with `uvx` (b <= a). */
function minus(a: number | bigint, b: number | bigint): number | bigint {
  if (typeof a === "number" && typeof b === "number") return a - b;
  const d = BigInt(a) - BigInt(b);
  return d <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(d) : d;
}

export interface Decoded {
  objects: Obj[];
  aux: Uint8Array;
}

/** Decode and verify an `opentine-1` HEC1 pack: every object, or `HecError`. */
export function decode(pack: Uint8Array, want: Want, l: Limits): Decoded {
  const s = read(pack, ascii(NAME), l);
  const [nObj, totalOut, types] = readHead(s, l);
  const readers = STREAMS.filter((n) => n !== "head" && n !== "aux").map((n) => new Reader(s[n], n));
  const R = (name: StreamName) => readers.find((r) => r.name === name) as Reader;
  const [rType, rNh, rLl, rGap, rCode, rArg, rRel] = readers;
  const rUnit = R("unit");
  const rOpq = R("opaque");
  const lit = R("lit0"); // every opentine-1 type writes its literals to lit0
  const allowance = WORK_PER_INPUT_BYTE * pack.length;
  const budget = Math.min(HASH_WORK_FACTOR * totalOut + l.workSlack, l.maxHashedBytes);
  const ctx: Ctx = { byId: new Map(), work: 0, mem: 0, budget, tokens: 0, tokenCap: TOKEN_BASE + allowance, forms: 0 };
  let holesLeft = HOLE_BASE + allowance;
  const objs: Obj[] = [];
  const units: Uint8Array[] = [];
  let unitBytes = 0;
  let outTotal = 0;
  let typesSeen = 0;
  const orphans: number[] = [];
  const refd: number[] = [];
  const edges: number[][] | null = want !== "ANY" && "roots" in want ? [] : null;
  const over = (size: number) => {
    if (outTotal + size > totalOut) throw new HecError("size-mismatch", "more output than declared");
  };
  for (let i = 0; i < nObj; i++) {
    const ti = rType.uv();
    if (ti > typesSeen || ti >= types.length) throw new HecError("bad-ref", "type index");
    if (ti === typesSeen) typesSeen++;
    const typ = types[ti];
    const nh = rNh.uv();
    if (nh > l.maxHolesPerObject) throw new HecError("limit", "holes per object");
    holesLeft -= nh;
    if (holesLeft < 0) throw new HecError("limit", "holes");
    let litLeft = rLl.uvx(); // compared with gaps exactly, as Python compares them
    const parts: Uint8Array[] = [];
    let size = 0;
    let selfAt = -1;
    const mine: number[] = [];
    for (let h = 0; h < nh; h++) {
      const gap = rGap.uvx();
      if (gap > litLeft) throw new HecError("bad-ref", "gap exceeds literal length");
      if (gap) {
        litLeft = minus(litLeft, gap);
        parts.push(lit.take(Number(gap)));
        size += Number(gap);
      }
      const code = rCode.byte();
      let piece: Uint8Array;
      if (code >= C_FIELD0) {
        const field = code - C_FIELD0;
        if (field >= N_FIELDS) throw new HecError("bad-code", "field");
        if (field === F_HEX) piece = ascii(Buffer.from(rOpq.take(32)).toString("hex"));
        else if (field === F_LEGACY) {
          if (selfAt >= 0) throw new HecError("bad-code", "second self-derived field in one object");
          selfAt = parts.length;
          piece = new Uint8Array(0);
        } else {
          const v = rRel.uv();
          let t: number;
          if (v === 0) {
            // the most recent object nothing links to yet
            while (orphans.length && refd[orphans[orphans.length - 1]]) orphans.pop();
            if (!orphans.length) throw new HecError("bad-ref", "no unreferenced object");
            t = orphans[orphans.length - 1];
          } else if (v > i) throw new HecError("bad-ref", "link target not strictly earlier");
          else t = i - v;
          refd[t] = 1;
          mine.push(t);
          piece = ascii(objs[t].id);
        }
        if (!piece.length && field !== F_LEGACY) throw new HecError("bad-ref", "hole emits nothing");
      } else {
        piece = unitHole(code, rArg, rUnit, units, totalOut - outTotal - size);
        if (!piece.length) throw new HecError("bad-ref", "hole emits nothing");
        if (code !== C_UNIT_REF) {
          unitBytes += piece.length + UNIT_OVERHEAD;
          if (unitBytes > l.maxUnitBytes) throw new HecError("limit", "unit bytes");
        }
      }
      parts.push(piece);
      size += piece.length;
      over(size);
    }
    if (litLeft) {
      parts.push(lit.take(Number(litLeft)));
      size += Number(litLeft);
      over(size);
    }
    if (selfAt >= 0) {
      parts[selfAt] = ascii(legacyStepId(concat(parts), ctx));
      size = parts.reduce((sum, p) => sum + p.length, 0);
      over(size);
    }
    const body = concat(parts);
    outTotal += size;
    charge(ctx, size);
    const oid = objectId(typ, body);
    if (ctx.byId.has(oid)) throw new HecError("duplicate", "object appears twice");
    const o: Obj = { index: i, type: typ, id: oid, body };
    objs.push(o);
    ctx.byId.set(oid, o);
    orphans.push(i);
    refd.push(0);
    edges?.push(mine);
  }
  for (const r of readers) if (!r.done()) throw new HecError("trailing", r.name);
  if (outTotal !== totalOut) throw new HecError("size-mismatch", "less output than declared");
  if (typesSeen !== types.length) throw new HecError("header", "unused type descriptor");
  checkWant(want, ctx.byId, edges, nObj);
  return { objects: objs, aux: s.aux };
}
