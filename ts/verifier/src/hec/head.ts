/**
 * The HEC1 head and want-set rules (ports of `opentine._hec._decode._head`
 * and `_decode_util.check_want`).
 */

import { checkHead, type Streams } from "./container.js";
import { HecError, Reader, type Limits } from "./core.js";
import { typeInfo, type Obj, type Type } from "./opentine1.js";

/** A want-set: the exact ids, the roots of a closure, or `ANY` (the caller checks). */
export type Want = { exact: Set<string> } | { roots: Set<string> } | "ANY";

const hexOf = (b: Uint8Array) => Buffer.from(b).toString("hex");

export function readHead(s: Streams, l: Limits): [number, number, Type[]] {
  const head = new Reader(s.head, "head");
  const nObj = head.uv();
  const totalOut = head.uv();
  const nTypes = head.uv();
  checkHead(nObj, totalOut, nTypes, l);
  if (s.aux.length > l.maxAuxBytes) throw new HecError("limit", "aux bytes");
  // no OpenTine grammar reads aux: bytes no identifier covers are refused
  if (s.aux.length) throw new HecError("trailing", "aux stream not used by this grammar");
  const types: Type[] = [];
  for (let i = 0; i < nTypes; i++) {
    const k = head.uv();
    if (k > l.maxTypeDesc) throw new HecError("limit", "type descriptor");
    types.push(typeInfo(head.take(k)));
  }
  if (new Set(types.map((t) => hexOf(t.desc))).size !== nTypes) throw new HecError("header", "duplicate type descriptor");
  if (!head.done()) throw new HecError("trailing", "head");
  for (const name of ["type", "nholes", "litlen"] as const) {
    // each object uses at least one byte of each
    if (s[name].length < nObj) throw new HecError("truncated", name);
  }
  return [nObj, totalOut, types];
}

export function checkWant(want: Want, byId: Map<string, Obj>, edges: number[][] | null, nObj: number): void {
  if (want === "ANY") return;
  if ("exact" in want) {
    if (byId.size !== want.exact.size || [...byId.keys()].some((k) => !want.exact.has(k))) {
      throw new HecError("want-mismatch", "decoded set differs from the want-set");
    }
    return;
  }
  const seen = new Uint8Array(nObj);
  const stack: number[] = [];
  for (const root of want.roots) {
    const o = byId.get(root);
    if (o === undefined) throw new HecError("want-mismatch", "wanted root missing");
    stack.push(o.index);
  }
  while (stack.length) {
    const j = stack.pop() as number;
    if (!seen[j]) {
      seen[j] = 1;
      for (const k of (edges as number[][])[j]) stack.push(k);
    }
  }
  if (!seen.every(Boolean)) throw new HecError("want-mismatch", "object not reachable from the wanted roots");
}
