/**
 * The HEC1 container: magic, grammar name, then sixteen streams in fixed
 * order, each `codec(1) uv(raw_len) [uv(comp_len)] bytes`. A port of
 * `opentine._hec._container.read`: frame headers are read and their declared
 * sizes checked first, then the head alone is inflated and its counts checked
 * against the caller's budget, and only then is anything else inflated.
 */

import { BackendError, decompress, STORED } from "./backend.js";
import { HecError, headCap, MAGIC, Reader, STREAMS, streamBound, type Limits, type StreamName } from "./core.js";

type Frame = [name: StreamName, codec: number, rawLen: number, data: Uint8Array];
export type Streams = Record<StreamName, Uint8Array>;

function inflate([name, codec, rawLen, data]: Frame, l: Limits): Uint8Array {
  if (codec === STORED) return data;
  try {
    return decompress(codec, data, rawLen, l.maxWindowLog);
  } catch (exc) {
    if (exc instanceof BackendError) throw new HecError("backend", `${name}: ${exc.message}`);
    throw exc;
  }
}

export function checkHead(nObj: number, totalOut: number, nTypes: number, l: Limits): void {
  if (nObj > l.maxObjects) throw new HecError("limit", "objects");
  if (totalOut > l.maxOutputBytes) throw new HecError("budget", "declared output exceeds the caller budget");
  if (nTypes > l.maxTypes || nTypes > nObj) throw new HecError("limit", "types");
  // ids are a function of (type, body) and duplicates are refused: one empty object per type
  if (nObj > totalOut + nTypes) throw new HecError("budget", "more objects than the declared output allows");
}

/** `{stream name: raw bytes}`; declared sizes are checked before inflation. */
export function read(pack: Uint8Array, grammarName: Uint8Array, l: Limits): Streams {
  const r = new Reader(pack, "container");
  const magic = r.take(4);
  if (!MAGIC.every((byte, i) => magic[i] === byte)) throw new HecError("header", "bad magic");
  const k = r.uv();
  if (k > 64) throw new HecError("header", "pack is not for this grammar");
  const name = r.take(k);
  if (name.length !== grammarName.length || !name.every((byte, i) => grammarName[i] === byte)) {
    throw new HecError("header", "pack is not for this grammar");
  }
  const frames: Frame[] = [];
  let total = 0;
  for (const stream of STREAMS) {
    const codec = r.byte();
    const rawLen = r.uv();
    total += rawLen;
    if (total > l.maxStreamBytes) throw new HecError("budget", "declared stream bytes exceed the budget");
    const data = codec === STORED ? r.take(rawLen) : r.take(r.uv());
    frames.push([stream, codec, rawLen, data]);
  }
  if (!r.done()) throw new HecError("trailing", "bytes after the last stream");
  const raw = (s: StreamName) => frames[STREAMS.indexOf(s)][2];
  if (raw("head") > headCap(l)) throw new HecError("budget", "declared head exceeds the head cap");
  if (raw("aux") > l.maxAuxBytes) throw new HecError("limit", "aux bytes");
  const out = { head: inflate(frames[0], l) } as Streams;
  const h = new Reader(out.head, "head");
  const nObj = h.uv();
  const totalOut = h.uv();
  const nTypes = h.uv();
  checkHead(nObj, totalOut, nTypes, l);
  const body = frames.reduce((sum, f) => (f[0] === "head" || f[0] === "aux" ? sum : sum + f[2]), 0);
  if (body > streamBound(totalOut, nObj)) {
    throw new HecError("budget", "declared stream bytes exceed the bound for the declared output");
  }
  for (const frame of frames.slice(1)) out[frame[0]] = inflate(frame, l);
  return out;
}
