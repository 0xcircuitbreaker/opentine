/**
 * Byte back ends for HEC streams: stored (0), zstd (1, a frame without its
 * 4-byte magic), zlib (2). A port of `opentine._hec._backend`: a zstd frame is
 * checked from its header (exact length, content size equal to the declared
 * length, window, no dictionary) before anything is inflated, and every
 * stream must inflate to exactly its declared length with nothing left over.
 */

import { inflateSync } from "node:zlib";
import { zstdDecompress } from "../zstd.js";

export const STORED = 0;
export const ZSTD = 1;
export const ZLIB = 2;
const ZSTD_MAGIC = Uint8Array.from([0x28, 0xb5, 0x2f, 0xfd]);

export class BackendError extends Error {}

const bad = (message = "bad frame"): never => {
  throw new BackendError(message);
};

function little(b: Uint8Array, at: number, size: number): number {
  let v = 0;
  for (let i = size - 1; i >= 0; i--) v = v * 256 + b[at + i];
  return v;
}

interface Header {
  size: number;
  content: number | null;
  window: number;
  dict: number;
  checksum: boolean;
}

function frameHeader(comp: Uint8Array): Header {
  if (!comp.length) bad();
  const fhd = comp[0];
  const fcsFlag = fhd >> 6;
  const single = (fhd >> 5) & 1;
  if (fhd & 0x08) bad(); // reserved bit
  const didSize = [0, 1, 2, 4][fhd & 3];
  const fcsSize = [single ? 1 : 0, 2, 4, 8][fcsFlag];
  const size = 1 + (single ? 0 : 1) + didSize + fcsSize;
  if (comp.length < size) bad();
  let p = 1;
  let window = 0;
  if (!single) {
    const wd = comp[p++];
    const base = 2 ** (10 + (wd >> 3));
    window = base + (base / 8) * (wd & 7);
  }
  const dict = little(comp, p, didSize);
  p += didSize;
  let content: number | null = null;
  if (fcsSize) content = little(comp, p, fcsSize) + (fcsSize === 2 ? 256 : 0);
  if (single) window = content ?? 0;
  return { size, content, window, dict, checksum: Boolean((fhd >> 2) & 1) };
}

/** Exact length of the frame: header, blocks up to the last, checksum. */
function frameLength(comp: Uint8Array, header: number, checksum: boolean): number {
  let p = header;
  for (;;) {
    if (p + 3 > comp.length) bad();
    const bh = little(comp, p, 3);
    p += 3;
    const last = bh & 1;
    const btype = (bh >> 1) & 3;
    if (btype === 3) bad();
    p += btype === 1 ? 1 : bh >>> 3;
    if (p > comp.length) bad();
    if (last) break;
  }
  if (checksum) {
    p += 4;
    if (p > comp.length) bad();
  }
  return p;
}

function inflateZstd(comp: Uint8Array, rawLen: number, maxWindowLog: number): Uint8Array {
  const h = frameHeader(comp);
  if (frameLength(comp, h.size, h.checksum) !== comp.length) bad("data after the frame");
  if (h.content !== rawLen) bad("frame size differs from the declared length");
  if (h.window > Math.max(2 ** maxWindowLog, 2 ** 10)) bad("window too large");
  if (h.dict) bad("dictionary frames are not accepted");
  const frame = new Uint8Array(comp.length + 4);
  frame.set(ZSTD_MAGIC);
  frame.set(comp, 4);
  try {
    return zstdDecompress(frame, rawLen);
  } catch (exc) {
    return bad((exc as Error).message);
  }
}

function inflateZlib(comp: Uint8Array, rawLen: number): Uint8Array {
  let result: { buffer: Uint8Array; engine: { bytesWritten: number } };
  try {
    result = inflateSync(comp, { info: true, maxOutputLength: Math.max(rawLen, 1) }) as unknown as typeof result;
  } catch (exc) {
    return bad(`zlib: ${(exc as Error).message}`);
  }
  if (result.engine.bytesWritten !== comp.length) bad("zlib stream not exact");
  return result.buffer;
}

/** *comp* inflated to exactly *rawLen* bytes, or `BackendError`. */
export function decompress(codec: number, comp: Uint8Array, rawLen: number, maxWindowLog = 27): Uint8Array {
  let out: Uint8Array;
  if (codec === ZSTD) out = inflateZstd(comp, rawLen, maxWindowLog);
  else if (codec === ZLIB) out = inflateZlib(comp, rawLen);
  else out = bad(`unknown codec ${codec}`);
  if (out.length !== rawLen) bad("length differs from the declared length");
  return out;
}
