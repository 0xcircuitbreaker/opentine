/**
 * zstd decoding for the storage wrapper (codec 2), `TINEPACK4` bodies, the
 * long-distance `TINEPACK5` frame, the `TINEPACK6` plain section and HEC
 * streams, over the vendored fzstd block decoder (`./vendor/fzstd-blocks.ts`).
 *
 * Before a block is decoded, the frame's structure is walked here (RFC 8878
 * section 3.1.1): one frame, no dictionary (codec 3, `./zstddict.ts`, names
 * the one it was given), a window of at most 2**27 (the reference reader's
 * `window_log_max`, X17), and an exact end. A crafted frame therefore cannot
 * make this reader reserve more than its declared output, carry trailing
 * data, or stop short. The block decoder refuses every frame that breaks the
 * format (see its header), the content checksum is verified when the frame
 * has one (libzstd refuses a wrong one; fzstd ignored it), and output is
 * written into a buffer of exactly the declared size, so a frame that decodes
 * to more than that is refused, never truncated.
 *
 * libzstd itself is more lenient than the format in a few places (its fast
 * Huffman loop does not check that a literals stream ends exactly, on CPUs
 * where that loop runs), so a frame that breaks the format may be accepted by
 * the Python reader and refused here; the reverse is a bug. SPEC "TINEPACK6".
 */

import { TineError } from "./errors.js";
import { rzb, rzfh } from "./vendor/fzstd-blocks.js";
import { xxh64 } from "./xxh64.js";

/** The largest window any OpenTine reader accepts (`_codec_long.WINDOW_LOG`). */
export const WINDOW_LOG = 27;
const MAGIC = 0xfd2fb528;

export interface FrameInfo {
  windowSize: number;
  contentSize: number | null;
  /** The frame's length in bytes, header to checksum. */
  length: number;
}

function corrupt(message: string): never {
  throw new TineError(message, "codec.corrupt");
}

/**
 * Walk one zstd frame's header and block headers without decoding anything.
 * With *partial*, blocks that run past the end give `length: -1` (the frame
 * is cut short) instead of a refusal; the header is always checked.
 */
export function scanFrame(data: Uint8Array, allowedDictId = 0, partial = false): FrameInfo {
  if (data.length < 6) corrupt("zstd frame is truncated");
  const magic = (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)) >>> 0;
  if (magic !== MAGIC) corrupt("not a zstd frame");
  const descriptor = data[4];
  const fcsFlag = descriptor >> 6;
  const single = (descriptor >> 5) & 1;
  const reserved = (descriptor >> 3) & 1;
  const checksum = (descriptor >> 2) & 1;
  const dictFlag = descriptor & 3;
  if (reserved) corrupt("zstd frame header sets a reserved bit");
  let pos = 5;
  let windowSize = 0;
  if (!single) {
    const byte = data[pos++];
    const base = 2 ** (10 + (byte >> 3));
    windowSize = base + (base / 8) * (byte & 7);
  }
  const dictBytes = [0, 1, 2, 4][dictFlag];
  let dictId = 0;
  for (let i = 0; i < dictBytes; i++) dictId += data[pos + i] * 2 ** (8 * i);
  pos += dictBytes;
  if (dictId !== 0 && dictId !== allowedDictId) corrupt("zstd frame needs a dictionary");
  const fcsBytes = [single ? 1 : 0, 2, 4, 8][fcsFlag];
  let contentSize: number | null = null;
  if (fcsBytes) {
    if (pos + fcsBytes > data.length) corrupt("zstd frame header is truncated");
    let value = 0;
    for (let i = 0; i < fcsBytes; i++) value += data[pos + i] * 2 ** (8 * i);
    contentSize = fcsBytes === 2 ? value + 256 : value;
    pos += fcsBytes;
  }
  if (single) windowSize = contentSize as number;
  if (windowSize > 2 ** WINDOW_LOG) {
    throw new TineError(`zstd frame window exceeds 2**${WINDOW_LOG}`, "codec.ratio");
  }
  const cut = (): FrameInfo => (partial ? { windowSize, contentSize, length: -1 } : corrupt("zstd frame is truncated"));
  for (;;) {
    if (pos + 3 > data.length) return cut();
    const header = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16);
    pos += 3;
    const type = (header >> 1) & 3;
    const size = header >>> 3;
    if (type === 3) corrupt("zstd block type is reserved");
    pos += type === 1 ? 1 : size;
    if (pos > data.length) return cut();
    if (header & 1) break;
  }
  pos += checksum ? 4 : 0;
  if (pos > data.length) return cut();
  return { windowSize, contentSize, length: pos };
}

function concat(parts: Uint8Array[], total: number): Uint8Array {
  if (parts.length === 1) return parts[0];
  const out = new Uint8Array(total);
  let cursor = 0;
  for (const part of parts) {
    out.set(part, cursor);
    cursor += part.length;
  }
  return out;
}

/** The content checksum (low 32 bits of XXH64) a frame ends with, if it has one. */
export function checkContentChecksum(frame: Uint8Array, end: number, content: Uint8Array): void {
  const want = (frame[end] | (frame[end + 1] << 8) | (frame[end + 2] << 16) | (frame[end + 3] << 24)) >>> 0;
  if (xxh64(content)[1] !== want) corrupt("zstd content checksum does not match");
}

/**
 * Inflate one or more chunks that together hold exactly one zstd frame; each
 * chunk must inflate to exactly its declared size (a frame flushed in blocks,
 * `_codec_long.decompress_blocks`; a plain frame is one chunk) and end where a
 * zstd block does, the last one with the frame. The refusals
 * come in that streaming reader's order: a block belongs to the chunk its
 * last byte is in, *afterFirst* sees chunk 0's bytes before any later block is
 * decoded (a caller checks a manifest in block 0 first, as Python does), and
 * a frame cut short or followed by more bytes is refused once every chunk
 * before that point has been checked.
 */
export function decompressChunks(chunks: [Uint8Array, number][], afterFirst?: (first: Uint8Array) => void): Uint8Array[] {
  const whole = concat(
    chunks.map(([chunk]) => chunk),
    chunks.reduce((sum, [chunk]) => sum + chunk.length, 0),
  );
  const info = scanFrame(whole, 0, true);
  const frameEnd = info.length < 0 ? Infinity : info.length;
  const total = chunks.reduce((sum, [, size]) => sum + size, 0);
  const out = new Uint8Array(total);
  const results: Uint8Array[] = [];
  let start = 0;
  let wanted = 0;
  let st: any; // fzstd's frame state is untyped
  /** Check every chunk that ends before byte *upTo*: all of its blocks are decoded. */
  const settle = (upTo: number) => {
    while (results.length < chunks.length && start + chunks[results.length][0].length < upTo) {
      const [chunk, size] = chunks[results.length];
      if (results.length && start >= frameEnd) corrupt("zstd frame ends before its last block");
      start += chunk.length;
      if (upTo !== Infinity && (st.l || start !== st.b)) corrupt("zstd block does not end where a chunk does");
      wanted += size;
      if (st.y !== wanted) corrupt("zstd block does not match its declared size");
      results.push(out.subarray(wanted - size, wanted));
      if (results.length === 1) afterFirst?.(results[0]);
    }
  };
  try {
    st = rzfh(whole, out);
    st.y = st.e = 0;
    st.ow = info.windowSize; // no offset past the window
    while (!st.l) {
      const header = whole[st.b] | (whole[st.b + 1] << 8) | (whole[st.b + 2] << 16);
      const end = st.b + 3 + (((header >> 1) & 3) === 1 ? 1 : header >>> 3);
      if (st.b + 3 > whole.length || end > whole.length) break; // cut short: refused below, after the chunks before
      settle(end);
      rzb(whole, st, out);
      st.e = st.y;
      if (info.contentSize !== null && st.y > info.contentSize) corrupt("zstd frame inflates past its content size");
    }
    if (st.l && info.contentSize !== null && st.y !== info.contentSize) corrupt("zstd frame does not match its content size");
    if (st.l) settle(frameEnd);
    if (st.l && st.c && frameEnd <= whole.length) checkContentChecksum(whole, st.b, out.subarray(0, st.y));
    settle(Infinity);
  } catch (exc) {
    if (exc instanceof TineError) throw exc;
    corrupt(`compressed body is corrupt: ${(exc as Error).message}`);
  }
  if (frameEnd !== whole.length) corrupt("compressed body has trailing or missing data");
  return results;
}

/** One zstd frame inflated to exactly *size* bytes. */
export function zstdDecompress(frame: Uint8Array, size: number): Uint8Array {
  return decompressChunks([[frame, size]])[0];
}
