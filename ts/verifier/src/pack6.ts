/**
 * `TINEPACK6` (SPEC "TINEPACK6"; a port of `opentine.repository._pack6.inspect`):
 *
 *     b"TINEPACK6\0" | sha256(payload) | payload
 *     payload = uvarint(len(header)) | header | hec | plain block 0 | plain block 1 | ...
 *
 * `hec` is one HEC1 pack (`./hec/`), decoded all or nothing with every id
 * recomputed from the rebuilt bytes; the plain blocks are one zstd long-mode
 * frame read exactly as `TINEPACK5`'s. The checksum, the header and every
 * declared size are checked against the budget before anything is inflated,
 * then every object gets the same id, envelope and boundary checks as in
 * every other pack. A refused HEC1 section names its HEC reason code as
 * `pack.hec.<code>`.
 */

import { bytesEqual, canonicalJson } from "./canon.js";
import { ObjectEnvelope } from "./envelope.js";
import { TineError } from "./errors.js";
import { oidOf } from "./forms.js";
import { HecError, limits } from "./hec/core.js";
import { decode } from "./hec/decode.js";
import { isInt, isObject, KERNEL, parseBytes, type JValue } from "./json.js";
import { checkIds, checksummed, MAGIC6, MAX_PACK_OBJECTS, packHeader, type InspectedPack } from "./pack.js";
import { decompressChunks } from "./zstd.js";

const MAX_HEADER_BYTES = 16 * 1024 * 1024;
const KEYS = ["grammar", "hec", "hec_bytes", "plain_blocks", "shallow", "version"];

const fail = (message: string, code: string): never => {
  throw new TineError(message, code);
};

/** A refusal carrying the HEC reason code, worded as `Pack6Error`. */
export function hecRefusal(code: string, detail = ""): TineError {
  return new TineError(`TINEPACK6 decode refused (${code})${detail ? ": " + detail : ""}`, `pack.hec.${code}`);
}

function blocksOf(value: JValue | undefined): number[][] {
  const ok =
    Array.isArray(value) &&
    value.every((row) => Array.isArray(row) && row.length === 2 && row.every((n) => isInt(n) && n >= 0n));
  if (!ok) fail("invalid pack manifest", "pack.manifest-malformed");
  return (value as bigint[][]).map((row) => row.map(Number));
}

function sizesOf(raw: Uint8Array): number[] {
  let value: JValue = null;
  try {
    if (raw.length <= MAX_HEADER_BYTES) {
      const parsed = parseBytes(raw, KERNEL, "pack manifest");
      if (isObject(parsed) && parsed.size === 1 && parsed.has("objects") && bytesEqual(canonicalJson(parsed), raw)) {
        value = parsed.get("objects") as JValue;
      }
    }
  } catch {
    value = null;
  }
  if (!Array.isArray(value) || !value.every((n) => isInt(n) && n >= 0n)) fail("invalid pack manifest", "pack.manifest-malformed");
  return (value as bigint[]).map(Number);
}

function plainObjects(frames: [Uint8Array, number][], budget: number): Uint8Array[] {
  if (!frames.length) return [];
  let sizes: number[] = [];
  let inflated: Uint8Array[];
  try {
    // the size list (block 0) is checked before the body is inflated, as `_pack6._plain` does
    inflated = decompressChunks(frames, (first) => {
      sizes = sizesOf(first);
      if (sizes.length > MAX_PACK_OBJECTS) fail("pack exceeds maximum object count", "pack.too-many-objects");
      const total = sizes.reduce((sum, n) => sum + n, 0);
      if (total !== frames.slice(1).reduce((sum, [, raw]) => sum + raw, 0) || total > budget) {
        fail("pack body does not match its manifest", "pack.truncated-or-trailing");
      }
    });
  } catch (exc) {
    if (exc instanceof TineError && exc.code.startsWith("codec.")) {
      fail(`invalid compressed pack: ${exc.message}`, "pack.invalid-compression");
    }
    throw exc;
  }
  const body = Buffer.concat(inflated.slice(1));
  let cursor = 0;
  return sizes.map((size) => body.subarray(cursor, (cursor += size)));
}

function hecObjects(data: Uint8Array, budget: number): [string, Uint8Array][] {
  const l = limits({ maxOutputBytes: budget, maxObjects: MAX_PACK_OBJECTS, maxUnitBytes: Math.max(budget, 2 ** 20) });
  try {
    return decode(data, "ANY", l).objects.map((o) => [o.id, Buffer.concat([o.type.desc, Uint8Array.of(0x0a), o.body])]);
  } catch (exc) {
    if (exc instanceof HecError) throw hecRefusal(exc.code, exc.message);
    throw exc;
  }
}

/** `(pack id, objects, shallow)` of a `TINEPACK6`, under the CLI reader's budget. */
export function inspectV6(data: Uint8Array, maxBody: number): InspectedPack {
  const [payload, actual] = checksummed(data, MAGIC6);
  const [header, offset] = packHeader(payload, KEYS);
  if (header.get("grammar") !== "opentine-1" || header.get("hec") !== "HEC1") {
    fail("unsupported TINEPACK6 body (only HEC1, grammar opentine-1)", "pack.version-unsupported");
  }
  const hecBytes = header.get("hec_bytes");
  if (!isInt(hecBytes) || hecBytes < 0n) fail("invalid pack manifest", "pack.manifest-malformed");
  const shallow = header.get("shallow");
  if (!Array.isArray(shallow)) fail("invalid pack shallow list", "pack.shallow-invalid-oid");
  const blocks = blocksOf(header.get("plain_blocks"));
  if ((shallow as JValue[]).length > MAX_PACK_OBJECTS || blocks.length > MAX_PACK_OBJECTS + 1) {
    fail("pack exceeds maximum object count", "pack.too-many-objects");
  }
  const plainTotal = blocks.slice(1).reduce((sum, [, raw]) => sum + raw, 0);
  // the plain section is a TINEPACK5 stream: TINEPACK5's budget
  if (plainTotal > maxBody) throw hecRefusal("budget", "plain section exceeds the output budget");
  // block 0 lists at most MAX_PACK_OBJECTS sizes, each at most plainTotal: capped before it inflates
  if (blocks.length && blocks[0][1] > 14 + MAX_PACK_OBJECTS * (String(plainTotal).length + 1)) {
    fail("invalid pack manifest", "pack.manifest-malformed");
  }
  const end = offset + Number(hecBytes);
  if (end + blocks.reduce((sum, [frame]) => sum + frame, 0) !== payload.length) {
    fail("pack body does not match its manifest", "pack.truncated-or-trailing");
  }
  const objects = hecObjects(payload.subarray(offset, end), maxBody - plainTotal);
  const frames: [Uint8Array, number][] = [];
  let cursor = end;
  for (const [frame, raw] of blocks) {
    frames.push([payload.subarray(cursor, cursor + frame), raw]);
    cursor += frame;
  }
  for (const raw of plainObjects(frames, plainTotal)) {
    let oid: string;
    try {
      oid = oidOf(raw);
    } catch {
      return fail("invalid packed object", "pack.entry-oid-mismatch");
    }
    objects.push([oid, raw]);
  }
  if (objects.length > MAX_PACK_OBJECTS) fail("pack exceeds maximum object count", "pack.too-many-objects");
  for (const [oid, raw] of objects) {
    try {
      ObjectEnvelope.decode(raw, oid);
    } catch {
      fail("invalid packed object", "pack.entry-oid-mismatch");
    }
  }
  return { packId: `sha256:${actual.toString("hex")}`, objects: checkIds(objects, shallow as JValue), shallow: shallow as string[] };
}
