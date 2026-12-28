/**
 * The TS HEC1 decoder answers every shipped `opentine-1` vector
 * (`tests/vectors/tinepack6/manifest.json`, written by the Python reference)
 * exactly as Python does: the same reason code for every refusal, the same
 * decoded output (ids recomputed, descriptors, bodies) for every acceptance.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HecError, limits, REASON_CODES, uv, type Limits } from "../src/hec/core.js";
import { canonicalBytesV2, canonicalPiecesV2, PIECE_UNITS } from "../src/canon2.js";
import { BackendError, decompress, ZSTD } from "../src/hec/backend.js";
import { decode } from "../src/hec/decode.js";
import { hashV2 } from "../src/hec/strictjson.js";
import type { JValue } from "../src/json.js";
import type { Want } from "../src/hec/head.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "tests", "vectors", "tinepack6");
interface Vector {
  name: string;
  pack: string;
  limits: string;
  want: { ids: string; kind: "exact" | "closure" };
  expect: { ok: boolean; code?: string; sha256?: string };
}
const MANIFEST = JSON.parse(readFileSync(join(ROOT, "manifest.json"), "utf8")) as {
  limits: Record<string, Record<string, number>>;
  wants: Record<string, { ascii?: string[]; hex?: string[] }>;
  reject_codes: string[];
  vectors: Vector[];
};

const camel = (key: string) => key.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());

function limitsOf(name: string): Limits {
  const values = Object.entries(MANIFEST.limits[name]).filter(([key]) => key !== "max_depth");
  const out = limits({ maxOutputBytes: MANIFEST.limits[name].max_output_bytes });
  for (const [key, value] of values) {
    assert.ok(camel(key) in out, key);
    (out as unknown as Record<string, number>)[camel(key)] = value;
  }
  return out;
}

function wantOf(spec: Vector["want"]): Want {
  const table = MANIFEST.wants[spec.ids];
  const ids = new Set(table.ascii ?? (table.hex ?? []).map((h) => Buffer.from(h, "hex").toString("latin1")));
  return spec.kind === "closure" ? { roots: ids } : { exact: ids };
}

export function run(vector: Vector): Vector["expect"] {
  const pack = readFileSync(join(ROOT, vector.pack));
  let decoded;
  try {
    decoded = decode(pack, wantOf(vector.want), limitsOf(vector.limits));
  } catch (exc) {
    if (exc instanceof HecError) return { code: exc.code, ok: false };
    throw exc;
  }
  const h = createHash("sha256");
  const put = (b: Uint8Array) => h.update(uv(b.length)).update(b);
  for (const o of decoded.objects) [Buffer.from(o.id, "latin1"), o.type.desc, o.body].forEach(put);
  put(decoded.aux);
  return { ok: true, sha256: h.digest("hex") };
}

test("the reason codes are the published list", () => {
  assert.ok(MANIFEST.reject_codes.every((code) => (REASON_CODES as readonly string[]).includes(code)));
});

test("every HEC1 vector decodes to its expected answer", () => {
  const wrong: string[] = [];
  for (const vector of MANIFEST.vectors) {
    const got = run(vector);
    if (JSON.stringify(got) !== JSON.stringify(vector.expect)) {
      wrong.push(`${vector.name}: ${JSON.stringify(got)} != ${JSON.stringify(vector.expect)}`);
    }
  }
  assert.deepEqual(wrong, []);
});

/**
 * A HEC zstd stream (fuzzed) whose literals are four Huffman streams that do
 * not each end exactly where they must (RFC 8878 3.1.1.3.1.6). libzstd's fast
 * Huffman loop does not check stream ends, so the Python reader accepts it on
 * CPUs where that loop runs and refuses it where it does not; this reader
 * always refuses it, with the same reason code as any broken stream (SPEC
 * "TINEPACK6": a reader may refuse a frame that breaks the format even where
 * libzstd decodes it; it never accepts one libzstd refuses).
 */
const LOOSE_HUFFMAN = "60dc048516007a56d00a2d60b2db016d5d8d3384ead12e8212f41eec32f62c11092e5385c885f6889a6b946590d5b2dd4e68ac044e3a4633a700a3009800f90e6bd7073d18d7472d88e311b63f2ab357e1bc09fe6315fa1b6dbad69b25d2b8e87ea3ad71d9d8532e58f1013d8acffe1c1c35ee940173ca5c101b3e9fc0ff8eaad7b7553cf7b3bdbfd99334b121a7fbfe2ff7888d3e3ee22b5a1650fbdbf910b2efd8fc7b88380a969f1a774e3b596f32a1aae1fb6c2f5e35f97de22763d5f231687171eccfb77bcc4be785ff0120fdcf73cc3b0bf93679698e4b4bdd994652287f6a862f146f5647c2713954fb84501eadecf5189245e442dded3fa65a37967d0180fa4f08e0a98432f5de17e4fb0c075bc4b6686e60b78709ee60d2922f08bea2f43f92259dcc8b2db6c369627c438730abbddc76e8d7379353af8c5b1fd57fb101fd7bf6fbc59d4e653125c2fba8a71fd2567ada27977db5362fe4b54d5dbc19fd7c33baef9f83df57f48ee7e1ffc220e64cff4ed7386f676c19d0a4deed1a679ee225be01a501e7bdcbbf89fdb77e8adfcaecbfa56bde1af0651c73f37f98a6770173617309a50beecf280757da7406d83c0a387633c26ac0fb0bac342388acf3b94d36daf5fc5d0a7aa7ab7cd83492843312ccbb8bcaf5b6cfa5d6db5983f2638f16e16c657f4b06727fefc38d2996ede68df4dc3f7d44148ef49d708cf0abc09c75085f49ca7c7694229e19bceae35a9aaec264ffb5ebbe9dd4ff97f5014a6ebc6dd8efe84eb874de8ff77d33d9dce4765d010555dffcb69f8a664b074b851bd9ab7d95536ad2a66eb4eed08b8d1cc57ec240ff8893e06917e1b55b86dbf559c038c80f33de049e09d77f0d4ad0b704e71544f98345f17fe13e7be0c5d403e21dc7725543b0bfc5ff24bedd4f40fe10fff41972c27b3cd37d94a9c32396d047c8441afe8740dbfbb5d7f81ff6b91f2472515f47996a7e955ff72c030b10009a616393bcaebad9f3f3d6b1bbeca5c68c1fc96002";

test("a zstd stream whose Huffman streams do not end exactly is backend", () => {
  const frame = Uint8Array.from(Buffer.from(LOOSE_HUFFMAN, "hex"));
  assert.throws(() => decompress(ZSTD, frame, 1500, 27), BackendError);
});

test("the v2 hash is taken in pieces, charged as it goes, and equals the whole form's", () => {
  const big = "\u{1F600}".repeat(400_000) + "x\u2028";
  const value: JValue = new Map<string, JValue>([["b", [big, 1.5, 10n ** 30n, null]], ["a", big]]);
  const meter = { work: 0, mem: 0, budget: Infinity, tokens: 0, tokenCap: Infinity, forms: 0 };
  const whole = canonicalBytesV2(value);
  assert.equal(hashV2(value, meter), createHash("sha256").update(whole).digest("hex"));
  assert.equal(meter.work, whole.length);
  let longest = 0;
  canonicalPiecesV2(value, (piece) => (longest = Math.max(longest, piece.length)));
  assert.ok(longest <= 6 * PIECE_UNITS && longest < whole.length / 10, String(longest));
  assert.throws(() => hashV2(value, { ...meter, work: 0, budget: whole.length - 1 }), (exc) => exc instanceof HecError && exc.code === "limit");
});

