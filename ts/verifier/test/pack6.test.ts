/**
 * TINEPACK6 frames: the TS verifier answers every vector of
 * `tests/vectors/tinepack6/frames.json` (written by the Python reader,
 * `scripts/gen_tinepack6_frame_vectors.py`) exactly as Python does: the same
 * pack id, objects and shallow list, or the same refusal: a HEC reason code as
 * `pack.hec.<code>`, or the message and this verifier's (frozen) code. A
 * message's detail from the zstd library is not compared (Python records
 * none). A bundle carrying a TINEPACK6 verifies.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundleBytes } from "../src/bundle.js";
import { TineError } from "../src/errors.js";
import { REASON_CODES } from "../src/hec/core.js";
import { inspectPack } from "../src/pack.js";

const FILE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "tests", "vectors", "tinepack6", "frames.json");
interface Expect {
  ok: boolean;
  pack_id?: string;
  objects?: [string, string][];
  shallow?: string[];
  message?: string;
  hec?: string | null;
}
const DOC = JSON.parse(readFileSync(FILE, "utf8")) as {
  bundle: { hex: string; pack: Expect };
  vectors: { name: string; pack_hex: string; expect: Expect }[];
};
const VECTORS = DOC.vectors;
/** Refusals whose wording predates TINEPACK6 and is shared with TINEPACK4/5 (`checkIds`). */
const WORDING: Record<string, string> = { "shallow-bad-oid": "invalid shallow object id: not-an-oid" };
/** This verifier's code for every refusal that carries no HEC reason code (verify codes are frozen). */
const CODES: Record<string, string> = {
  "truncated-frame": "pack.bad-magic",
  checksum: "pack.checksum-mismatch",
  grammar: "pack.version-unsupported",
  body: "pack.version-unsupported",
  "hec-bytes-negative": "pack.manifest-malformed",
  "hec-bytes-bool": "pack.manifest-malformed",
  "hec-bytes-long": "pack.truncated-or-trailing",
  "plain-blocks-shape": "pack.manifest-malformed",
  "shallow-not-list": "pack.shallow-invalid-oid",
  version: "pack.version-unsupported",
  "extra-key": "pack.manifest-key-set",
  "non-canonical-header": "pack.manifest-non-canonical",
  "plain-manifest-cap": "pack.manifest-malformed",
  "plain-corrupt": "pack.manifest-malformed",
  "plain-bad-object": "pack.entry-oid-mismatch",
  "plain-bad-envelope": "pack.entry-oid-mismatch",
  "plain-sizes": "pack.truncated-or-trailing",
  duplicate: "pack.duplicate-ids",
  "shallow-overlap": "pack.shallow-overlaps-objects",
  "shallow-unsorted": "pack.duplicate-ids",
  "shallow-bad-oid": "pack.shallow-invalid-oid",
  "plain-zstd-checksum": "pack.invalid-compression",
  "plain-sizes-before-body": "pack.truncated-or-trailing",
};

function answer(pack: Uint8Array): Expect & { code?: string } {
  try {
    const got = inspectPack(pack);
    const objects = got.objects.map(([oid, raw]) => [oid, createHash("sha256").update(raw).digest("hex")] as [string, string]);
    return { objects, ok: true, pack_id: got.packId, shallow: got.shallow };
  } catch (exc) {
    if (!(exc instanceof TineError)) throw exc;
    const hec = exc.code.startsWith("pack.hec.") ? exc.code.slice("pack.hec.".length) : null;
    // as the vectors record it: no zstd-library detail after "invalid compressed pack"
    const message = exc.code === "pack.invalid-compression" ? exc.message.split(": ")[0] : exc.message;
    return { code: exc.code, hec, message, ok: false };
  }
}

test("the frame vectors cover valid packs and every frame refusal", () => {
  assert.ok(VECTORS.filter((v) => v.expect.ok).length >= 5);
  assert.ok(VECTORS.filter((v) => v.expect.hec).length >= 8);
});

test("every TINEPACK6 frame vector reads as Python reads it", () => {
  const wrong: string[] = [];
  for (const vector of VECTORS) {
    const { code, ...got } = answer(Uint8Array.from(Buffer.from(vector.pack_hex, "hex")));
    const want = vector.expect;
    // a HEC refusal's detail is for people: the reason code is what must agree
    const expected = vector.name in WORDING ? { ...want, message: WORDING[vector.name] } : want;
    let same = want.hec ? got.hec === want.hec : JSON.stringify(got) === JSON.stringify(expected);
    if (!want.ok && !want.hec) same &&= code === CODES[vector.name];
    if (!same) wrong.push(`${vector.name}: ${JSON.stringify({ code, ...got }).slice(0, 300)} != ${JSON.stringify(want).slice(0, 300)}`);
  }
  assert.deepEqual(wrong, []);
});

test("every refusal without a HEC reason code has its verifier code listed", () => {
  const refused = VECTORS.filter((v) => !v.expect.ok && !v.expect.hec).map((v) => v.name);
  assert.deepEqual(refused.sort(), Object.keys(CODES).sort());
});

test("the frame vectors refuse with every HEC reason code a frame can reach", () => {
  // want-mismatch needs a want-set, and a frame is decoded with none (ANY)
  const codes = new Set(VECTORS.map((v) => v.expect.hec).filter(Boolean));
  const reachable = REASON_CODES.filter((code) => code !== "want-mismatch");
  assert.deepEqual(reachable.filter((code) => !codes.has(code)), []);
});

test("a bundle carrying a TINEPACK6 verifies with Python's objects", async () => {
  const report = await verifyBundleBytes(Uint8Array.from(Buffer.from(DOC.bundle.hex, "hex")));
  assert.equal(report.ok, true, String(report.reason));
  assert.equal(report.pack, DOC.bundle.pack.pack_id);
  assert.equal(report.objects, DOC.bundle.pack.objects?.length);
});

test("a TINEPACK6 is no longer refused as an unknown format", () => {
  const valid = VECTORS.filter((v) => v.expect.ok);
  for (const vector of valid) {
    assert.equal(answer(Uint8Array.from(Buffer.from(vector.pack_hex, "hex"))).pack_id, vector.expect.pack_id, vector.name);
  }
});
