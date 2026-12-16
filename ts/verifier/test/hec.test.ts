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
import { decode } from "../src/hec/decode.js";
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
