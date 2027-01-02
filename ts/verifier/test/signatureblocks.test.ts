/**
 * Runs with several signature blocks: the TS verdict, and the key it names, is the
 * reference's for every case of tests/data/signature_blocks.json (regenerated and
 * answered in Python by tests/test_signature_pins_fixture.py).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { KERNEL, parseText, type JObject, type JValue } from "../src/json.js";
import { keyLifecycleOf } from "../src/lifecycle.js";
import { verifyRecord } from "../src/recordcheck.js";
import { verifyArtifactV4 } from "../src/signature.js";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const text = readFileSync(join(ROOT, "tests", "data", "signature_blocks.json"), "utf8");
const exact = parseText(text, KERNEL) as JObject;

interface Case {
  id: string;
  signatures: string;
  keys: { hmac_key?: string; public_key?: string; trust_embedded?: boolean; pins?: string[] };
  expect: Record<string, unknown>;
}
const { cases } = JSON.parse(text) as { cases: Case[] };
const bytes = (hex?: string) => (hex === undefined ? null : Uint8Array.from(Buffer.from(hex, "hex")));

for (const entry of cases) {
  test(`signature blocks ${entry.id} matches the Python reference`, () => {
    const lists = exact.get("signatures") as JObject;
    const document = new Map<string, JValue>(exact.get("document") as JObject);
    document.set("signatures", lists.get(entry.signatures) as JValue);
    const { keys } = entry;
    const found = verifyArtifactV4(document, {
      hmacKey: bytes(keys.hmac_key),
      publicKey: bytes(keys.public_key),
      trustEmbedded: keys.trust_embedded,
      pins: keys.pins && new Set(keys.pins),
    });
    assert.deepEqual({ ...found, key_fingerprint: found.key_fingerprint ?? null }, entry.expect);
  });
}

test("a name that every JavaScript object has is no known algorithm or kind", () => {
  for (const name of ["constructor", "toString", "__proto__", "hasOwnProperty"]) {
    const document = new Map<string, JValue>(exact.get("document") as JObject);
    const good = ([...(exact.get("signatures") as JObject).values()] as JValue[][]).find((blocks) => blocks.length)![0] as JObject;
    const block = new Map(good).set("alg", name);
    block.delete("public_key");
    document.set("signatures", [block]);
    const found = verifyArtifactV4(document, { trustEmbedded: true });
    assert.equal(found.ok, false, name);
    assert.match(found.reason, /unsupported signature algorithm/, name);
    const pin = "a".repeat(64);
    assert.throws(() => keyLifecycleOf(parseText(`{"${pin}":{"${name}":"2026-01-01T00:00:00Z"}}`, KERNEL)), /unknown field/, name);
    const record = verifyRecord(new Map([["kind", name]]));
    assert.deepEqual([record.state, record.reason], ["unchecked", `no browser check for ${name}`]);
  }
});
