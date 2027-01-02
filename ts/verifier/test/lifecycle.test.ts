/**
 * The key windows of a trust bundle: the TS verdict is the Python reference's for every
 * case of tests/data/key_windows.json (written by tests/test_key_windows_fixture.py).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { KERNEL, parseText, type JObject, type JValue } from "../src/json.js";
import { keyLifecycleOf, momentOf } from "../src/lifecycle.js";
import { verifyArtifactV4 } from "../src/signature.js";
import { openTrustBundle } from "../src/trustbundle.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DATA = resolve(HERE, "..", "..", "..", "..", "tests", "data");
const CLI = join(HERE, "..", "src", "cli.js");
const text = readFileSync(join(DATA, "key_windows.json"), "utf8");
const exact = parseText(text, KERNEL) as JObject;
const held = JSON.parse(text) as {
  owner_vkey: string;
  trust_bundles: Record<string, string>;
  document: object;
  blocks: Record<string, object>;
  cases: { id: string; blocks: string[]; trust: string; expect: [boolean, string, string] }[];
  files: { file: string; trust: string; code: string | null }[];
  shapes: Record<string, { note: string; opens: boolean }>;
  times: Record<string, string | null>;
};
const files = (JSON.parse(readFileSync(join(DATA, "pinned_bundles.json"), "utf8")) as { bundles: Record<string, { data: string }> }).bundles;
const trust = (name: string) => openTrustBundle(Buffer.from(held.trust_bundles[name], "base64"), held.owner_vkey);
const dir = mkdtempSync(join(tmpdir(), "opentine-windows-"));

/** The command line's exit code and report for *data* under the *name* bundle. */
function run(data: string | Uint8Array, name: string) {
  const [file, note] = [join(dir, "file"), join(dir, "trust.note")];
  writeFileSync(file, data);
  writeFileSync(note, Buffer.from(held.trust_bundles[name], "base64"));
  const argv = [CLI, file, "--trust-bundle", note, "--owner-vkey", held.owner_vkey];
  const done = spawnSync(process.execPath, argv, { encoding: "utf8" });
  return { status: done.status, report: JSON.parse(done.stdout) };
}

for (const row of held.cases) {
  test(`key window ${row.id} matches the Python reference`, () => {
    const document = new Map<string, JValue>(exact.get("document") as JObject);
    const blocks = exact.get("blocks") as JObject;
    document.set("signatures", row.blocks.map((name) => blocks.get(name) as JValue));
    const { pins, lifecycle } = trust(row.trust);
    const found = verifyArtifactV4(document, { trustEmbedded: true, pins, lifecycle });
    assert.deepEqual([found.ok, found.state, found.reason], row.expect);
  });
}

test("the command line applies a bundle's key windows to a .tine file", () => {
  for (const [name, status] of [["open", 0], ["revoked", 1]] as const) {
    const found = run(JSON.stringify({ ...held.document, signatures: [held.blocks.inside] }), name);
    assert.deepEqual([found.status, found.report.ok], [status, status === 0]);
  }
});

for (const row of held.files) {
  test(`the command line applies the ${row.trust} key windows to the ${row.file} bundle`, () => {
    const found = run(Buffer.from(files[row.file].data, "base64"), row.trust);
    assert.deepEqual([found.status, found.report.code], [row.code === null ? 0 : 1, row.code]);
  });
}

for (const [name, row] of Object.entries(held.shapes)) {
  test(`a trust bundle with ${name} ${row.opens ? "opens" : "is refused"}, as in Python`, () => {
    const open = () => openTrustBundle(Buffer.from(row.note, "base64"), held.owner_vkey);
    if (row.opens) open();
    else assert.throws(open, (exc: unknown) => (exc as { code?: string }).code === "trust-bundle.invalid");
  });
}

test("times read as the Python reference reads them", () => {
  for (const [spelling, want] of Object.entries(held.times)) {
    const found = momentOf(spelling);
    assert.equal(found && `${found.stamp} ${((found.at % 1_000_000n) + 1_000_000n) % 1_000_000n}`, want, spelling);
  }
});

test("a key window table that Python refuses is refused", () => {
  const pin = "a".repeat(64);
  const bad = ["[]", `{"abc":{}}`, `{"${pin}":[]}`, `{"${pin}":{"revoked":"2026-01-01T00:00:00Z"}}`, `{"${pin}":{"revoked_at":1}}`, `{"${pin}":{"revoked_at":"2026-01-01"}}`];
  for (const table of bad) assert.throws(() => keyLifecycleOf(parseText(table, KERNEL)), table);
});
