/**
 * `--trust-embedded` asks for a signature, as `tine verify --trust-embedded-key` does: the
 * answers are those of tests/data/embedded_signatures.json (written by
 * tests/test_embedded_signature_required.py), and a bundle file needs every named run signed.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { verifyBundleBytes } from "../src/bundle.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DATA = resolve(HERE, "..", "..", "..", "..", "tests", "data");
const CLI = join(HERE, "..", "src", "cli.js");
const read = (name: string) => JSON.parse(readFileSync(join(DATA, name), "utf8"));
const dir = mkdtempSync(join(tmpdir(), "opentine-embedded-"));

function run(data: string | Uint8Array, ...flags: string[]) {
  const file = join(dir, "file");
  writeFileSync(file, data);
  return spawnSync(process.execPath, [CLI, file, ...flags], { encoding: "utf8" });
}

const held = read("embedded_signatures.json") as {
  cases: { id: string; document: object; plain: number; trust_embedded: number }[];
};
for (const row of held.cases) {
  test(`the command line answers as tine verify for: ${row.id}`, () => {
    const text = JSON.stringify(row.document);
    assert.equal(run(text).status, row.plain);
    assert.equal(run(text, "--trust-embedded").status, row.trust_embedded);
  });
}

const bundles = read("pinned_bundles.json").bundles as Record<string, { data: string }>;
const codes: Record<string, string | null> = {
  pinned: null,
  other: null,
  both: null,
  unsigned: "bundle.unsigned",
  mixed: null,
  "copy-pinned": null,
  "copy-other": null,
};
for (const [name, code] of Object.entries(codes)) {
  test(`--trust-embedded on the ${name} bundle file: ${code ?? "pass"}`, () => {
    const done = run(Buffer.from(bundles[name].data, "base64"), "--trust-embedded");
    assert.deepEqual([done.status, JSON.parse(done.stdout).code], [code ? 1 : 0, code]);
  });
}

test("a library caller that only trusts embedded keys still sees an unsigned bundle pass", async () => {
  const report = await verifyBundleBytes(Uint8Array.from(Buffer.from(bundles.unsigned.data, "base64")));
  assert.deepEqual([report.ok, report.code], [true, null]);
});
