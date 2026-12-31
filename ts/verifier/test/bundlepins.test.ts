/**
 * `--trust-bundle` with a `tine bundle` file: the pins decide, as they do for a
 * `.tine` file (tests/data/pinned_bundles.json, written by tests/test_bundle_pins.py).
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, "..", "..", "..", "..");
const CLI = join(HERE, "..", "src", "cli.js");
const held = JSON.parse(readFileSync(join(ROOT, "tests", "data", "pinned_bundles.json"), "utf8")) as {
  owner_vkey: string;
  trust_bundle: string;
  bundles: Record<string, { data: string; ok: boolean; code: string | null }>;
};
const dir = mkdtempSync(join(tmpdir(), "opentine-pins-"));
const note = join(dir, "trust.note");
writeFileSync(note, Buffer.from(held.trust_bundle, "base64"));

for (const [name, row] of Object.entries(held.bundles)) {
  test(`the CLI applies a trust bundle's pins to the ${name} bundle`, () => {
    const file = join(dir, `${name}.bundle`);
    writeFileSync(file, Buffer.from(row.data, "base64"));
    const run = (...args: string[]) => spawnSync(process.execPath, [CLI, file, ...args], { encoding: "utf8" });
    const found = run("--trust-bundle", note, "--owner-vkey", held.owner_vkey);
    assert.equal(found.status, row.ok ? 0 : 1, found.stderr);
    const report = JSON.parse(found.stdout);
    assert.deepEqual([report.ok, report.code], [row.ok, row.code]);
    assert.equal(run().status, 0); // no pins: any signer that holds
    if (name === "pinned") {
      const keyed = run("--pubkey", "07".repeat(32)); // it checks a record this bundle lacks
      assert.deepEqual([keyed.status, JSON.parse(keyed.stdout).code], [1, "bundle.key-unused"]);
    }
  });
}
