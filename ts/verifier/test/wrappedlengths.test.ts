/**
 * The length in a `TINEZ1` header has one spelling (SPEC 2.3): the answers are those of
 * tests/data/wrapped_lengths.json (written by tests/test_wrapped_lengths.py).
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { unwrap } from "../src/codec.js";

const DATA = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "tests", "data");
const held = JSON.parse(readFileSync(join(DATA, "wrapped_lengths.json"), "utf8")) as {
  body: string;
  cases: { id: string; ok: boolean; data: string }[];
};

for (const row of held.cases) {
  test(`a wrapped body with a length of ${row.id} is ${row.ok ? "opened" : "refused"}`, () => {
    const data = Uint8Array.from(Buffer.from(row.data, "hex"));
    if (row.ok) assert.equal(Buffer.from(unwrap(data)).toString("utf8"), held.body);
    else assert.throws(() => unwrap(data), /length is/);
  });
}
