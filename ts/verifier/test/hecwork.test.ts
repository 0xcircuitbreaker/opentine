/**
 * What an HEC1 decode may cost, as the Python reader bounds it: every case of
 * `tests/data/hec_work.json` has the same answer in both.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { HecError, limits } from "../src/hec/core.js";
import { decode } from "../src/hec/decode.js";

const FILE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "tests", "data", "hec_work.json");
const CASES = JSON.parse(readFileSync(FILE, "utf8")) as { name: string; pack: string; code?: string; ids?: string }[];

for (const { name, pack, ...expect } of CASES) {
  test(`HEC1 work: ${name}`, () => {
    let got: object;
    try {
      const h = createHash("sha256");
      for (const o of decode(Buffer.from(pack, "base64"), "ANY", limits({ maxOutputBytes: 2 ** 27 })).objects) h.update(o.id, "latin1");
      got = { ids: h.digest("hex") };
    } catch (exc) {
      if (!(exc instanceof HecError)) throw exc;
      got = { code: exc.code };
    }
    assert.deepEqual(got, expect);
  });
}
