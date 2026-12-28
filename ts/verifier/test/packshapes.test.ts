/**
 * Malformed TINEPACK3, 4 and 5 manifests (`tests/data/pack_shapes.json`,
 * answered alike by the Python reader), and objects with very many links.
 */

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";
import { TineError } from "../src/errors.js";
import { checkInstall, inspectPack } from "../src/pack.js";

const FILE = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "tests", "data", "pack_shapes.json");
const ROWS = JSON.parse(readFileSync(FILE, "utf8")) as { name: string; ok: boolean; pack: string }[];

for (const { name, ok, pack } of ROWS) {
  test(`pack manifest: ${name}`, () => {
    const read = () => inspectPack(Buffer.from(pack, "base64"));
    if (ok) assert.equal(read().objects.length, 1);
    else assert.throws(read, TineError);
  });
}

const sha256 = (data: string) => createHash("sha256").update(data).digest();

function packOf(kind: string, body: string): Uint8Array {
  const raw = `{"encoding":"json","schema":1,"type":"${kind}"}\n${body}`;
  const id = `${kind}:sha256:${sha256(`${kind}\0${1}\0${body}`).toString("hex")}`;
  const manifest = JSON.stringify({ objects: [{ data: Buffer.from(raw).toString("base64"), id }], shallow: [], version: 1 });
  return Buffer.concat([Buffer.from("TINEPACK3\0"), sha256(manifest), deflateSync(manifest)]);
}

test("an object may have more links than a call takes arguments", () => {
  const ids = Array.from({ length: 150_000 }, (_, i) => `event:sha256:${i.toString(16).padStart(64, "0")}`);
  const list = JSON.stringify(ids);
  for (const [kind, body] of [
    ["event", `{"causal_ids":${list},"kind":"k","parent_ids":[]}`],
    ["run", `{"events":${list},"roots":${list},"tips":[]}`],
    ["annotation", `{"evidence_ids":${list}}`],
  ]) {
    // the linked objects are absent: that, and nothing else, may be refused
    assert.throws(() => checkInstall(packOf(kind, body), new Set()), TineError, kind);
  }
});
