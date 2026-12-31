// The TypeScript reader's answer to every pack of a file, one JSON string a line.
// node verdicts.mjs DIST PACKS MAX_BODY   (each pack is preceded by its 32-bit length)
import { createHash } from "node:crypto";
import { readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [, , dist, file, maxBody] = process.argv;
const load = (name) => import(pathToFileURL(join(dist, "src", name)).href);
const { inspectPack } = await load("pack.js");
const { TineError } = await load("errors.js");

const data = readFileSync(file);
const lines = [];
for (let at = 0; at < data.length; ) {
  const size = data.readUInt32BE(at);
  const pack = new Uint8Array(data.subarray(at + 4, at + 4 + size));
  at += 4 + size;
  let answer;
  try {
    const { packId, objects, shallow } = inspectPack(pack, Number(maxBody));
    const hash = createHash("sha256");
    for (const [oid, raw] of objects) hash.update(`${oid}\0`).update(raw);
    answer = ["ok", packId, hash.digest("hex"), ...shallow].join(" ");
  } catch (exc) {
    const code = exc instanceof TineError ? exc.code : "";
    const reason = /^pack\.hec\.(.+)$/.exec(code)?.[1] ?? (code === "pack.invalid-compression" ? "compression" : "");
    answer = exc instanceof TineError ? `refused ${reason}` : `crash ${exc}`;
  }
  lines.push(JSON.stringify(answer.trim()));
}
writeSync(1, lines.join("\n") + "\n");
