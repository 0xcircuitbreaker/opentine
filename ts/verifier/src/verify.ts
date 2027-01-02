/**
 * One file in, one report out: the `.tine` v4 / v5 check the CLI prints.
 */

import { readFileSync, statSync } from "node:fs";
import { isV4Artifact, parseArtifactJson, verifyV4 } from "./artifact.js";
import { MAX_TINE_ARTIFACT_BYTES, unwrap } from "./codec.js";
import { TineError } from "./errors.js";
import { isObject, type JObject } from "./json.js";
import { isV5Artifact, V5_KIND } from "./v5.js";
import { verifyArtifactV4, type SignatureResult, type VerifyKeys } from "./signature.js";

export const REPORT_SCHEMA = "opentine-verify-ts/1";

export interface Report {
  schema: string;
  path: string;
  /** `pass` only when the content is intact and no signature check failed; with a key, pins or `requireSignature` given, only when one passed. */
  verdict: "pass" | "fail";
  ok: boolean;
  format: string | null;
  root: string | null;
  /** `code` (0.53): the reason code of a refusal that names one, as the CLI and the conformance suite pin it. */
  integrity: { ok: boolean; reason: string; code?: string };
  signature: SignatureResult | null;
}

export function verifyBytes(raw: Uint8Array, path: string, keys: VerifyKeys = {}): Report {
  const report: Report = {
    schema: REPORT_SCHEMA,
    path,
    verdict: "fail",
    ok: false,
    format: null,
    root: null,
    integrity: { ok: false, reason: "" },
    signature: null,
  };
  let data;
  try {
    data = parseArtifactJson(unwrap(raw));
  } catch (exc) {
    if (!(exc instanceof TineError)) throw exc;
    report.integrity.reason = exc.message;
    if (exc.code) report.integrity.code = exc.code;
    return report;
  }
  const v5 = isV5Artifact(data);
  if (!v5 && !isV4Artifact(data)) {
    const version = isObject(data) ? data.get("format_version") : undefined;
    report.format = typeof version === "bigint" ? `tine/${version}` : null;
    report.integrity.reason =
      "only format v4 or v5 (tine-artifact/4, tine-artifact/5) is verified by this build; " +
      "upgrade the file with `tine migrate` or verify it with the Python reader";
    return report;
  }
  report.format = v5 ? V5_KIND : "tine-artifact/4";
  const integrity = verifyV4(data);
  report.root = integrity.root;
  report.integrity = { ok: integrity.ok, reason: integrity.reason };
  report.signature = verifyArtifactV4(data as JObject, keys);
  // A key or pin the caller gives must check a signature: an unsigned file does not pass under one.
  const keyed = keys.requireSignature || keys.publicKey != null || keys.hmacKey != null || (keys.pins?.size ?? 0) > 0;
  const { ok, state } = report.signature;
  const signatureFailed = state === "mismatch" || state === "error" || (keyed && !ok);
  report.ok = integrity.ok && !signatureFailed;
  report.verdict = report.ok ? "pass" : "fail";
  return report;
}

export function verifyFile(path: string, keys: VerifyKeys = {}): Report {
  const info = statSync(path);
  if (!info.isFile()) throw new TineError(".tine artifact must be a regular file");
  if (info.size > MAX_TINE_ARTIFACT_BYTES) throw new TineError(".tine artifact exceeds the 256 MiB size limit");
  return verifyBytes(readFileSync(path), path, keys);
}
