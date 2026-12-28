/**
 * The `opentine-1` HEC grammar (a port of `opentine._hec.opentine1`): an
 * object is `header NL body` and the header line is the type descriptor.
 * Field 0 is a relative link rendered as the full typed oid, field 1 the
 * self-derived `legacy_step_id`, field 2 32 opaque bytes rendered as hex.
 */

import { createHash } from "node:crypto";
import { codePointCompare, isObject, truthy, type JObject, type JValue } from "../json.js";
import { HecError } from "./core.js";
import { feedForm, readForm, SPLIT_KEYS, type Form } from "./forms.js";
import { load, V2Hash, type Meter } from "./strictjson.js";

export const NAME = "opentine-1";
export const F_OID = 0;
export const F_LEGACY = 1;
export const F_HEX = 2;
export const N_FIELDS = 3;
const SCHEMA_MAX = 9_007_199_254_740_991n;
const HEADER = /^\{"encoding":"(json|raw)","schema":(0|[1-9][0-9]{0,15}),"type":"([a-z_]{1,32})"\}$/;
const OBJECT_TYPES = new Set(["blob", "event", "run", "attestation", "annotation"]);
const latin1 = (b: Uint8Array) => Buffer.from(b).toString("latin1");

export interface Type {
  desc: Uint8Array;
  name: string;
  /** `name NUL schema NUL`, the prefix the id hashes. */
  extra: Uint8Array;
}

export interface Obj {
  index: number;
  type: Type;
  id: string;
  body: Uint8Array;
  legacy?: string;
  form?: Form;
}

/** What a derivation may use: earlier objects by id, the work meter. */
export interface Ctx extends Meter {
  byId: Map<string, Obj>;
}

/** A strict parser of one type descriptor; anything else is `grammar`. */
export function typeInfo(desc: Uint8Array): Type {
  const m = HEADER.exec(latin1(desc));
  if (m === null) throw new HecError("grammar", "header is not the canonical OpenTine header");
  const [, encoding, schema, name] = m;
  // the id covers type and schema only: every other header byte must follow from them
  if (!OBJECT_TYPES.has(name) || schema === "0" || BigInt(schema) > SCHEMA_MAX || (encoding === "raw") !== (name === "blob")) {
    throw new HecError("grammar", "header not reachable from (type, schema)");
  }
  return { desc, name, extra: Buffer.from(`${name}\0${schema}\0`, "latin1") };
}

export function objectId(t: Type, body: Uint8Array): string {
  return `${t.name}:sha256:${createHash("sha256").update(t.extra).update(body).digest("hex")}`;
}

const fail = (message: string): never => {
  throw new HecError("derive", message);
};

function lookup(ctx: Ctx, value: JValue | undefined, what: string): Obj {
  const o = typeof value === "string" ? ctx.byId.get(value) : undefined;
  return o ?? fail(`${what} is not an earlier object`);
}

/** The legacy_step_id an earlier event carries (an input, not a proof). */
function legacyOf(o: Obj, ctx: Ctx): string {
  if (o.legacy === undefined) {
    const v = load(o.body, ctx).get("legacy_step_id");
    if (typeof v !== "string") fail("parent has no legacy_step_id");
    o.legacy = v as string;
  }
  return o.legacy;
}

function blob(ev: JObject, key: string, ctx: Ctx, seen: Map<Obj, Form>): Form {
  const o = lookup(ctx, ev.get(key), key);
  const form = seen.get(o) ?? readForm(o, ctx); // input and output name one blob: read it once
  seen.set(o, form);
  return form;
}

/** Python iteration of `ev["parent_ids"]`: a list, a dict's keys or a string's characters. */
function iterate(value: JValue | undefined): JValue[] {
  if (value === undefined) return fail("parent_ids missing");
  if (Array.isArray(value)) return value;
  if (isObject(value)) return [...value.keys()];
  if (typeof value === "string") return Array.from(value);
  return fail("parent_ids is not iterable");
}

function inputParts(ev: JObject, inputs: Form, ctx: Ctx): Map<string, Form> {
  const out = new Map<string, Form>();
  const parts = ev.get("input_parts");
  if (parts === undefined || parts === null) return out;
  if (!isObject(parts) || !parts.size) fail("bad input_parts"); // 0.38+ prompt parts (SPEC 1.5.2)
  for (const k of [...(parts as JObject).keys()].sort(codePointCompare)) {
    const value = (parts as JObject).get(k);
    if (!SPLIT_KEYS.includes(k) || typeof value !== "string" || !value) fail("unknown input part");
    const o = ctx.byId.get(value as string) ?? fail("input part is not an earlier object");
    const part = readForm(o, ctx);
    if (part.only !== k || inputs.has.has(k)) fail("bad input part");
    out.set(k, part);
  }
  return out;
}

/** sha256 over the v2 canonical step payload, as OpenTine 0.5x computed it. */
export function legacyStepId(body: Uint8Array, ctx: Ctx): string {
  ctx.mem = 0; // parsed-tree bytes of this derivation
  const ev = load(body, ctx);
  try {
    const parents = iterate(ev.get("parent_ids")).map((p) => legacyOf(lookup(ctx, p, "parent"), ctx));
    const seen = new Map<Obj, Form>();
    const inputs = blob(ev, "input_blob", ctx, seen);
    const parts = inputParts(ev, inputs, ctx);
    if (!ev.has("kind")) fail("kind missing");
    const outputs = blob(ev, "output_blob", ctx, seen);
    const error = ev.get("error");
    const tool = ev.get("tool");
    const h = new V2Hash(ctx);
    h.text('{"error":');
    h.value(truthy(error) ? (error as JValue) : new Map());
    h.text(',"inputs":');
    feedForm(inputs, parts, h);
    h.text(',"kind":');
    h.value(ev.get("kind") as JValue);
    h.text(',"model_info":');
    h.value(ev.has("model") ? (ev.get("model") as JValue) : "");
    h.text(',"outputs":');
    feedForm(outputs, new Map(), h);
    h.text(',"parent_ids":');
    h.value(parents);
    h.text(',"tool_info":');
    h.value(truthy(tool) ? (tool as JValue) : new Map());
    h.text("}");
    return h.digest();
  } catch (exc) {
    if (exc instanceof HecError) throw exc;
    throw new HecError("derive", `legacy_step_id: ${(exc as Error).message}`);
  }
}
