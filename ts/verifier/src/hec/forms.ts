/**
 * The v2 form of a JSON body a derivation reads, made once per decode (a port
 * of `opentine._hec._forms`). A form that is byte for byte the body costs no
 * memory; another is kept if it is at most `FORM_MAX` bytes and fits in
 * `FORMS_MAX` with those kept before it. One that is not kept is parsed, and
 * its tokens charged, every time it is read.
 */

import { canonicalPiecesV2 } from "../canon2.js";
import { codePointCompare, type JObject, type JValue } from "../json.js";
import { FORM_MAX, FORMS_MAX } from "./core.js";
import type { Obj } from "./opentine1.js";
import { charge, hold, load, type Meter, type V2Hash } from "./strictjson.js";

/** The prompt parts a step may name, in code point order. */
export const SPLIT_KEYS = ["instructions", "system", "tools"];

export interface Form {
  /** Structural tokens of the body, plus one: what a read of it costs. */
  tokens: number;
  has: Set<string>;
  only: string | undefined;
  /** Where a member of each `SPLIT_KEYS` name goes in `text`. */
  at: Map<string, number>;
  /** The v2 form, or null when it was not kept and `tree` is used. */
  text: Uint8Array | null;
  tree: JObject | null;
}

function make(tree: JObject, tokens: number, body: Uint8Array, room: number): [Form, number] {
  const at = new Map<string, number>();
  const has = new Set(SPLIT_KEYS.filter((k) => tree.has(k)));
  const only = tree.size === 1 ? (tree.keys().next().value as string) : undefined;
  let pieces: string[] | null = [];
  let size = 0;
  let same = true;
  const put = (piece: string): void => {
    if (same && size + piece.length <= body.length) {
      for (let i = 0; i < piece.length; i++) {
        if (body[size + i] !== piece.charCodeAt(i)) {
          same = false;
          break;
        }
      }
    } else same = false;
    size += piece.length;
    if (size > room) pieces = null;
    else pieces?.push(piece);
  };
  put("{");
  const todo = [...SPLIT_KEYS];
  [...tree.keys()].sort(codePointCompare).forEach((key, i) => {
    if (i) put(",");
    while (todo.length && codePointCompare(todo[0], key) <= 0) at.set(todo.shift() as string, size);
    canonicalPiecesV2(key, put);
    put(":");
    canonicalPiecesV2(tree.get(key) as JValue, put);
  });
  for (const key of todo) at.set(key, size);
  put("}");
  if (same && size === body.length) return [{ tokens, has, only, at, text: body, tree: null }, 0];
  if (pieces === null) return [{ tokens, has, only, at, text: null, tree }, 0];
  const text = Buffer.from((pieces as string[]).join(""), "latin1");
  return [{ tokens, has, only, at, text, tree: null }, size];
}

/** The form of blob *o*, charged as if its body were read and parsed again. */
export function readForm(o: Obj, ctx: Meter): Form {
  if (o.form !== undefined) {
    charge(ctx, o.body.length);
    hold(ctx, o.form.tokens);
    return o.form;
  }
  const before = ctx.tokens;
  const tree = load(o.body, ctx, true);
  const [form, size] = make(tree, ctx.tokens - before, o.body, Math.min(FORM_MAX, FORMS_MAX - ctx.forms));
  ctx.forms += size;
  if (form.text !== null) o.form = form;
  return form;
}

function treeMember(tree: JObject, key: string, h: V2Hash): void {
  h.value(key);
  h.text(":");
  h.value(tree.get(key) as JValue);
}

function member(form: Form, key: string, h: V2Hash): void {
  if (form.text !== null) h.raw(form.text.subarray(1, form.text.length - 1));
  else treeMember(form.tree as JObject, key, h);
}

/** Hash *form* with the members of *parts* merged in, in v2 key order. */
export function feedForm(form: Form, parts: Map<string, Form>, h: V2Hash): void {
  const names = [...parts.keys()].sort(codePointCompare);
  if (form.text === null) {
    const tree = form.tree as JObject;
    h.text("{");
    [...tree.keys(), ...names].sort(codePointCompare).forEach((key, i) => {
      if (i) h.text(",");
      const part = parts.get(key);
      if (part) member(part, key, h);
      else treeMember(tree, key, h);
    });
    h.text("}");
    return;
  }
  const end = form.text.length - 1;
  let done = 0;
  names.forEach((key, i) => {
    const at = form.at.get(key) as number;
    if (at > done) {
      h.raw((form.text as Uint8Array).subarray(done, at));
      done = at;
    }
    if (at === end && (end > 1 || i > 0)) h.text(",");
    member(parts.get(key) as Form, key, h);
    if (at < end) h.text(",");
  });
  h.raw(form.text.subarray(done));
}
