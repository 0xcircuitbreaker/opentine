/**
 * Key windows (`not_before`, `not_after`, `revoked_at`): a port of
 * `opentine._key_lifecycle`'s table check and `evaluate`, with its reasons and
 * wording. A table comes from a trust policy's `key_lifecycle`, here the one an
 * owner signed into a trust bundle. Nothing in this package gives a signature a
 * verified time, so a revoked key never passes, and a signer's own `signed_at`
 * can only make a signature fail.
 */

import { isObject, type JValue } from "./json.js";

/** One instant: microseconds since 1970, and its `YYYY-MM-DDTHH:MM:SSZ` spelling. */
interface Moment {
  at: bigint;
  stamp: string;
}

/** The times of one key, each as a `YYYY-MM-DDTHH:MM:SSZ` stamp. */
export interface KeyWindow {
  notBefore?: string;
  notAfter?: string;
  revokedAt?: string;
}

/** Key windows by fingerprint (`sha256:` + 64 lowercase hex). */
export type KeyLifecycle = ReadonlyMap<string, KeyWindow>;

const TIMES = { not_before: "notBefore", not_after: "notAfter", revoked_at: "revokedAt" } as const;
const EXTRA = new Set(["successor", "predecessor", "endorsement"]);
const NAMED_KEY = /^(?:sha256:)?([0-9a-f]{64})$/;
// What Python's `str.strip` takes away: `trim` also takes U+FEFF, and leaves U+001C to U+001F and U+0085.
const SPACE = String.raw`[\t-\r\x1c-\x20\x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]`;
const EDGES = new RegExp(`^${SPACE}+|${SPACE}+$`, "gu");
const DATE = String.raw`(?<year>\d{4})(?<d>-?)(?<month>\d{2})\k<d>(?<day>\d{2})`;
const CLOCK = String.raw`(?<hour>\d{2})(?:(?<t>:?)(?<minute>\d{2})(?:\k<t>(?<second>\d{2})(?:[.,](?<part>\d+))?)?)?`;
const ZONE = String.raw`(?:Z|(?<sign>[+-])(?<zh>\d{2})(?:(?<z>:?)(?<zm>\d{2})(?:\k<z>(?<zs>\d{2}))?)?)`;
const TIME = new RegExp(`^${DATE}.${CLOCK}${ZONE}$`, "su");

/** The instant *text* names, or null when it is not a time with a zone. */
export function momentOf(text: string): Moment | null {
  const found = TIME.exec(text)?.groups;
  if (!found) return null;
  const of = (name: string) => Number(found[name] ?? 0);
  const date = new Date(0);
  date.setUTCFullYear(of("year"), of("month") - 1, of("day"));
  const real = date.getUTCMonth() === of("month") - 1 && date.getUTCDate() === of("day");
  if (!real || of("year") < 1 || of("hour") > 23 || of("minute") > 59 || of("second") > 59) return null;
  if (of("zh") > 23 || of("zm") > 59 || of("zs") > 59) return null;
  const clock = (h: string, m: string, s: string) => of(h) * 3600 + of(m) * 60 + of(s);
  const zone = (found.sign === "-" ? -1 : 1) * clock("zh", "zm", "zs");
  const seconds = date.getTime() / 1000 + clock("hour", "minute", "second") - zone;
  const utc = new Date(seconds * 1000);
  if (utc.getUTCFullYear() < 1 || utc.getUTCFullYear() > 9999) return null;
  const micros = BigInt((found.part ?? "").slice(0, 6).padEnd(6, "0"));
  return { at: BigInt(seconds) * 1_000_000n + micros, stamp: utc.toISOString().replace(/\.\d+Z$/, "Z") };
}

/** The windows of a `key_lifecycle` table; throws an `Error` that names the flaw. */
export function keyLifecycleOf(table: JValue | undefined): Map<string, KeyWindow> {
  const out = new Map<string, KeyWindow>();
  if (table === undefined) return out;
  if (!isObject(table)) throw new Error("key lifecycle must be a table of fingerprints");
  for (const [name, entry] of table) {
    const hex = NAMED_KEY.exec(name.replace(EDGES, "").toLowerCase())?.[1];
    if (hex === undefined) throw new Error(`key lifecycle: ${JSON.stringify(name)} is not a key fingerprint`);
    const known = isObject(entry) && [...entry.keys()].every((key) => Object.hasOwn(TIMES, key) || EXTRA.has(key));
    if (!isObject(entry) || !known) throw new Error(`lifecycle of sha256:${hex} has an unknown field`);
    const window: KeyWindow = {};
    for (const [field, kept] of Object.entries(TIMES)) {
      const value = entry.get(field);
      if (value === undefined) continue;
      const when = typeof value === "string" ? momentOf(value) : null;
      if (!when) throw new Error(`sha256:${hex} ${field} is not an RFC 3339 time with a zone`);
      window[kept] = when.stamp;
    }
    out.set(`sha256:${hex}`, window);
  }
  return out;
}

/**
 * Why *window* refuses a signature that states *claimed* as its time, as
 * `lifecycle.<code>: <detail>`, or null when it does not.
 */
export function refusedBy(window: KeyWindow | undefined, claimed: string | null): string | null {
  if (window === undefined) return null;
  if (window.revokedAt !== undefined) {
    return (
      `lifecycle.revoked-unverified-time: key revoked at ${window.revokedAt}; ` +
      "no verified signing time shows it signed earlier"
    );
  }
  const when = claimed === null ? null : momentOf(claimed);
  if (!when) return null; // not a time: it shows nothing
  const basis = `claimed signing time (unverified) ${when.stamp}`;
  const { notAfter, notBefore } = window;
  if (notAfter !== undefined && when.at > (momentOf(notAfter) as Moment).at) {
    return `lifecycle.expired: ${basis} is after not_after ${notAfter}`;
  }
  if (notBefore !== undefined && when.at < (momentOf(notBefore) as Moment).at) {
    return `lifecycle.not-yet-valid: ${basis} is before not_before ${notBefore}`;
  }
  return null;
}
