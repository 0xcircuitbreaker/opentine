/**
 * XXH64 (seed 0), the hash a zstd frame's optional content checksum holds
 * the low 32 bits of (RFC 8878 section 3.1.1). 64-bit lanes are kept as two
 * unsigned 32-bit halves so large frames hash without BigInt.
 */

const P1H = 0x9e3779b1, P1L = 0x85ebca87; // prettier-ignore
const P2H = 0xc2b2ae3d, P2L = 0x27d4eb4f; // prettier-ignore
const P3H = 0x165667b1, P3L = 0x9e3779f9; // prettier-ignore
const P4H = 0x85ebca77, P4L = 0xc2b2ae63; // prettier-ignore
const P5H = 0x27d4eb2f, P5L = 0x165667c5; // prettier-ignore

/** High 32 bits of the unsigned product a * b. */
function mulHi(a: number, b: number): number {
  const a0 = a & 0xffff, a1 = a >>> 16, b0 = b & 0xffff, b1 = b >>> 16; // prettier-ignore
  const m1 = a1 * b0;
  const m2 = a0 * b1;
  const mid = ((a0 * b0) >>> 16) + (m1 & 0xffff) + (m2 & 0xffff);
  return (a1 * b1 + (m1 >>> 16) + (m2 >>> 16) + (mid >>> 16)) >>> 0;
}

/** One 64-bit register: every operation updates `h` and `l` in place. */
class U64 {
  constructor(
    public h = 0,
    public l = 0,
  ) {}
  set(h: number, l: number): this {
    this.h = h >>> 0;
    this.l = l >>> 0;
    return this;
  }
  add(h: number, l: number): this {
    const low = this.l + (l >>> 0);
    this.h = (this.h + h + (low > 0xffffffff ? 1 : 0)) >>> 0;
    this.l = low >>> 0;
    return this;
  }
  mul(h: number, l: number): this {
    const hi = mulHi(this.l, l >>> 0) + Math.imul(this.h, l) + Math.imul(this.l, h);
    this.l = Math.imul(this.l, l) >>> 0;
    this.h = hi >>> 0;
    return this;
  }
  rotl(r: number): this {
    const { h, l } = this;
    this.h = ((h << r) | (l >>> (32 - r))) >>> 0;
    this.l = ((l << r) | (h >>> (32 - r))) >>> 0;
    return this;
  }
  xor(h: number, l: number): this {
    this.h = (this.h ^ h) >>> 0;
    this.l = (this.l ^ l) >>> 0;
    return this;
  }
  /** this ^= this >>> s, for 0 < s < 64. */
  xorShr(s: number): this {
    if (s >= 32) return this.xor(0, this.h >>> (s - 32));
    return this.xor(this.h >>> s, (this.l >>> s) | (this.h << (32 - s)));
  }
}

const u32 = (d: Uint8Array, p: number) => (d[p] | (d[p + 1] << 8) | (d[p + 2] << 16) | (d[p + 3] << 24)) >>> 0;

/** acc = rotl(acc + input * P2, 31) * P1, with *input* the 8 bytes at *p*. */
function round(acc: U64, t: U64, d: Uint8Array, p: number): void {
  t.set(u32(d, p + 4), u32(d, p)).mul(P2H, P2L);
  acc.add(t.h, t.l).rotl(31).mul(P1H, P1L);
}

/** XXH64 of *data* with seed 0, as [high 32 bits, low 32 bits]. */
export function xxh64(data: Uint8Array): [number, number] {
  const n = data.length;
  const t = new U64();
  const h = new U64();
  let p = 0;
  if (n >= 32) {
    const v1 = new U64(P1H, P1L).add(P2H, P2L);
    const v2 = new U64(P2H, P2L);
    const v3 = new U64();
    const v4 = new U64().set(~P1H, ~P1L).add(0, 1); // -P1
    for (; p + 32 <= n; p += 32) {
      round(v1, t, data, p);
      round(v2, t, data, p + 8);
      round(v3, t, data, p + 16);
      round(v4, t, data, p + 24);
    }
    h.set(v1.h, v1.l).rotl(1);
    t.set(v2.h, v2.l).rotl(7);
    h.add(t.h, t.l);
    t.set(v3.h, v3.l).rotl(12);
    h.add(t.h, t.l);
    t.set(v4.h, v4.l).rotl(18);
    h.add(t.h, t.l);
    for (const v of [v1, v2, v3, v4]) {
      // h = (h ^ round(0, v)) * P1 + P4
      t.set(v.h, v.l).mul(P2H, P2L).rotl(31).mul(P1H, P1L);
      h.xor(t.h, t.l).mul(P1H, P1L).add(P4H, P4L);
    }
  } else {
    h.set(P5H, P5L);
  }
  h.add(Math.floor(n / 2 ** 32), n >>> 0);
  for (; p + 8 <= n; p += 8) {
    t.set(u32(data, p + 4), u32(data, p)).mul(P2H, P2L).rotl(31).mul(P1H, P1L);
    h.xor(t.h, t.l).rotl(27).mul(P1H, P1L).add(P4H, P4L);
  }
  if (p + 4 <= n) {
    t.set(0, u32(data, p)).mul(P1H, P1L);
    h.xor(t.h, t.l).rotl(23).mul(P2H, P2L).add(P3H, P3L);
    p += 4;
  }
  for (; p < n; p++) {
    t.set(0, data[p]).mul(P5H, P5L);
    h.xor(t.h, t.l).rotl(11).mul(P1H, P1L);
  }
  h.xorShr(33).mul(P2H, P2L).xorShr(29).mul(P3H, P3L).xorShr(32);
  return [h.h, h.l];
}
