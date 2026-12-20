// ua.js — dependency-free Zcash Unified Address / Unified Viewing Key decoder (ZIP-316).
// Works in browsers and Node (ES module). Uses only Uint8Array, TextEncoder/TextDecoder, BigInt.
// SPDX-License-Identifier: MIT
//
// Contents:
//   blake2b(input, outLen, personal?, key?)   — BLAKE2b (RFC 7693) with personalization
//   f4jumble(m) / f4jumbleInv(c)              — ZIP-316 F4Jumble and its inverse
//   bech32mDecodeLong(str) / bech32mEncodeLong(hrp, bytes) — Bech32m without the 90-char limit
//   decodeUnified(str) / encodeUnified(hrp, items) / describeUnified(str)
//   hexToBytes / bytesToHex helpers

// ---------------------------------------------------------------------------
// Hex helpers
// ---------------------------------------------------------------------------

export function bytesToHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error('hexToBytes: expected an even-length hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

// ---------------------------------------------------------------------------
// BLAKE2b (RFC 7693), 64-bit words stored as (lo, hi) pairs of 32-bit integers.
// ---------------------------------------------------------------------------

// Initialization vector, as [lo0, hi0, lo1, hi1, ...].
const B2B_IV32 = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85,
  0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c,
  0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

// Message schedule permutations (rows 10 and 11 repeat rows 0 and 1).
const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];
// Pre-doubled indices into the 32-bit message array.
const SIGMA2 = new Uint8Array(SIGMA.flat().map((x) => x * 2));

// v[a] += v[b] (64-bit)
function add64aa(v, a, b) {
  const o0 = v[a] + v[b];
  let o1 = v[a + 1] + v[b + 1];
  if (o0 >= 0x100000000) o1++;
  v[a] = o0;
  v[a + 1] = o1;
}

// v[a] += (b1:b0) (64-bit), b0/b1 are unsigned 32-bit
function add64ac(v, a, b0, b1) {
  const o0 = v[a] + b0;
  let o1 = v[a + 1] + b1;
  if (o0 >= 0x100000000) o1++;
  v[a] = o0;
  v[a + 1] = o1;
}

// Mixing function G on 64-bit words at (pair) offsets a, b, c, d.
function b2bG(v, m, a, b, c, d, ix, iy) {
  add64aa(v, a, b);
  add64ac(v, a, m[ix], m[ix + 1]);
  // d = (d ^ a) >>> 32
  let x0 = v[d] ^ v[a];
  let x1 = v[d + 1] ^ v[a + 1];
  v[d] = x1;
  v[d + 1] = x0;
  add64aa(v, c, d);
  // b = (b ^ c) >>> 24
  x0 = v[b] ^ v[c];
  x1 = v[b + 1] ^ v[c + 1];
  v[b] = (x0 >>> 24) ^ (x1 << 8);
  v[b + 1] = (x1 >>> 24) ^ (x0 << 8);
  add64aa(v, a, b);
  add64ac(v, a, m[iy], m[iy + 1]);
  // d = (d ^ a) >>> 16
  x0 = v[d] ^ v[a];
  x1 = v[d + 1] ^ v[a + 1];
  v[d] = (x0 >>> 16) ^ (x1 << 16);
  v[d + 1] = (x1 >>> 16) ^ (x0 << 16);
  add64aa(v, c, d);
  // b = (b ^ c) >>> 63  (i.e. rotate left by 1)
  x0 = v[b] ^ v[c];
  x1 = v[b + 1] ^ v[c + 1];
  v[b] = (x1 >>> 31) ^ (x0 << 1);
  v[b + 1] = (x0 >>> 31) ^ (x1 << 1);
}

/** Incremental BLAKE2b hasher. */
export class Blake2b {
  constructor(outLen = 64, personal, key, salt) {
    if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
      throw new Error('blake2b: outLen must be an integer in 1..64');
    }
    const keyLen = key ? key.length : 0;
    if (keyLen > 64) throw new Error('blake2b: key must be at most 64 bytes');
    this.outLen = outLen;
    this.h = new Uint32Array(16);
    this.v = new Uint32Array(32);
    this.m = new Uint32Array(32);
    this.buf = new Uint8Array(128);
    this.bufLen = 0;
    this.t = 0; // total bytes compressed (Number is exact up to 2^53)
    for (let i = 0; i < 16; i++) this.h[i] = B2B_IV32[i];
    // Parameter block word 0: digest length, key length, fanout = 1, depth = 1.
    this.h[0] ^= 0x01010000 ^ (keyLen << 8) ^ outLen;
    // Salt (bytes 32..47 of the parameter block) -> h[4], h[5].
    if (salt) this._xorParam(salt, 8, 'salt');
    // Personalization (bytes 48..63) -> h[6], h[7]; zero-padded to 16 bytes.
    if (personal) this._xorParam(personal, 12, 'personal');
    if (keyLen > 0) {
      this.buf.set(key);
      this.bufLen = 128; // a key occupies one full (padded) block
    }
  }

  _xorParam(bytes, word32Index, label) {
    if (!(bytes instanceof Uint8Array)) throw new Error(`blake2b: ${label} must be a Uint8Array`);
    if (bytes.length > 16) throw new Error(`blake2b: ${label} must be at most 16 bytes`);
    const p = new Uint8Array(16);
    p.set(bytes);
    for (let i = 0; i < 4; i++) {
      this.h[word32Index + i] ^= p[4 * i] | (p[4 * i + 1] << 8) | (p[4 * i + 2] << 16) | (p[4 * i + 3] << 24);
    }
  }

  _compress(last) {
    const v = this.v, m = this.m, h = this.h, buf = this.buf;
    for (let i = 0; i < 16; i++) {
      v[i] = h[i];
      v[i + 16] = B2B_IV32[i];
    }
    // Byte counter t (128-bit, we only use the low 64 bits).
    v[24] ^= this.t >>> 0;
    v[25] ^= Math.floor(this.t / 0x100000000) >>> 0;
    if (last) {
      v[28] = ~v[28];
      v[29] = ~v[29];
    }
    for (let i = 0; i < 32; i++) {
      const j = 4 * i;
      m[i] = buf[j] | (buf[j + 1] << 8) | (buf[j + 2] << 16) | (buf[j + 3] << 24);
    }
    for (let r = 0; r < 12; r++) {
      const s = r * 16;
      b2bG(v, m, 0, 8, 16, 24, SIGMA2[s + 0], SIGMA2[s + 1]);
      b2bG(v, m, 2, 10, 18, 26, SIGMA2[s + 2], SIGMA2[s + 3]);
      b2bG(v, m, 4, 12, 20, 28, SIGMA2[s + 4], SIGMA2[s + 5]);
      b2bG(v, m, 6, 14, 22, 30, SIGMA2[s + 6], SIGMA2[s + 7]);
      b2bG(v, m, 0, 10, 20, 30, SIGMA2[s + 8], SIGMA2[s + 9]);
      b2bG(v, m, 2, 12, 22, 24, SIGMA2[s + 10], SIGMA2[s + 11]);
      b2bG(v, m, 4, 14, 16, 26, SIGMA2[s + 12], SIGMA2[s + 13]);
      b2bG(v, m, 6, 8, 18, 28, SIGMA2[s + 14], SIGMA2[s + 15]);
    }
    for (let i = 0; i < 16; i++) h[i] ^= v[i] ^ v[i + 16];
  }

  update(input) {
    if (!(input instanceof Uint8Array)) throw new Error('blake2b: input must be a Uint8Array');
    for (let i = 0; i < input.length; ) {
      // Only compress a full buffer once we know more data follows (last block is special).
      if (this.bufLen === 128) {
        this.t += 128;
        this._compress(false);
        this.bufLen = 0;
      }
      const n = Math.min(128 - this.bufLen, input.length - i);
      this.buf.set(input.subarray(i, i + n), this.bufLen);
      this.bufLen += n;
      i += n;
    }
    return this;
  }

  digest() {
    this.t += this.bufLen;
    this.buf.fill(0, this.bufLen);
    this._compress(true);
    const out = new Uint8Array(this.outLen);
    for (let i = 0; i < this.outLen; i++) out[i] = this.h[i >> 2] >>> (8 * (i & 3));
    return out;
  }
}

/**
 * One-shot BLAKE2b.
 * @param {Uint8Array} input
 * @param {number} outLen  digest length in bytes, 1..64
 * @param {Uint8Array} [personal]  up to 16 bytes, zero-padded
 * @param {Uint8Array} [key]  optional key, up to 64 bytes (not needed for ZIP-316)
 */
export function blake2b(input, outLen = 64, personal, key) {
  return new Blake2b(outLen, personal, key).update(input).digest();
}

// ---------------------------------------------------------------------------
// F4Jumble (ZIP-316)
// ---------------------------------------------------------------------------

const L_H = 64;
export const F4JUMBLE_MIN_LENGTH = 48; // ZIP-316 ℓ_M minimum (as in zcash-test-vectors f4jumble.py)
export const F4JUMBLE_MAX_LENGTH = 4194368; // 65537 * 64

const PERS_H = new TextEncoder().encode('UA_F4Jumble_H'); // 13 bytes
const PERS_G = new TextEncoder().encode('UA_F4Jumble_G'); // 13 bytes

// H_i(u): BLAKE2b-(8*ℓ_L) with personalization "UA_F4Jumble_H" || [i, 0, 0]
function f4H(i, u, lL) {
  const p = new Uint8Array(16);
  p.set(PERS_H);
  p[13] = i;
  return blake2b(u, lL, p);
}

// G_i(u): concatenation of BLAKE2b-512 with personalization "UA_F4Jumble_G" || [i] || LE16(j),
// for j = 0 .. ceil(ℓ_R/64)-1, truncated to ℓ_R bytes.
function f4G(i, u, lR) {
  const out = new Uint8Array(lR);
  const p = new Uint8Array(16);
  p.set(PERS_G);
  p[13] = i;
  const blocks = Math.ceil(lR / L_H);
  for (let j = 0; j < blocks; j++) {
    p[14] = j & 0xff;
    p[15] = (j >>> 8) & 0xff;
    const d = blake2b(u, L_H, p);
    const off = j * L_H;
    out.set(d.subarray(0, Math.min(L_H, lR - off)), off);
  }
  return out;
}

function xorInto(target, mask) {
  for (let k = 0; k < target.length; k++) target[k] ^= mask[k];
}

function f4Lengths(len) {
  if (!Number.isInteger(len) || len < F4JUMBLE_MIN_LENGTH || len > F4JUMBLE_MAX_LENGTH) {
    throw new Error(
      `F4Jumble: input length ${len} is outside the valid range ${F4JUMBLE_MIN_LENGTH}..${F4JUMBLE_MAX_LENGTH}`
    );
  }
  const lL = Math.min(L_H, Math.floor(len / 2));
  return [lL, len - lL];
}

/** F4Jumble(M) per ZIP-316. Returns a new array. */
export function f4jumble(m) {
  const [lL, lR] = f4Lengths(m.length);
  const a = m.slice(0, lL);
  const b = m.slice(lL); // becomes x, then d
  xorInto(b, f4G(0, a, lR)); // x = b ^ G0(a)
  xorInto(a, f4H(0, b, lL)); // y = a ^ H0(x)
  xorInto(b, f4G(1, a, lR)); // d = x ^ G1(y)
  xorInto(a, f4H(1, b, lL)); // c = y ^ H1(d)
  const out = new Uint8Array(m.length);
  out.set(a, 0);
  out.set(b, lL);
  return out;
}

/** F4Jumble^-1(C) per ZIP-316. Returns a new array. */
export function f4jumbleInv(c) {
  const [lL, lR] = f4Lengths(c.length);
  const a = c.slice(0, lL); // c -> y -> a
  const b = c.slice(lL); // d -> x -> b
  xorInto(a, f4H(1, b, lL)); // y = c ^ H1(d)
  xorInto(b, f4G(1, a, lR)); // x = d ^ G1(y)
  xorInto(a, f4H(0, b, lL)); // a = y ^ H0(x)
  xorInto(b, f4G(0, a, lR)); // b = x ^ G0(a)
  const out = new Uint8Array(c.length);
  out.set(a, 0);
  out.set(b, lL);
  return out;
}

// ---------------------------------------------------------------------------
// Bech32m (BIP-350) without the 90-character limit, as ZIP-316 requires.
// ---------------------------------------------------------------------------

const CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
const CHARSET_REV = (() => {
  const t = new Int8Array(128).fill(-1);
  for (let i = 0; i < CHARSET.length; i++) t[CHARSET.charCodeAt(i)] = i;
  return t;
})();
const BECH32M_CONST = 0x2bc830a3;
const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymodStep(chk, v) {
  const top = chk >>> 25;
  chk = ((chk & 0x1ffffff) << 5) ^ v;
  for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i];
  return chk >>> 0;
}

function bech32Polymod(hrp, data5) {
  let chk = 1;
  for (let i = 0; i < hrp.length; i++) chk = polymodStep(chk, hrp.charCodeAt(i) >>> 5);
  chk = polymodStep(chk, 0);
  for (let i = 0; i < hrp.length; i++) chk = polymodStep(chk, hrp.charCodeAt(i) & 31);
  for (let i = 0; i < data5.length; i++) chk = polymodStep(chk, data5[i]);
  return chk >>> 0;
}

// General bit-group conversion; pad=false enforces the strict decoding rules.
function convertBits(data, fromBits, toBits, pad) {
  let acc = 0, bits = 0;
  const out = [];
  const maxv = (1 << toBits) - 1;
  for (let i = 0; i < data.length; i++) {
    acc = ((acc << fromBits) | data[i]) & 0xffffff;
    bits += fromBits;
    while (bits >= toBits) {
      bits -= toBits;
      out.push((acc >>> bits) & maxv);
    }
  }
  if (pad) {
    if (bits > 0) out.push((acc << (toBits - bits)) & maxv);
  } else if (bits >= fromBits) {
    throw new Error('Bech32m: invalid padding (too many leftover bits)');
  } else if ((acc << (toBits - bits)) & maxv) {
    throw new Error('Bech32m: invalid padding (non-zero leftover bits)');
  }
  return Uint8Array.from(out);
}

/**
 * Decode a Bech32m string of any length.
 * @returns {{hrp: string, data: Uint8Array}} data is the payload converted to 8-bit bytes.
 */
export function bech32mDecodeLong(str) {
  if (typeof str !== 'string') throw new Error('Bech32m: input must be a string');
  str = str.trim();
  let hasLower = false, hasUpper = false;
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c < 33 || c > 126) throw new Error(`Bech32m: invalid character at position ${i}`);
    if (c >= 97 && c <= 122) hasLower = true;
    if (c >= 65 && c <= 90) hasUpper = true;
  }
  if (hasLower && hasUpper) throw new Error('Bech32m: mixed upper and lower case is not allowed');
  str = str.toLowerCase();
  const sep = str.lastIndexOf('1');
  if (sep < 1) throw new Error('Bech32m: missing human-readable part or separator "1"');
  if (str.length - sep - 1 < 6) throw new Error('Bech32m: data part is too short (needs a 6-char checksum)');
  const hrp = str.slice(0, sep);
  const data5 = new Uint8Array(str.length - sep - 1);
  for (let i = 0; i < data5.length; i++) {
    const v = CHARSET_REV[str.charCodeAt(sep + 1 + i)];
    if (v === undefined || v < 0) {
      throw new Error(`Bech32m: invalid data character "${str[sep + 1 + i]}" at position ${sep + 1 + i}`);
    }
    data5[i] = v;
  }
  const pm = bech32Polymod(hrp, data5);
  if (pm !== BECH32M_CONST) {
    if (pm === 1) throw new Error('Bech32m: checksum is Bech32 (BIP-173), not Bech32m');
    throw new Error('Bech32m: invalid checksum (the string is mistyped or corrupted)');
  }
  const data = convertBits(data5.subarray(0, data5.length - 6), 5, 8, false);
  return { hrp, data };
}

/** Encode bytes as a Bech32m string (no length limit). */
export function bech32mEncodeLong(hrp, bytes) {
  hrp = hrp.toLowerCase();
  const data5 = convertBits(bytes, 8, 5, true);
  const withZeros = new Uint8Array(data5.length + 6);
  withZeros.set(data5);
  const pm = bech32Polymod(hrp, withZeros) ^ BECH32M_CONST;
  let out = hrp + '1';
  for (let i = 0; i < data5.length; i++) out += CHARSET[data5[i]];
  for (let i = 0; i < 6; i++) out += CHARSET[(pm >>> (5 * (5 - i))) & 31];
  return out;
}

// ---------------------------------------------------------------------------
// Unified Addresses / Unified Viewing Keys (ZIP-316)
// ---------------------------------------------------------------------------

// HRP -> [kind, network, revision]. Revision 1 HRPs ("ur…") are recognised as well.
const HRPS = {
  u: ['address', 'mainnet', 0],
  utest: ['address', 'testnet', 0],
  uregtest: ['address', 'regtest', 0],
  uview: ['fvk', 'mainnet', 0],
  uviewtest: ['fvk', 'testnet', 0],
  uviewregtest: ['fvk', 'regtest', 0],
  uivk: ['ivk', 'mainnet', 0],
  uivktest: ['ivk', 'testnet', 0],
  uivkregtest: ['ivk', 'regtest', 0],
  ur: ['address', 'mainnet', 1],
  urtest: ['address', 'testnet', 1],
  urregtest: ['address', 'regtest', 1],
  urview: ['fvk', 'mainnet', 1],
  urviewtest: ['fvk', 'testnet', 1],
  urviewregtest: ['fvk', 'regtest', 1],
  urivk: ['ivk', 'mainnet', 1],
  urivktest: ['ivk', 'testnet', 1],
  urivkregtest: ['ivk', 'regtest', 1],
};

// Known typecodes: name and the exact encoding length per kind (null = not allowed for that kind).
//   0x00 transparent P2PKH: 20-byte pubkey hash (address) / 65-byte chaincode||pubkey (fvk, ivk)
//   0x01 transparent P2SH: 20-byte script hash (addresses only)
//   0x02 Sapling: 43-byte raw address / 128-byte FVK (ak||nk||ovk||dk) / 64-byte IVK (dk||ivk)
//   0x03 Orchard: 43-byte raw address / 96-byte FVK (ak||nk||rivk) / 64-byte IVK (dk||ivk)
const TYPECODES = {
  0x00: { name: 'Transparent P2PKH', address: 20, fvk: 65, ivk: 65, pool: 'transparent' },
  0x01: { name: 'Transparent P2SH', address: 20, fvk: null, ivk: null, pool: 'transparent' },
  0x02: { name: 'Sapling', address: 43, fvk: 128, ivk: 64, pool: 'sapling' },
  0x03: { name: 'Orchard', address: 43, fvk: 96, ivk: 64, pool: 'orchard' },
};

// Revision 1 metadata items (typecodes 0xC0..0xFC are MUST-understand metadata).
const METADATA = {
  0xc0: { name: 'Address Expiry Height', length: 4 },
  0xc1: { name: 'Address Expiry Time', length: 8 },
};
const MUST_UNDERSTAND_MIN = 0xc0;
const MUST_UNDERSTAND_MAX = 0xfc;
const MAX_TYPECODE = 0x02000000; // ZIP-316: typecodes are at most 2^25

// Read a canonical (minimally encoded) Bitcoin-style CompactSize.
function readCompactSize(buf, pos, what) {
  if (pos >= buf.length) throw new Error(`Unified encoding: truncated ${what}`);
  const first = buf[pos];
  let value, size, min;
  if (first < 0xfd) return [first, pos + 1];
  if (first === 0xfd) { size = 2; min = 0xfd; }
  else if (first === 0xfe) { size = 4; min = 0x10000; }
  else { size = 8; min = 0x100000000; }
  if (pos + 1 + size > buf.length) throw new Error(`Unified encoding: truncated ${what}`);
  value = 0n;
  for (let i = size - 1; i >= 0; i--) value = (value << 8n) | BigInt(buf[pos + 1 + i]);
  if (value < BigInt(min)) throw new Error(`Unified encoding: non-canonical CompactSize for ${what}`);
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`Unified encoding: ${what} is too large`);
  return [Number(value), pos + 1 + size];
}

function writeCompactSize(n) {
  if (n < 0xfd) return [n];
  if (n <= 0xffff) return [0xfd, n & 0xff, n >>> 8];
  if (n <= 0xffffffff) return [0xfe, n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, n >>> 24];
  throw new Error('Unified encoding: value too large for this encoder');
}

function hrpPadding(hrp) {
  const enc = new TextEncoder().encode(hrp);
  if (enc.length > 16) throw new Error(`Unified encoding: HRP "${hrp}" is longer than 16 bytes`);
  const p = new Uint8Array(16);
  p.set(enc);
  return p;
}

function hex2(n) {
  return '0x' + n.toString(16).padStart(2, '0');
}

/**
 * Decode a Unified Address, Unified Full Viewing Key or Unified Incoming Viewing Key.
 * @returns {{hrp: string, network: string, kind: 'address'|'fvk'|'ivk', revision: number,
 *            items: Array<{typecode: number, name: string, length: number, hex: string, metadata?: boolean}>}}
 */
export function decodeUnified(str) {
  const { hrp, data } = bech32mDecodeLong(str);
  const info = HRPS[hrp];
  if (!info) {
    throw new Error(`Unified encoding: unknown human-readable part "${hrp}" (expected e.g. u, utest, uview, uivk)`);
  }
  const [kind, network, revision] = info;
  if (data.length < F4JUMBLE_MIN_LENGTH) {
    throw new Error(`Unified encoding: payload is too short (${data.length} bytes)`);
  }
  if (data.length > F4JUMBLE_MAX_LENGTH) throw new Error('Unified encoding: payload is too long');
  const raw = f4jumbleInv(data);

  // The last 16 bytes must be the HRP, zero-padded to 16 bytes.
  const pad = hrpPadding(hrp);
  const body = raw.subarray(0, raw.length - 16);
  const tail = raw.subarray(raw.length - 16);
  for (let i = 0; i < 16; i++) {
    if (tail[i] !== pad[i]) {
      throw new Error('Unified encoding: padding does not match the HRP (corrupted or wrong network/type)');
    }
  }

  // Parse TLV items: CompactSize typecode, CompactSize length, value.
  const items = [];
  let pos = 0;
  let prev = -1;
  while (pos < body.length) {
    let typecode, length;
    [typecode, pos] = readCompactSize(body, pos, 'typecode');
    [length, pos] = readCompactSize(body, pos, 'item length');
    if (typecode > MAX_TYPECODE) throw new Error(`Unified encoding: typecode ${typecode} is out of range`);
    if (pos + length > body.length) {
      throw new Error(`Unified encoding: item with typecode ${hex2(typecode)} runs past the end of the data`);
    }
    if (typecode === prev) throw new Error(`Unified encoding: duplicate typecode ${hex2(typecode)}`);
    if (typecode < prev) throw new Error('Unified encoding: items are not in ascending typecode order');
    prev = typecode;
    const value = body.subarray(pos, pos + length);
    pos += length;

    const item = { typecode, name: 'unknown', length, hex: bytesToHex(value) };
    const known = TYPECODES[typecode];
    if (known) {
      const expected = known[kind];
      if (expected === null) {
        throw new Error(`Unified encoding: typecode ${hex2(typecode)} (${known.name}) is not allowed in a ${kindLabel(kind)}`);
      }
      if (length !== expected) {
        throw new Error(
          `Unified encoding: ${known.name} item must be ${expected} bytes in a ${kindLabel(kind)}, got ${length}`
        );
      }
      item.name = known.name;
    } else if (revision >= 1 && typecode >= MUST_UNDERSTAND_MIN && typecode <= MUST_UNDERSTAND_MAX) {
      const meta = METADATA[typecode];
      if (!meta) throw new Error(`Unified encoding: unrecognised MUST-understand metadata typecode ${hex2(typecode)}`);
      if (length !== meta.length) throw new Error(`Unified encoding: ${meta.name} must be ${meta.length} bytes, got ${length}`);
      item.name = meta.name;
      item.metadata = true;
      let n = 0n;
      for (let i = value.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(value[i]);
      item.value = Number(n); // little-endian height (u32) or Unix time (u64)
    }
    items.push(item);
  }

  // Structural rules from ZIP-316.
  const tcs = new Set(items.map((i) => i.typecode));
  if (tcs.has(0x00) && tcs.has(0x01)) {
    throw new Error('Unified encoding: must not contain both P2PKH and P2SH items');
  }
  const nonMeta = items.filter((i) => !i.metadata);
  if (nonMeta.length === 0) throw new Error(`Unified encoding: ${kindLabel(kind)} contains no items`);
  if (revision === 0 && nonMeta.every((i) => i.typecode === 0x00 || i.typecode === 0x01)) {
    throw new Error(`Unified encoding: a ${kindLabel(kind)} must not contain only transparent items`);
  }
  return { hrp, network, kind, revision, items };
}

function kindLabel(kind) {
  return kind === 'address' ? 'Unified Address' : kind === 'fvk' ? 'Unified Full Viewing Key' : 'Unified Incoming Viewing Key';
}

/**
 * Encode items into a Unified string (inverse of decodeUnified; does not re-validate lengths).
 * @param {string} hrp e.g. "u"
 * @param {Array<{typecode: number, hex?: string, bytes?: Uint8Array}>} items
 */
export function encodeUnified(hrp, items) {
  const sorted = [...items].sort((a, b) => a.typecode - b.typecode);
  const parts = [];
  for (const it of sorted) {
    const value = it.bytes || hexToBytes(it.hex);
    parts.push(...writeCompactSize(it.typecode), ...writeCompactSize(value.length), ...value);
  }
  const raw = new Uint8Array(parts.length + 16);
  raw.set(parts);
  raw.set(hrpPadding(hrp), parts.length);
  return bech32mEncodeLong(hrp, f4jumble(raw));
}

/**
 * Human summary of what a Unified string contains, most-preferred first,
 * e.g. ["Orchard", "Sapling", "Transparent P2PKH"].
 */
export function describeUnified(str) {
  const { items } = decodeUnified(str);
  const rank = (it) => (it.metadata ? 3 : TYPECODES[it.typecode] ? 1 : 2);
  return items
    .slice()
    .sort((a, b) => rank(a) - rank(b) || b.typecode - a.typecode)
    .map((it) =>
      it.metadata
        ? it.name
        : TYPECODES[it.typecode]
          ? it.name
          : `Unknown (typecode ${hex2(it.typecode)})`
    );
}
