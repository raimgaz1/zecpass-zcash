// Tests for identity/src/ua.js against official Zcash test vectors (subset in vectors.json).
// Run: node --test identity/test/ua.test.mjs
import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  blake2b, Blake2b, f4jumble, f4jumbleInv, bech32mDecodeLong, bech32mEncodeLong,
  decodeUnified, encodeUnified, describeUnified, hexToBytes, bytesToHex,
} from '../src/ua.js';

const V = JSON.parse(readFileSync(new URL('./vectors.json', import.meta.url), 'utf8'));
const te = new TextEncoder();

// Build the expected item list (ascending typecode) from a vector row.
function expectedItems(row, fields) {
  const items = [];
  for (const [field, typecode] of fields) {
    if (row[field]) items.push({ typecode, hex: row[field] });
  }
  if (row[fields.unknownBytes] && row[fields.unknownTc] != null) {
    items.push({ typecode: Number(row[fields.unknownTc]), hex: row[fields.unknownBytes] });
  }
  return items.sort((a, b) => a.typecode - b.typecode);
}
const UA_FIELDS = Object.assign(
  [['p2pkh_bytes', 0], ['p2sh_bytes', 1], ['sapling_raw_addr', 2], ['orchard_raw_addr', 3]],
  { unknownTc: 'unknown_typecode', unknownBytes: 'unknown_bytes' }
);
const UFVK_FIELDS = Object.assign(
  [['t_key_bytes', 0], ['sapling_fvk_bytes', 2], ['orchard_fvk_bytes', 3]],
  { unknownTc: 'unknown_fvk_typecode', unknownBytes: 'unknown_fvk_bytes' }
);
const UIVK_FIELDS = Object.assign(
  [['t_key_bytes', 0], ['sapling_ivk_bytes', 2], ['orchard_ivk_bytes', 3]],
  { unknownTc: 'unknown_ivk_typecode', unknownBytes: 'unknown_ivk_bytes' }
);

// Build a Unified string from raw TLV bytes (no validation) to test error paths.
function rawUnified(hrp, tlvBytes) {
  const pad = new Uint8Array(16);
  pad.set(te.encode(hrp));
  const raw = new Uint8Array(tlvBytes.length + 16);
  raw.set(tlvBytes);
  raw.set(pad, tlvBytes.length);
  return bech32mEncodeLong(hrp, f4jumble(raw));
}
const tlv = (tc, len, fill = 7) => [tc, len, ...new Array(len).fill(fill)];

describe('BLAKE2b', () => {
  for (const c of V.blake2b.cases) {
    const label = c.input_utf8 !== undefined ? JSON.stringify(c.input_utf8) : `${c.input_hex.length / 2} bytes`;
    test(`KAT ${label} outLen=${c.outLen}${c.personal_utf8 ? ' personal' : ''}${c.key_hex ? ' keyed' : ''}`, () => {
      const input = c.input_utf8 !== undefined ? te.encode(c.input_utf8) : hexToBytes(c.input_hex);
      const personal = c.personal_utf8 ? te.encode(c.personal_utf8) : undefined;
      const key = c.key_hex ? hexToBytes(c.key_hex) : undefined;
      assert.equal(bytesToHex(blake2b(input, c.outLen, personal, key)), c.hex);
    });
  }

  test('incremental updates of odd sizes equal one-shot', () => {
    const data = new Uint8Array(1000).map((_, i) => (i * 31) & 0xff);
    const one = bytesToHex(blake2b(data, 48));
    const h = new Blake2b(48);
    for (let i = 0; i < data.length; i += 37) h.update(data.subarray(i, i + 37));
    assert.equal(bytesToHex(h.digest()), one);
  });

  test('rejects bad parameters', () => {
    assert.throws(() => blake2b(new Uint8Array(1), 0), /outLen/);
    assert.throws(() => blake2b(new Uint8Array(1), 65), /outLen/);
    assert.throws(() => blake2b(new Uint8Array(1), 32, new Uint8Array(17)), /personal/);
  });
});

describe('F4Jumble', () => {
  V.f4jumble.rows.forEach((row, i) => {
    test(`vector ${i} (${row.normal.length / 2} bytes): jumble and inverse`, () => {
      const m = hexToBytes(row.normal);
      assert.equal(bytesToHex(f4jumble(m)), row.jumbled);
      assert.equal(bytesToHex(f4jumbleInv(hexToBytes(row.jumbled))), row.normal);
    });
  });

  for (const row of V.f4jumble_long.rows) {
    test(`long vector, ${row.length} bytes (BLAKE2b-512 of output) and round-trip`, () => {
      const m = new Uint8Array(row.length);
      for (let i = 0; i < m.length; i++) m[i] = i & 0xff;
      const j = f4jumble(m);
      assert.equal(bytesToHex(blake2b(j, 64)), row.jumbled_hash);
      const back = f4jumbleInv(j);
      assert.equal(back.length, m.length);
      assert.ok(back.every((b, i) => b === m[i]), 'inverse must restore the message');
    });
  }

  test('rejects out-of-range lengths', () => {
    assert.throws(() => f4jumble(new Uint8Array(47)), /outside the valid range/);
    assert.throws(() => f4jumbleInv(new Uint8Array(4194369)), /outside the valid range/);
  });
});

describe('Bech32m (long)', () => {
  const ua = V.unified_address.rows[0].unified_addr;

  test('decodes a long string and re-encodes it identically', () => {
    assert.ok(ua.length > 90);
    const { hrp, data } = bech32mDecodeLong(ua);
    assert.equal(hrp, 'u');
    assert.equal(bech32mEncodeLong(hrp, data), ua);
  });

  test('every single-character substitution fails the checksum', () => {
    // Flip one data character at several positions (never the separator).
    const sep = ua.lastIndexOf('1');
    for (const pos of [sep + 1, sep + 10, Math.floor(ua.length / 2), ua.length - 1]) {
      const c = ua[pos];
      const repl = c === 'q' ? 'p' : 'q';
      const bad = ua.slice(0, pos) + repl + ua.slice(pos + 1);
      assert.throws(() => bech32mDecodeLong(bad), /invalid checksum/);
      assert.throws(() => decodeUnified(bad), /invalid checksum/);
    }
  });

  test('upper case is accepted, mixed case is rejected', () => {
    assert.deepEqual(bech32mDecodeLong(ua.toUpperCase()), bech32mDecodeLong(ua));
    const mixed = ua.slice(0, 5) + ua.slice(5, 6).toUpperCase() + ua.slice(6);
    assert.throws(() => bech32mDecodeLong(mixed), /mixed upper and lower case/);
  });

  test('rejects invalid characters and missing separator', () => {
    assert.throws(() => bech32mDecodeLong(ua.replace(/q/, 'b')), /invalid data character|invalid checksum/);
    assert.throws(() => bech32mDecodeLong('qqqqqqqqqq'), /separator/);
  });
});

function checkRows(group, fields, kind, hrpWanted) {
  group.rows.forEach((row, i) => {
    const str = row.unified_addr || row.unified_fvk || row.unified_ivk;
    test(`vector ${i}: ${str.slice(0, 16)}…`, () => {
      const dec = decodeUnified(str);
      assert.equal(dec.hrp, hrpWanted);
      assert.equal(dec.network, 'mainnet');
      assert.equal(dec.kind, kind);
      assert.equal(dec.revision, 0);
      const want = expectedItems(row, fields);
      assert.deepEqual(dec.items.map((it) => ({ typecode: it.typecode, hex: it.hex })), want);
      for (const it of dec.items) assert.equal(it.length, it.hex.length / 2);
      // Re-encoding the decoded items must reproduce the exact string.
      assert.equal(encodeUnified(dec.hrp, dec.items), str);
      // Summary lists every item.
      assert.equal(describeUnified(str).length, dec.items.length);
    });
  });
}

describe('Unified Addresses (unified_address.json)', () => {
  checkRows(V.unified_address, UA_FIELDS, 'address', 'u');

  test('item names and describeUnified preference order', () => {
    const row = V.unified_address.rows.find((r) => r.p2pkh_bytes && r.sapling_raw_addr && r.orchard_raw_addr);
    const dec = decodeUnified(row.unified_addr);
    assert.deepEqual(dec.items.map((i) => i.name), ['Transparent P2PKH', 'Sapling', 'Orchard']);
    assert.deepEqual(describeUnified(row.unified_addr), ['Orchard', 'Sapling', 'Transparent P2PKH']);
  });

  test('unknown typecodes are kept and named "unknown"', () => {
    const row = V.unified_address.rows.find((r) => r.unknown_bytes);
    const dec = decodeUnified(row.unified_addr);
    const unk = dec.items.find((i) => i.typecode === Number(row.unknown_typecode));
    assert.equal(unk.name, 'unknown');
    assert.equal(unk.hex, row.unknown_bytes);
    assert.ok(describeUnified(row.unified_addr).some((s) => s.startsWith('Unknown (typecode')));
  });
});

describe('Unified Full Viewing Keys (unified_full_viewing_keys.json)', () => {
  checkRows(V.unified_full_viewing_keys, UFVK_FIELDS, 'fvk', 'uview');
});

describe('Unified Incoming Viewing Keys (unified_incoming_viewing_keys.json)', () => {
  checkRows(V.unified_incoming_viewing_keys, UIVK_FIELDS, 'ivk', 'uivk');
});

describe('decodeUnified error handling', () => {
  test('padding that does not match the HRP is rejected', () => {
    // Same jumbled payload, but under the testnet HRP.
    const { data } = bech32mDecodeLong(V.unified_address.rows[0].unified_addr);
    assert.throws(() => decodeUnified(bech32mEncodeLong('utest', data)), /padding does not match/);
  });

  test('testnet HRP is recognised', () => {
    const s = rawUnified('utest', tlv(3, 43));
    const dec = decodeUnified(s);
    assert.equal(dec.network, 'testnet');
    assert.deepEqual(describeUnified(s), ['Orchard']);
  });

  test('unknown HRP is rejected', () => {
    assert.throws(() => decodeUnified(rawUnified('zz', tlv(3, 43))), /unknown human-readable part/);
  });

  test('typecodes out of order or duplicated are rejected', () => {
    assert.throws(() => decodeUnified(rawUnified('u', [...tlv(3, 43), ...tlv(2, 43)])), /ascending typecode order/);
    assert.throws(() => decodeUnified(rawUnified('u', [...tlv(3, 43), ...tlv(3, 43)])), /duplicate typecode/);
  });

  test('wrong item lengths are rejected', () => {
    assert.throws(() => decodeUnified(rawUnified('u', tlv(2, 42))), /Sapling item must be 43 bytes/);
    assert.throws(() => decodeUnified(rawUnified('uview', tlv(3, 43))), /Orchard item must be 96 bytes/);
    assert.throws(() => decodeUnified(rawUnified('uivk', tlv(3, 96))), /Orchard item must be 64 bytes/);
  });

  test('ZIP-316 structural rules', () => {
    assert.throws(() => decodeUnified(rawUnified('u', [...tlv(0, 20), ...tlv(1, 20), ...tlv(3, 43)])), /both P2PKH and P2SH/);
    assert.throws(() => decodeUnified(rawUnified('uview', [...tlv(1, 20), ...tlv(3, 96)])), /not allowed in a Unified Full Viewing Key/);
  });

  test('transparent-only Unified Viewing Key is rejected', () => {
    // A P2PKH-only UA cannot even be encoded (22 + 16 < 48 bytes, the F4Jumble minimum),
    // so the "only transparent items" rule is checked on a UFVK (65-byte transparent key).
    assert.throws(() => decodeUnified(rawUnified('uview', tlv(0, 65))), /must not contain only transparent items/);
  });

  test('non-canonical CompactSize is rejected', () => {
    // typecode 3 encoded as 0xFD 0x03 0x00 (should be a single byte)
    assert.throws(() => decodeUnified(rawUnified('u', [0xfd, 0x03, 0x00, 43, ...new Array(43).fill(1)])), /non-canonical CompactSize/);
  });

  test('truncated item is rejected', () => {
    assert.throws(() => decodeUnified(rawUnified('u', [3, 60, ...new Array(43).fill(1)])), /runs past the end/);
  });
});
