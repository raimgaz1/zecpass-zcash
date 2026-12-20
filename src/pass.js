// ZecPass core: anonymous access passes delivered through Zcash shielded memos.
// Browser + Node 20+ (uses WebCrypto Ed25519 and TextEncoder only).
//
// Protocol v1
//   1. Organizer publishes an event: { v, id, name, addr, amount }.
//   2. Attendee makes an Ed25519 key pair on their own device. The public key goes
//      into the memo of a shielded payment to the organizer:
//        ZECPASS:1:<eventId>:<pubkey b64url>[:<optional note>]
//      The payment request is a ZIP-321 URI, so any Zcash wallet can pay it.
//      Zcash encrypts the memo: only the organizer (or anyone holding the
//      organizer's viewing key) can read it.
//   3. Organizer pastes the memos from the wallet -> guest list of public keys.
//      No names, phones or addresses are ever collected.
//   4. At the door the verifier shows a random challenge. The attendee signs
//      "ZecPass v1|<eventId>|<challenge>" with the private key that never left
//      the phone. Verifier checks: key on the list + signature valid + not used.

import { decodeUnified, bech32mDecodeLong } from './ua.js';

export const MEMO_PREFIX = 'ZECPASS:1:';
export const PROOF_PREFIX = 'ZECPASS-PROOF:1:';
export const MEMO_MAX_BYTES = 512; // ZIP-302 memo field size

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

// ---------- small helpers ----------
export function b64urlEncode(bytes) {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
export function b64urlDecode(str) {
  if (!/^[A-Za-z0-9_-]*$/.test(str)) throw new Error('Not base64url');
  const pad = str.length % 4 === 2 ? '==' : str.length % 4 === 3 ? '=' : str.length % 4 === 1 ? null : '';
  if (pad === null) throw new Error('Bad base64url length');
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}
export function randomId(nBytes = 4) {
  const b = globalThis.crypto.getRandomValues(new Uint8Array(nBytes));
  return Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

// ---------- Zcash address checks (no network) ----------
const BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function bech32Polymod(values) {
  const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= G[i];
  }
  return chk >>> 0;
}
// Plain Bech32 (constant 1) is what Sapling addresses use.
function bech32Check(str) {
  const s = str.toLowerCase();
  const pos = s.lastIndexOf('1');
  if (pos < 1) return null;
  const hrp = s.slice(0, pos);
  const data = [];
  for (const c of s.slice(pos + 1)) {
    const v = BECH32_CHARSET.indexOf(c);
    if (v < 0) return null;
    data.push(v);
  }
  const exp = [...hrp].map((c) => c.charCodeAt(0) >> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
  if (bech32Polymod(exp.concat(data)) !== 1) return null;
  // 5-bit -> 8-bit length of payload (without 6 checksum chars)
  const bytes = Math.floor(((data.length - 6) * 5) / 8);
  return { hrp, bytes };
}

/**
 * Classify a Zcash address for use as the organizer's receiving address.
 * Returns { ok, network, type, pools, warning? , error? }.
 * Memos only exist in shielded pools, so a transparent address is rejected.
 */
export function checkOrganizerAddress(addr) {
  const a = (addr || '').trim();
  if (!a) return { ok: false, error: 'Enter an address' };
  if (/^(t1|t3|tm|t2)/.test(a)) {
    return { ok: false, type: 'transparent', error: 'Transparent addresses cannot receive memos. Use a shielded (Unified or Sapling) address.' };
  }
  if (/^(zs|ztestsapling)1/i.test(a)) {
    const r = bech32Check(a);
    if (!r) return { ok: false, type: 'sapling', error: 'Sapling address checksum is wrong' };
    if (r.bytes !== 43) return { ok: false, type: 'sapling', error: 'Sapling address must carry 43 bytes' };
    return { ok: true, type: 'sapling', network: r.hrp === 'zs' ? 'mainnet' : 'testnet', pools: ['Sapling'] };
  }
  if (/^u(test|regtest)?1/i.test(a)) {
    let ua;
    try { ua = decodeUnified(a); } catch (e) { return { ok: false, type: 'unified', error: 'Unified Address is invalid: ' + e.message }; }
    if (ua.kind !== 'address') return { ok: false, type: 'unified', error: 'This is a viewing key, not an address' };
    const pools = ua.items.map((i) => i.name);
    const shielded = pools.some((p) => p === 'Orchard' || p === 'Sapling');
    if (!shielded) return { ok: false, type: 'unified', network: ua.network, pools, error: 'This Unified Address has no shielded receiver' };
    return { ok: true, type: 'unified', network: ua.network, pools };
  }
  if (/^u(view|ivk)/i.test(a)) return { ok: false, error: 'This is a viewing key, not an address' };
  return { ok: false, error: 'Unknown address format' };
}

/**
 * Explain a key the organizer might hand to the door team.
 * Only viewing keys are accepted; anything that looks like a spending key or seed is refused.
 * Everything runs locally; the key is never sent anywhere.
 */
export function checkViewingKey(key) {
  const k = (key || '').trim();
  if (!k) return { ok: false, error: 'Paste a key' };
  if (/^(secret-extended-key|uxprv|uskey|xprv|tprv)/i.test(k) || k.split(/\s+/).length >= 12) {
    return { ok: false, danger: true, error: 'This looks like a SPENDING key or seed phrase. Never share it, and never paste it into websites.' };
  }
  let info;
  try { info = decodeUnified(k); } catch (e) { return { ok: false, error: 'Not a valid Unified viewing key: ' + e.message }; }
  if (info.kind === 'address') return { ok: false, error: 'This is an address, not a viewing key' };
  const pools = info.items.map((i) => i.name);
  const can = info.kind === 'fvk'
    ? 'See incoming AND outgoing payments with memos. Cannot spend.'
    : 'See incoming payments with memos only. Cannot spend, cannot see what you send.';
  return { ok: true, kind: info.kind, network: info.network, pools, can, recommended: info.kind === 'ivk' };
}

// ---------- events ----------
export function makeEvent({ name, addr, amount }) {
  const chk = checkOrganizerAddress(addr);
  if (!chk.ok) throw new Error(chk.error);
  if (!/^\d+(\.\d{1,8})?$/.test(String(amount)) || Number(amount) <= 0) throw new Error('Amount must be a positive ZEC value with up to 8 decimals');
  const nm = String(name || '').trim().slice(0, 60);
  if (!nm) throw new Error('Event needs a name');
  return { v: 1, id: randomId(4), name: nm, addr: addr.trim(), amount: String(amount), network: chk.network };
}
export function eventToLink(ev, base = '') {
  return base + '#event=' + b64urlEncode(enc.encode(JSON.stringify(ev)));
}
export function eventFromLink(link) {
  const m = /#event=([A-Za-z0-9_-]+)/.exec(link || '');
  if (!m) return null;
  const ev = JSON.parse(dec.decode(b64urlDecode(m[1])));
  if (ev.v !== 1 || !/^[0-9a-f]{8}$/.test(ev.id)) throw new Error('Unsupported event link');
  const chk = checkOrganizerAddress(ev.addr);
  if (!chk.ok) throw new Error('Event address: ' + chk.error);
  return ev;
}

// ---------- ZIP-321 payment request ----------
export function zip321(addr, { amount, memo, message } = {}) {
  const params = [];
  if (amount !== undefined) {
    if (!/^\d+(\.\d{1,8})?$/.test(String(amount))) throw new Error('Bad amount');
    params.push('amount=' + String(amount).replace(/(\.\d*?)0+$/, '$1').replace(/\.$/, ''));
  }
  if (memo !== undefined) {
    const bytes = enc.encode(memo);
    if (bytes.length > MEMO_MAX_BYTES) throw new Error(`Memo is ${bytes.length} bytes, max ${MEMO_MAX_BYTES}`);
    params.push('memo=' + b64urlEncode(bytes));
  }
  if (message) params.push('message=' + encodeURIComponent(message));
  return 'zcash:' + addr + (params.length ? '?' + params.join('&') : '');
}

// ---------- attendee keys ----------
export async function newPassKeys() {
  const kp = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const raw = new Uint8Array(await subtle.exportKey('raw', kp.publicKey));
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  return { pub: b64urlEncode(raw), jwk };
}

export function buildMemo(eventId, pub, note = '') {
  const clean = String(note).replace(/[\r\n]+/g, ' ').trim();
  const memo = MEMO_PREFIX + eventId + ':' + pub + (clean ? ':' + clean : '');
  if (enc.encode(memo).length > MEMO_MAX_BYTES) throw new Error('Note is too long for one memo (512 bytes)');
  return memo;
}

export function paymentRequestForPass(ev, pub, note) {
  const memo = buildMemo(ev.id, pub, note);
  return { memo, uri: zip321(ev.addr, { amount: ev.amount, memo, message: 'ZecPass: ' + ev.name }) };
}

// ---------- organizer: guest list from memos ----------
/**
 * Extract passes for one event from any pasted text (memos copied from Zashi/Zingo,
 * a wallet CSV export, several memos at once). Duplicates are merged.
 */
export function parseGuestMemos(text, eventId) {
  const re = /ZECPASS:1:([0-9a-f]{8}):([A-Za-z0-9_-]{43})(?::([^\n\r]*))?/g;
  const out = new Map();
  let m, other = 0;
  while ((m = re.exec(text || ''))) {
    if (m[1] !== eventId) { other++; continue; }
    if (!out.has(m[2])) out.set(m[2], { pub: m[2], note: (m[3] || '').trim().slice(0, 400) });
  }
  return { passes: [...out.values()], otherEvents: other };
}

// ---------- door: challenge / response ----------
export function proofMessage(eventId, challenge) {
  return enc.encode(`ZecPass v1|${eventId}|${challenge}`);
}
export function newChallenge() { return randomId(12); }

export async function signChallenge(jwk, pub, eventId, challenge) {
  if (!/^[0-9a-f]{24}$/.test(challenge)) throw new Error('Challenge must be 24 hex characters');
  const key = await subtle.importKey('jwk', jwk, { name: 'Ed25519' }, false, ['sign']);
  const sig = new Uint8Array(await subtle.sign({ name: 'Ed25519' }, key, proofMessage(eventId, challenge)));
  return PROOF_PREFIX + [eventId, pub, challenge, b64urlEncode(sig)].join(':');
}

/**
 * Verify a door proof. guest: array of {pub}, used: Set of pubs already admitted.
 * Returns { ok, reason, pub }.
 */
export async function verifyProof(proof, { eventId, challenge, guests, used }) {
  const p = (proof || '').trim();
  if (!p.startsWith(PROOF_PREFIX)) return { ok: false, reason: 'Not a ZecPass proof' };
  const parts = p.slice(PROOF_PREFIX.length).split(':');
  if (parts.length !== 4) return { ok: false, reason: 'Malformed proof' };
  const [ev, pub, ch, sigB64] = parts;
  if (ev !== eventId) return { ok: false, reason: 'Pass is for another event' };
  if (ch !== challenge) return { ok: false, reason: 'Old or wrong challenge (replay blocked)' };
  if (!guests.some((g) => g.pub === pub)) return { ok: false, reason: 'Key is not on the paid guest list', pub };
  if (used && used.has(pub)) return { ok: false, reason: 'This pass was already used to enter', pub };
  let ok = false;
  try {
    const key = await subtle.importKey('raw', b64urlDecode(pub), { name: 'Ed25519' }, false, ['verify']);
    ok = await subtle.verify({ name: 'Ed25519' }, key, b64urlDecode(sigB64), proofMessage(ev, ch));
  } catch { ok = false; }
  if (!ok) return { ok: false, reason: 'Signature is invalid', pub };
  return { ok: true, reason: 'Access granted', pub };
}

// Short, human-friendly fingerprint of a pass key (for lists, never reveals identity).
export function passTag(pub) { return pub.slice(0, 4).toUpperCase() + '-' + pub.slice(4, 8).toUpperCase(); }

export { bech32mDecodeLong };
