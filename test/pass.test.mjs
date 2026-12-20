import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as P from '../src/pass.js';

const SAPLING_TEST = 'ztestsapling10yy2ex5dcqkclhc7z7yrnjq2z6feyjad56ptwlfgmy77dmaqqrl9gyhprdx59qgmsnyfska2kez'; // ZIP-321 example
const UA_TEST = 'utest1nqaarlf8ehmtateefnysz3a6mxvtl39cgvtmj68ngj9266vtk7efr936qp67cz4aywuy4cqss3pfu870hxmkruhmrzgetw2jq7dle6lvzrgsrckh2ugw4fehsyd7j66sy67x84hylx5rjg47qnkzztwf9zvce9v6je7ngd6j8mjh44knm2kj7u6c67nv20dk6hkhsfugd5t7jqlkjfm';

test('organizer address: shielded accepted, transparent and broken refused', () => {
  assert.deepEqual(P.checkOrganizerAddress(SAPLING_TEST).pools, ['Sapling']);
  const ua = P.checkOrganizerAddress(UA_TEST);
  assert.equal(ua.ok, true); assert.equal(ua.network, 'testnet');
  assert.deepEqual(ua.pools.sort(), ['Orchard', 'Sapling', 'Transparent P2PKH']);
  assert.equal(P.checkOrganizerAddress('tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU').ok, false);
  assert.equal(P.checkOrganizerAddress(SAPLING_TEST.slice(0, -1) + 'q').ok, false);
  assert.equal(P.checkOrganizerAddress(UA_TEST.slice(0, -2) + 'qq').ok, false);
});

test('ZIP-321 URI with base64url memo, matches spec example encoding', () => {
  // ZIP-321 test vector 1 memo: "This is a simple memo." -> VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg
  const uri = P.zip321(SAPLING_TEST, { amount: '1', memo: 'This is a simple memo.', message: 'Thank you for your purchase' });
  assert.equal(uri, `zcash:${SAPLING_TEST}?amount=1&memo=VGhpcyBpcyBhIHNpbXBsZSBtZW1vLg&message=Thank%20you%20for%20your%20purchase`);
  assert.throws(() => P.zip321(SAPLING_TEST, { memo: 'x'.repeat(513) }), /max 512/);
  assert.throws(() => P.zip321(SAPLING_TEST, { amount: '0.123456789' }));
});

test('event link round trip and validation', () => {
  const ev = P.makeEvent({ name: 'Meetup', addr: UA_TEST, amount: '0.001' });
  assert.match(ev.id, /^[0-9a-f]{8}$/);
  assert.deepEqual(P.eventFromLink(P.eventToLink(ev, 'https://x/')), ev);
  assert.throws(() => P.makeEvent({ name: 'x', addr: 'tmEZhbWHTpdKMw5it8YDspUXSMGQyFwovpU', amount: '1' }));
  assert.throws(() => P.makeEvent({ name: 'x', addr: UA_TEST, amount: '-1' }));
});

test('full flow: pass -> memo -> guest list -> door proof, replay and reuse blocked', async () => {
  const ev = P.makeEvent({ name: 'Meetup', addr: UA_TEST, amount: '0.001' });
  const alice = await P.newPassKeys();
  const bob = await P.newPassKeys();
  const stranger = await P.newPassKeys();
  const a = P.paymentRequestForPass(ev, alice.pub, 'vegetarian');
  const b = P.paymentRequestForPass(ev, bob.pub);
  assert.ok(a.uri.startsWith('zcash:' + UA_TEST + '?amount=0.001&memo='));
  // Organizer pastes memos (with noise, duplicates and another event's memo).
  const pasted = `wallet export\n${a.memo}\n${b.memo}\n${a.memo}\nZECPASS:1:deadbeef:${stranger.pub}`;
  const { passes, otherEvents } = P.parseGuestMemos(pasted, ev.id);
  assert.equal(passes.length, 2); assert.equal(otherEvents, 1);
  assert.equal(passes.find((p) => p.pub === alice.pub).note, 'vegetarian');

  const used = new Set();
  const ch = P.newChallenge();
  const proof = await P.signChallenge(alice.jwk, alice.pub, ev.id, ch);
  const ok = await P.verifyProof(proof, { eventId: ev.id, challenge: ch, guests: passes, used });
  assert.equal(ok.ok, true); used.add(ok.pub);

  // replay of the same proof against a new challenge
  const ch2 = P.newChallenge();
  assert.match((await P.verifyProof(proof, { eventId: ev.id, challenge: ch2, guests: passes, used })).reason, /replay/);
  // same pass, fresh signature, second entry
  const again = await P.signChallenge(alice.jwk, alice.pub, ev.id, ch2);
  assert.match((await P.verifyProof(again, { eventId: ev.id, challenge: ch2, guests: passes, used })).reason, /already used/);
  // unpaid key
  const s = await P.signChallenge(stranger.jwk, stranger.pub, ev.id, ch2);
  assert.match((await P.verifyProof(s, { eventId: ev.id, challenge: ch2, guests: passes, used })).reason, /not on the paid/);
  // forged: bob's key with alice's signature
  const forged = again.replace(alice.pub, bob.pub);
  assert.match((await P.verifyProof(forged, { eventId: ev.id, challenge: ch2, guests: passes, used })).reason, /invalid/);
  // bob enters fine
  const bp = await P.signChallenge(bob.jwk, bob.pub, ev.id, ch2);
  assert.equal((await P.verifyProof(bp, { eventId: ev.id, challenge: ch2, guests: passes, used })).ok, true);
});

test('viewing-key checker refuses spending keys and seed phrases', () => {
  assert.equal(P.checkViewingKey('secret-extended-key-test1qqqq').danger, true);
  assert.equal(P.checkViewingKey('abandon '.repeat(24).trim()).danger, true);
  assert.equal(P.checkViewingKey(UA_TEST).ok, false);
});
