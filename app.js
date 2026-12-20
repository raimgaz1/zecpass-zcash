// ZecPass UI. All logic lives in src/pass.js; this file only wires the page.
import qrcode from './vendor/qrcode.mjs';
import * as P from './src/pass.js';
import { describeUnified } from './src/ua.js';

// Example testnet Unified Address (Orchard + Sapling + transparent receivers taken from the
// official zcash-test-vectors, re-encoded with the testnet HRP). Replace with your own.
const DEMO_ADDR = 'utest1nqaarlf8ehmtateefnysz3a6mxvtl39cgvtmj68ngj9266vtk7efr936qp67cz4aywuy4cqss3pfu870hxmkruhmrzgetw2jq7dle6lvzrgsrckh2ugw4fehsyd7j66sy67x84hylx5rjg47qnkzztwf9zvce9v6je7ngd6j8mjh44knm2kj7u6c67nv20dk6hkhsfugd5t7jqlkjfm';
const DEMO_IVK = 'uivktest1csr90d2t3crsz48tf082k4avehnd2fpg3vzmnxnq6wda5g4tvjtwece8h3lckczh2f3fgpkhwfl8lf9nn2qzmkamjvyx0wf6rh990574vgux3laas9z80jk8ncekxqsddvk4pv07ramsqdxxvyhv0ehejqs5xcuvfwflf2c8664hpeqzntlc7yxpm4unj0cm49vmzqshjxy25sq66c338jg9483pckp4rd6sfsczqek2qdgdavsw6';

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Storage that survives sandboxed iframes without localStorage.
const mem = {};
const store = {
  get(k, d) { try { const v = localStorage.getItem('zecpass:' + k); return v ? JSON.parse(v) : d; } catch { return k in mem ? mem[k] : d; } },
  set(k, v) { try { localStorage.setItem('zecpass:' + k, JSON.stringify(v)); } catch { mem[k] = v; } },
};

function qr(el, text) {
  const q = qrcode(0, 'M'); q.addData(text, 'Byte'); q.make();
  el.innerHTML = q.createSvgTag({ cellSize: 4, margin: 0, scalable: true });
}
async function copy(text, btn) {
  try { await navigator.clipboard.writeText(text); } catch {}
  const t = btn.textContent; btn.textContent = 'Copied'; setTimeout(() => (btn.textContent = t), 1200);
}

// ---------- tabs ----------
function show(tab) {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.id === tab));
  if (tab === 'guests') renderGuests();
  if (tab === 'door') renderDoorStats();
}
document.querySelectorAll('#tabs button').forEach((b) => (b.onclick = () => show(b.dataset.tab)));

// ---------- state ----------
let orgEvent = store.get('orgEvent', null);   // the organizer's own event
let attEvent = null;                          // event the attendee is looking at
let challenge = P.newChallenge();

// ---------- 1 organizer ----------
$('evAddr').value = DEMO_ADDR;
function renderAddrInfo() {
  const r = P.checkOrganizerAddress($('evAddr').value);
  const el = $('addrInfo');
  el.className = 'info ' + (r.ok ? 'ok' : 'bad');
  el.innerHTML = r.ok
    ? `✓ Valid ${r.network} ${r.type === 'unified' ? 'Unified Address' : 'Sapling address'} · receivers: ${r.pools.map((p) => `<span class="pill ${p === 'Orchard' || p === 'Sapling' ? 'ok' : ''}">${esc(p)}</span>`).join('')}${r.network === 'mainnet' ? '<br>⚠ Mainnet: real money. Use testnet for trials.' : ''}`
    : '✗ ' + esc(r.error);
}
$('evAddr').oninput = renderAddrInfo; renderAddrInfo();

function renderOrg() {
  if (!orgEvent) return;
  $('evOut').classList.remove('hidden');
  const link = P.eventToLink(orgEvent, location.href.split('#')[0]);
  $('evLink').value = link; $('evIdShow').textContent = orgEvent.id;
}
$('btnCreate').onclick = () => {
  try {
    orgEvent = P.makeEvent({ name: $('evName').value, addr: $('evAddr').value, amount: $('evAmount').value.trim() });
    store.set('orgEvent', orgEvent); store.set('guestText', ''); store.set('used', []);
    renderOrg(); openAttendee(orgEvent);
  } catch (e) { $('addrInfo').className = 'info bad'; $('addrInfo').textContent = '✗ ' + e.message; }
};
$('btnCopyLink').onclick = (e) => copy($('evLink').value, e.target);

// ---------- 2 attendee ----------
function myPasses() { return store.get('passes', {}); }
function openAttendee(ev) {
  attEvent = ev;
  $('attNoEvent').classList.add('hidden'); $('attEvent').classList.remove('hidden');
  $('attEvName').textContent = ev.name; $('attEvAmount').textContent = ev.amount;
  $('attEvAddr').textContent = ev.addr.slice(0, 18) + '…' + ev.addr.slice(-8);
  const mine = myPasses()[ev.id];
  if (mine) renderPay(mine); else { $('attPay').classList.add('hidden'); $('attProve').classList.add('hidden'); }
}
function renderPay(pass) {
  const req = P.paymentRequestForPass(attEvent, pass.pub, pass.note);
  $('attPay').classList.remove('hidden'); $('attProve').classList.remove('hidden');
  $('attTag').textContent = P.passTag(pass.pub);
  $('attMemo').textContent = req.memo;
  $('payLink').href = req.uri;
  $('btnCopyUri').onclick = (e) => copy(req.uri, e.target);
  $('btnSimPay').onclick = () => {
    // Stands in for "the payment arrived in the organizer's shielded wallet with this memo".
    const t = store.get('guestText', '');
    store.set('guestText', (t ? t + '\n' : '') + req.memo);
    $('btnSimPay').textContent = '✓ Memo delivered to the organizer (simulated)';
  };
  qr($('qrPay'), req.uri);
  $('btnPass').textContent = 'My pass is ready';
  $('btnPass').disabled = true;
}
$('btnPass').onclick = async () => {
  try {
    const k = await P.newPassKeys();
    const pass = { pub: k.pub, jwk: k.jwk, note: $('attNote').value, event: attEvent };
    P.buildMemo(attEvent.id, pass.pub, pass.note); // size check
    const all = myPasses(); all[attEvent.id] = pass; store.set('passes', all);
    renderPay(pass);
  } catch (e) { $('attErr').textContent = '✗ ' + e.message; }
};
$('btnSign').onclick = async () => {
  const pass = myPasses()[attEvent.id];
  try {
    const proof = await P.signChallenge(pass.jwk, pass.pub, attEvent.id, $('attChallenge').value.trim().toLowerCase());
    $('proofOut').classList.remove('hidden'); $('proofText').textContent = proof; qr($('qrProof'), proof);
    $('btnCopyProof').onclick = (e) => copy(proof, e.target);
    store.set('lastProof', proof); $('attErr').textContent = '';
  } catch (e) { $('attErr').textContent = '✗ ' + e.message; }
};

// ---------- 3 guest list ----------
function renderGuests() {
  $('glText').value = store.get('guestText', '');
  if (!orgEvent) { $('glEvent').textContent = 'Create an event first (step 1).'; $('glOut').innerHTML = ''; return; }
  $('glEvent').innerHTML = `Event <b>${esc(orgEvent.name)}</b> · <code>${orgEvent.id}</code>`;
  const { passes, otherEvents } = P.parseGuestMemos($('glText').value, orgEvent.id);
  const used = new Set(store.get('used', []));
  $('glOut').innerHTML = `<p><b>${passes.length}</b> paid pass${passes.length === 1 ? '' : 'es'}${otherEvents ? ` · ${otherEvents} memo(s) for other events ignored` : ''}</p>` +
    (passes.length ? `<table><tr><th>Pass</th><th>Private note</th><th>Status</th></tr>${passes.map((p) =>
      `<tr><td class="mono">${P.passTag(p.pub)}</td><td>${esc(p.note || '—')}</td><td>${used.has(p.pub) ? '<span class="pill ok">entered</span>' : 'not yet'}</td></tr>`).join('')}</table>
      <p class="hint">No names, phones or wallet addresses: the organizer only knows that someone paid.</p>` : '');
}
$('btnImport').onclick = () => { store.set('guestText', $('glText').value); renderGuests(); };

// ---------- 4 door ----------
function newCh() {
  challenge = P.newChallenge();
  $('doorChallenge').textContent = challenge.match(/.{4}/g).join(' ');
  qr($('qrChallenge'), challenge);
}
$('btnNewCh').onclick = newCh;
function renderDoorStats() {
  if (!orgEvent) { $('doorStats').textContent = 'Create an event first (step 1).'; return; }
  const { passes } = P.parseGuestMemos(store.get('guestText', ''), orgEvent.id);
  $('doorStats').textContent = `${passes.length} paid · ${store.get('used', []).length} entered · event ${orgEvent.id}`;
}
$('btnVerify').onclick = async () => {
  const el = $('doorResult'); el.classList.remove('hidden');
  if (!orgEvent) { el.className = 'result bad'; el.textContent = 'Create an event first'; return; }
  const guests = P.parseGuestMemos(store.get('guestText', ''), orgEvent.id).passes;
  const used = new Set(store.get('used', []));
  const r = await P.verifyProof($('doorProof').value, { eventId: orgEvent.id, challenge, guests, used });
  el.className = 'result ' + (r.ok ? 'ok' : 'bad');
  el.innerHTML = (r.ok ? '✓ ' : '✗ ') + esc(r.reason) + (r.pub ? `<small>Pass ${P.passTag(r.pub)}</small>` : '');
  if (r.ok) { used.add(r.pub); store.set('used', [...used]); newCh(); }
  renderDoorStats();
};
// Optional camera scan where the browser has BarcodeDetector (Chrome on Android, etc.).
if ('BarcodeDetector' in window) {
  $('btnScan').classList.remove('hidden');
  $('btnScan').onclick = async () => {
    const v = $('scanVideo'); v.classList.remove('hidden');
    let stream;
    try { stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } }); }
    catch { v.classList.add('hidden'); $('doorProof').placeholder = 'Camera is not available here: paste the proof'; return; }
    v.srcObject = stream; await v.play();
    const det = new window.BarcodeDetector({ formats: ['qr_code'] });
    const tick = async () => {
      const codes = await det.detect(v).catch(() => []);
      const hit = codes.find((c) => c.rawValue.startsWith(P.PROOF_PREFIX));
      if (hit) { $('doorProof').value = hit.rawValue; stream.getTracks().forEach((t) => t.stop()); v.classList.add('hidden'); $('btnVerify').click(); }
      else requestAnimationFrame(tick);
    };
    tick();
  };
}

// ---------- key checker ----------
$('btnKeyDemo').onclick = () => { $('keyText').value = DEMO_IVK; $('btnKey').click(); };
$('btnKey').onclick = () => {
  const r = P.checkViewingKey($('keyText').value);
  $('keyOut').innerHTML = r.ok
    ? `<div class="info ok">✓ <b>${r.kind === 'ivk' ? 'Unified Incoming Viewing Key' : 'Unified Full Viewing Key'}</b> (${r.network})<br>Components: ${describeUnified($('keyText').value.trim()).map((p) => `<span class="pill">${esc(p)}</span>`).join('')}<br>${esc(r.can)}${r.recommended ? '<br>👍 Good choice to give door volunteers.' : '<br>Tip: an incoming viewing key reveals less; prefer it for door staff.'}</div>`
    : `<div class="info bad">${r.danger ? '⛔ ' : '✗ '}${esc(r.error)}</div>`;
};

// ---------- boot ----------
newCh();
renderOrg();
try {
  const ev = P.eventFromLink(location.hash);
  if (ev) { openAttendee(ev); show('att'); }
  else if (orgEvent) openAttendee(orgEvent);
} catch (e) { $('attNoEvent').textContent = 'Bad event link: ' + e.message; show('att'); }
