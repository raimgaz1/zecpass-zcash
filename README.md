# ZecPass — anonymous access passes on Zcash

**Category:** Identity, Access & Communication · **License:** MIT · **Team:** Raim Gaziev (solo)

Pay for an event, a club or a community chat privately with Zcash, then get in by **proving you own the pass**, not by showing your name, phone number or wallet address.

## The problem
Event tickets, club memberships and gated chats collect personal data: name, phone, email, often a photo of an ID. That list of people leaks, gets sold, or simply exists when it doesn't need to. Paying with a transparent blockchain is worse: anyone can see who paid whom.

## How ZecPass works
1. **Organizer** creates an event with a *shielded* Zcash address (Unified or Sapling) and a price. ZecPass checks the address offline (ZIP-316 decoding, see below) and refuses transparent addresses, because memos only exist in shielded pools. The organizer shares one link.
2. **Attendee** opens the link. Their browser creates a fresh **Ed25519 key pair**. The public key goes into the memo of a **ZIP-321 payment request** (`zcash:` URI + QR):
   `ZECPASS:1:<eventId>:<publicKey>[:optional private note]`
   They pay with any ZIP-321 wallet (Zashi, Zingo, YWallet). Zcash encrypts the amount, sender and memo; only the organizer can read it. The private key never leaves the phone.
3. **Organizer** copies the memos of incoming payments from the wallet and pastes them into ZecPass → a **guest list of public keys**. No names, phones or addresses. Optional notes (e.g. "vegetarian") travel encrypted inside the memo: a private one-way channel from guest to organizer.
4. **Door check.** The door shows a random challenge (text + QR). The guest's phone signs `ZecPass v1|<eventId>|<challenge>`. The door verifies: key is on the paid list, signature is valid, pass not used yet. A screenshot of an old proof fails (fresh challenge every time), a stranger's key fails, and each pass enters once.
5. **Door volunteers don't need the organizer's wallet.** The *viewing-key checker* decodes a Unified Full or Incoming Viewing Key and explains what it can do. The organizer can give volunteers a **Unified Incoming Viewing Key** for a watch-only wallet: they see incoming memos (the guest list) but can never spend. ZecPass refuses anything that looks like a spending key or seed phrase.

The same proof works for "Sign in with ZecPass" on a website or a gated Telegram/Discord bot: the verifier only needs the list of public keys from the memos.

## Zcash integration
- **Shielded memos (ZIP-302)** carry the credential: a 32-byte Ed25519 public key plus an optional note, ≤ 512 bytes, encrypted to the organizer by the Zcash protocol.
- **ZIP-321 payment requests**: `zcash:<addr>?amount=…&memo=<base64url>&message=…`, checked against the ZIP-321 spec example encoding in tests. Works with any ZIP-321 wallet.
- **ZIP-316 Unified Addresses and viewing keys, decoded from scratch** (`src/ua.js`, no dependencies): Bech32m without the 90-character limit, **F4Jumble** (built on our own **BLAKE2b with personalization**), HRP padding check, CompactSize TLV parsing and ZIP-316 validity rules (ordering, lengths, P2PKH/P2SH exclusivity). It shows which receivers an address has (Orchard, Sapling, transparent) and which components a UFVK/UIVK has. Verified against the **official zcash-test-vectors** (F4Jumble incl. 4 MB long vectors, Unified Addresses, UFVKs, UIVKs).
- **Sapling addresses** are checked with the Bech32 checksum and length (43 bytes).
- **Viewing keys** are the selective-disclosure story: give the door team read access to the guest list without giving them money.

## What stays private
| Who | Sees |
|---|---|
| Blockchain observers | Nothing: amount, sender, receiver and memo are shielded |
| Organizer | That *someone* paid, the public key and the optional note. Not the payer's address (shielded), name or phone |
| Door volunteer | A pass tag like `CGJJ-0S9U`, "paid / already entered" |
| ZecPass server | Nothing. The app is static and runs in the browser; it never asks for spending keys or seeds |

## Run it
Requirements: Node.js 20+ (for the server and tests) and a modern browser (Ed25519 in WebCrypto: recent Chrome, Edge, Firefox or Safari). No dependencies to install.
```bash
npm start          # http://localhost:8080  (or serve the folder with any static server)
npm test           # 59 tests
```
Deploy anywhere static: GitHub Pages (root folder), or Render as a Node web service with start command `node server.mjs` and health check `/healthz`.

Use **testnet** (TAZ from the testnet faucet). The default address in the form is an example testnet Unified Address built from official test-vector receivers; replace it with your own testnet address from Zashi or Zingo. The "simulate payment" button exists only so the flow can be shown without a wallet; in real use the memo comes from the organizer's wallet.

## Tests
`node --test test/*.test.mjs` — 59 passing:
- BLAKE2b known answers (incl. personalization and keyed), F4Jumble official vectors both ways, including the two long vectors (3.2 MB and 4 MB)
- Bech32m long strings, single-character errors caught
- Official Unified Address, UFVK and UIVK vectors decoded byte-for-byte and re-encoded; invalid encodings rejected
- ZIP-321 URI encoding (spec example), memo size limit, amount rules
- Full flow: pass → memo → guest list → signed door proof; replay, double entry, unpaid key and forged signature all rejected

## Limitations
- Memos are copied from the organizer's wallet by hand. Automatic reading would need lightwalletd and note decryption with a viewing key; we kept keys out of the browser for this version.
- The attendee's key lives in the browser's localStorage. Clearing the browser loses the pass (backup/export is next).
- Camera scanning uses the browser's BarcodeDetector where available; otherwise proofs are pasted.
- Revision-1 Unified encodings (ZIP-316 rev 1 metadata) are parsed but have no official test vectors yet.
- One proof format, one event per pass; no revocation list yet.

## What was built during the event, and use of AI
- **Before the event:** nothing for this project.
- **During Build Weekend:** all code in this repository.
- **AI tools:** the code, tests and this README were written with major help from Claude (Anthropic), from Raim's idea and requirements: private access for events and communities without collecting personal data. Raim reviewed and tested the app and can explain how it works (`docs/how-it-works-ru.md`).
- **Third-party code:** `vendor/qrcode.mjs` — qrcode-generator by Kazuhiko Arase, MIT. Test vectors subset from `zcash/zcash-test-vectors` (MIT/Apache-2.0), sources noted in `test/vectors.json`.
