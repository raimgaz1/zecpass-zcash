# ZecPass: тексты для сдачи / submission texts

Подставь вместо `<...>` свои ссылки. Replace `<...>` with your links.

- `<REPO_URL>`: ссылка на GitHub-репозиторий, например https://github.com/<you>/zecpass
- `<COMMIT>`: хеш последнего коммита (на GitHub: вкладка Commits, кнопка копирования рядом с коммитом)
- `<DEMO_URL>`: ссылка на живое демо (GitHub Pages или Render), если сделаешь
- `<VIDEO_URL>`: ссылка на ролик (Telegram-сообщение с видео или YouTube unlisted)

---

## 1. Пост в Telegram, тема «Zcash Build Weekend Submissions»

Прикрепи к посту файл `demo/zecpass-demo.mp4` (2:09) и вставь текст.

### Русский

🎟 **ZecPass: анонимные пропуска на мероприятия через Zcash**
Категория: **Identity, Access & Communication**

Билеты и закрытые клубы собирают имя, телефон, иногда паспорт. ZecPass убирает это: гость платит в Zcash, а на входе доказывает, что пропуск его, не показывая ни имени, ни телефона, ни адреса кошелька.

Как работает:
1. Организатор создаёт событие с shielded-адресом (Unified или Sapling). ZecPass сам декодирует адрес по ZIP-316 и не принимает прозрачные адреса.
2. Телефон гостя создаёт ключ Ed25519. Публичный ключ уходит в зашифрованное мемо платежа ZIP-321, приватный остаётся на телефоне.
3. Организатор вставляет мемо из кошелька и получает список гостей: только ключи, без имён.
4. На входе гость подписывает случайный вызов. Повтор старого доказательства и второй вход по тому же пропуску отклоняются.
5. Волонтёрам на входе хватает Unified Incoming Viewing Key: видят мемо, тратить не могут.

Что внутри: свой декодер ZIP-316 (Bech32m, F4Jumble, BLAKE2b) без зависимостей, проверен на официальных zcash-test-vectors, 59 тестов. Всё работает в браузере, сервер ничего не хранит. Только testnet и ZIP-321, реальные деньги не нужны.

Репозиторий: <REPO_URL>
Коммит: <COMMIT>
Демо: <DEMO_URL>
Лицензия MIT. Команда: Раим Газиев (соло). Код писал вместе с ИИ (Claude), подробности в README, раздел «use of AI».

### English

🎟 **ZecPass: anonymous event & club passes on Zcash**
Category: **Identity, Access & Communication**

Tickets and gated clubs collect names, phone numbers, sometimes IDs. ZecPass removes that: the guest pays with Zcash and at the door proves they own the pass, without showing a name, phone number or wallet address.

How it works:
1. The organizer creates an event with a shielded address (Unified or Sapling). ZecPass decodes it per ZIP-316 and refuses transparent addresses.
2. The guest's phone creates an Ed25519 key. The public key goes into the encrypted memo of a ZIP-321 payment; the private key stays on the phone.
3. The organizer pastes the memos from the wallet and gets a guest list of keys, with no names.
4. At the door the guest signs a fresh challenge. Replayed proofs and a second entry on the same pass are rejected.
5. Door volunteers only need a Unified Incoming Viewing Key: they see memos and can never spend.

Under the hood: a dependency-free ZIP-316 decoder (Bech32m, F4Jumble, BLAKE2b) checked against the official zcash-test-vectors, 59 tests. Everything runs in the browser; the server stores nothing. Testnet and ZIP-321 only, no real funds.

Repo: <REPO_URL>
Commit: <COMMIT>
Demo: <DEMO_URL>
MIT license. Team: Raim Gaziev (solo). Built with AI assistance (Claude); details in the README, section "use of AI".

---

## 2. Ответы для формы / form answers

Поля формы могут называться иначе; бери подходящий ответ. Field names may differ; pick the matching answer.

**Project name:** ZecPass

**Category:** Identity, Access & Communication

**Challenge:** none (нет)

**Team / participants:** Raim Gaziev (solo)

**Repository:** <REPO_URL>

**Commit hash:** <COMMIT>

**Demo video:** <VIDEO_URL>

**Live demo (optional):** <DEMO_URL>

**One-line description (EN):** Anonymous event and club passes: pay with a shielded Zcash memo, get in by signing a challenge, with no names, phones or wallet addresses.

**Одной строкой (RU):** Анонимные пропуска: оплата через shielded-мемо Zcash, вход по подписи вызова, без имён, телефонов и адресов кошелька.

**Description (EN):**
ZecPass turns a shielded Zcash payment into an anonymous access credential. The attendee's browser makes an Ed25519 key pair and puts only the public key into the memo of a ZIP-321 payment request. The organizer pastes incoming memos into ZecPass and gets a guest list of public keys. At the door the guest signs a random challenge; ZecPass checks the key is on the paid list, the signature is valid and the pass was not used, so screenshots and second entries fail. Door volunteers can get a Unified Incoming Viewing Key instead of the wallet. The app is static, runs fully in the browser and never asks for spending keys or seeds.

**How does it use Zcash? (EN):**
- ZIP-302 shielded memos carry the credential (public key and an optional private note), encrypted to the organizer.
- ZIP-321 payment request URIs and QR codes, compatible with Zashi, Zingo and YWallet; encoding checked against the ZIP-321 spec example.
- ZIP-316 Unified Addresses and viewing keys decoded from scratch (Bech32m, F4Jumble, BLAKE2b with personalization, TLV parsing), tested against the official zcash-test-vectors.
- Transparent addresses are refused because they cannot carry memos; the viewing-key checker recommends a UIVK for door volunteers and refuses spending keys.

**What works / limitations (EN):**
Works end to end in the browser on testnet: create event, payment request with memo, guest list from memos, door check with replay protection, viewing-key checker. Limitation: the organizer copies memos from the wallet by hand (there is no light-client sync yet); the "simulate payment" button exists only for the demo.

**Use of AI (EN):**
I built ZecPass during the event with Claude (Anthropic) as a coding assistant. AI wrote most of the code under my direction: the ZIP-316 decoder (BLAKE2b, F4Jumble, Bech32m), the pass protocol, the UI and the tests, plus drafts of the README and this text. I chose the idea and the design, checked the code against the ZIP specs and the official test vectors (59 tests pass), and can explain every part of it.

**Использование ИИ (RU):**
Я сделал ZecPass во время хакатона вместе с Claude (Anthropic). ИИ написал большую часть кода по моим указаниям: декодер ZIP-316 (BLAKE2b, F4Jumble, Bech32m), протокол пропусков, интерфейс и тесты, а также черновики README и этого текста. Идею и устройство выбрал я, код проверен по спецификациям ZIP и официальным тестовым векторам (59 тестов проходят), и я могу объяснить каждую часть.

---

## 3. Как выложить на GitHub (5 минут)

1. На github.com нажми **New repository**, имя `zecpass`, Public, без README.
2. Нажми **uploading an existing file** и перетащи всё содержимое папки `identity` (файлы и папки `src`, `test`, `vendor`, `docs`, `demo`).
3. Внизу нажми **Commit changes**. Хеш коммита возьми во вкладке **Commits**.
4. Живое демо: **Settings → Pages → Deploy from a branch → main / (root) → Save**. Через минуту появится ссылка вида `https://<you>.github.io/zecpass/`. Это и есть `<DEMO_URL>`.
