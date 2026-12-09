# Project state

Last updated: 2026-12-09
Current phase: Phases 1A–4 + Railway deployment + Personal E2EE Key Vault / HKDF Office Passphrase Login + PostgreSQL Persistent Backups built & verified (`25/25` pytest + `bandit`); ready for Phase 5 (`/review-ui`).
Branch: `main` (pushed to `origin/main`)

## Done
- **Phase 1A & 1B:** Root `venv/` (Python 3.11.9, pinned deps, `pip-audit` clean), `wsgi.py` Waitress entrypoint, 14 SQLAlchemy models, Alembic migrations (`0001_initial_schema`, `0002_disappearing_messages`, `0003_vault_and_db_backups`), central `@require_auth`, uniform 404, strict headers, Signed Entry Token gate, server-side `__Host-sid` sessions (rotation + step-up), `flask create-owner` & `purge-expired`, passkeys (`/enroll`, `/signin`), invite join (`/join`, `/waiting`), and Owner Control Panel (`S12`, `S13`, `S14`).
- **Phase 2 (E2EE Messaging & Discreet Mode):** Vendored `libsodium-wrappers@0.8.4` (`ISC`) in `app/static/vendor/sodium/`, `crypto.js` (Ed25519/X25519 + XChaCha20-Poly1305 padded fan-out envelopes + encrypted IndexedDB cache), signed `device_lists` (`FR-07`), prekeys/key-bundles, `/v1/messages`, `/v1/messages/delete`, & `/v1/receipts`, Socket.IO `/v1/realtime`, and screens `S06` (`chat.html`), `S07` (`verify.html`), `S08` (`lock.html`), `S09` (`panic.html`, `Esc` twice), `S15` (`settings/index.html`), `S18` (`states/state.html`).
- **Phase 3 (Device Trust & Multi-Device):** 2nd-device paired login -> `/devices/add` (`S11`, 2-min 6-digit code) -> `/devices` (`S10`, step-up approve & revoke, 5-min setup links), plus `/v1/sessions` & session revocation (`O-03`), and automatic E2EE own-device `history_sync`.
- **Phase 4 & Zero-Loss Cloud Vault:** Chunked AEAD attachments (`app/attachments/`, 100 MB DB/server cap, `G4` error states), PostgreSQL-backed encrypted backups + 24-word recovery key (`S16` `/settings/recovery`, `S16b` `/restore`), disappearing messages (`0002_disappearing_messages.py`, `0/1h/1d/7d`, `G1`), step-up metadata export & self-delete (`S17` `/settings/account`), plus Personal E2EE Key Vault (`/v1/vault`, HKDF-split 1-passphrase Office/any-device chat login on `/v1/auth/passphrase`, Passkey-only step-up on sensitive actions, and auto PostgreSQL `kind=vault` history sync).
- **Tests:** 25/25 `pytest` tests passed in 20.35s against PostgreSQL 18 (`messenger_test`), Node.js ESM `crypto.js` vault check passed (`NODE_VAULT_CRYPTO_OK`), and `bandit -r app wsgi.py -q` exited 0.

## In progress / Pending verification
- Phase 5: Install Playwright browser (`playwright install chromium`) and run `/review-ui` across 390, 820, 1440 px (light & dark) on `S01`–`S18` + `S16b`.
- Add automated Socket.IO `/v1/realtime` connect/disconnect test (`M-05`).
- Owner confirmation on pending items in `DECISIONS.md` (hosting, domain, `S17` owner-delete room rule).

## Do-not-break list
- Uniform 404 for unauthenticated/unapproved/revoked requests
- Two-account DB invariant (`accounts_one_per_role`)
- Server-only ciphertext/metadata storage (never plaintext messages, files, keys, or recovery phrases)
- Owner panel never shows chat content
- `lock` / `panic` / `404` show zero product or person names

## Environment
- Python 3.11.9 in `venv/` (`.\venv\Scripts\python.exe`)
- PostgreSQL 18.0 (`messenger` dev DB, `messenger_test` test DB)
- Run migrations: `.\venv\Scripts\flask.exe --app app db upgrade`
- Run tests: `$env:TEST_DATABASE_URL = ...; .\venv\Scripts\python.exe -m pytest -v`
- Run server: `.\venv\Scripts\python.exe wsgi.py`
