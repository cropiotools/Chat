# Project state

Last updated: 2026-12-13
Current phase: Phases 1A–5 complete & verified (`30/30` pytest + Playwright `/review-ui` on `S01`–`S18`, `S16b` + `bandit` + `pip-audit`); ready for Phase 6 (Launch sign-off) or Phase 7 (Calls `S19` / Voice Notes) per owner priority.
Branch: `main`

## Done
- **Phase 1A & 1B:** Root `venv/` (Python 3.11.9, pinned deps, `pip-audit` clean), `wsgi.py` Waitress entrypoint, SQLAlchemy models + Alembic migrations (`0001`–`0005`), central `@require_auth`, uniform 404, strict headers, Signed Entry Token gate, server-side `__Host-sid` sessions (rotation + step-up), `flask create-owner` & `purge-expired`, passkeys (`/enroll`, `/signin`), invite join (`/join`, `/waiting`), and Owner Control Panel (`S12`, `S13`, `S14`).
- **Phase 2 (E2EE Messaging & Discreet Mode):** Vendored `libsodium-wrappers@0.8.4` (`ISC`), `crypto.js` (Ed25519/X25519 + XChaCha20-Poly1305 padded fan-out + encrypted IndexedDB cache), signed `device_lists` (`FR-07`), prekeys/key-bundles, `/v1/messages`, `/v1/messages/delete`, `/v1/messages/clear`, `/v1/receipts`, `/v1/stream` SSE + Socket.IO `/v1/realtime`, 3-state delivery/read ticks, online/offline presence, pin/unpin (`24h`/`7d`/`always`), 1s hold emoji reactions, clickable scanned/secured links + PWA `share_target`, non-disruptive smart scroll with unread pill, 30m message edit, custom display aliases, and screens `S06`, `S07`, `S08`, `S09`, `S15`, `S18`.
- **Phase 3 (Device Trust & Multi-Device):** 2nd-device paired login -> `/devices/add` (`S11`, 2-min 6-digit code) -> `/devices` (`S10`, step-up approve & revoke, 5-min setup links), plus `/v1/sessions` & session revocation (`O-03`), and automatic E2EE own-device `history_sync`.
- **Phase 4 & Zero-Loss Cloud Vault:** Chunked AEAD attachments (`app/attachments/`, 100 MB cap, `G4` error states), PostgreSQL-backed encrypted backups + 24-word recovery key (`S16` `/settings/recovery`, `S16b` `/restore`), disappearing messages (`0002_disappearing_messages.py`, `0/1h/1d/7d`, `G1`), step-up metadata export & self-delete (`S17` `/settings/account`), plus Personal E2EE Key Vault (`/v1/vault`, HKDF passphrase Office/any-device chat login, Passkey-only step-up, auto PG `kind=vault` backups).
- **Phase 5 (Hardening & UI Review):**
  - Fixed Socket.IO initialization order in `app/__init__.py` (blueprints imported before `socketio.init_app` so `@socketio.on` handlers register on every `create_app()` instance).
  - Added content-free operational monitoring endpoint `GET /v1/ops/health` (`FR-14`, owner-only, `touch_idle=False`) + `ops_http_5xx_count`.
  - Fixed mobile/responsive CSS (`app/static/css/app.css`) eliminating `390px` horizontal overflow on `S02`/`S18-expired` and raising compact buttons/auth footer links/close/jump targets to `>=44px`.
  - Playwright Chromium headless `/review-ui` verified across `390x844`, `820x1024`, `1440x900` (light & dark) on `S01`–`S18` and `S16b`: zero overflow, zero external requests, zero missing icons/names, `>=44px` touch targets, `4.5:1`/`3:1` contrast, interactive `S15` dark toggle passed.
  - `pytest` `30/30` passed in `44.03s` on PostgreSQL (`messenger_test`), including `tests/test_phase5_hardening.py` (`M-05`, `H-01`/`H-02`, `H-03` Node ESM backup restore & tamper drill, `H-04`). `bandit` exit `0`, `pip-audit` `No known vulnerabilities found`.

## In progress / Pending verification
- Manual real-iPhone check of discreet tap reveal (`S06`) and third-party human penetration test (if desired before sensitive production use).
- Phase 6 Launch sign-off: owner confirmation on pending items in `DECISIONS.md` (custom domain, owner-delete room rule, alerts, residual-risk notice `H-05`).
- Phase 7 (`C-01`, `S19` Calls / optional E2EE Voice Notes) awaiting owner decision after Phase 5/6.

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
