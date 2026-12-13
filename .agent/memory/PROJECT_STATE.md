# Project state

Last updated: 2026-12-13
Current phase: Phases 1A–5 & Phase 7 (E2EE Voice/Video/Screen-Share Calling + Simultaneous Mini-Bar Chat + Call History) complete & verified (`34/34` pytest + two-browser Playwright WebRTC E2E + `bandit` + `pip-audit`); Phase 6 Launch sign-off deferred per owner decision.
Branch: `main`

## Done
- **Phase 1A & 1B:** Root `venv/` (Python 3.11.9, pinned deps, `pip-audit` clean), `wsgi.py` Waitress entrypoint, SQLAlchemy models + Alembic migrations (`0001`–`0006`), central `@require_auth`, uniform 404, strict headers, Signed Entry Token gate, server-side `__Host-sid` sessions (rotation + step-up), `flask create-owner` & `purge-expired`, passkeys (`/enroll`, `/signin`), invite join (`/join`, `/waiting`), and Owner Control Panel (`S12`, `S13`, `S14`).
- **Phase 2 (E2EE Messaging & Discreet Mode):** Vendored `libsodium-wrappers@0.8.4` (`ISC`), `crypto.js`, signed `device_lists`, prekeys/key-bundles, `/v1/messages`, `/v1/messages/delete`, `/v1/messages/clear`, `/v1/receipts`, `/v1/stream` SSE + Socket.IO `/v1/realtime`, delivery/read ticks, online/offline presence, pin/unpin, hold emoji reactions, clickable scanned links + PWA `share_target`, non-disruptive smart scroll with unread pill, 30m edit, custom display aliases, and screens `S06`–`S09`, `S15`, `S18`.
- **Phase 3 (Device Trust & Multi-Device):** 2nd-device paired login, `/devices/add`, `/devices`, `/v1/sessions`, and E2EE own-device `history_sync`.
- **Phase 4 & Zero-Loss Cloud Vault:** Chunked AEAD attachments, PostgreSQL backups + 24-word recovery (`S16`, `S16b`), disappearing messages, step-up export & self-delete (`S17`), Personal E2EE Key Vault (`/v1/vault`, HKDF passphrase Office login).
- **Phase 5 (Hardening & UI Review):** Socket.IO `init_app` ordering fix, `GET /v1/ops/health` (`FR-14`), mobile CSS `390px` overflow & `>=44px` touch target fixes, Playwright `/review-ui` (`S01`–`S18`, `S16b`), `tests/test_phase5_hardening.py` (`M-05`, `H-01`–`H-04`).
- **Phase 7 (Two-Person Calling `FR-19` / `C-01` / `S19`):**
  - `schema.sql` + `CallSession` model + reversible Alembic `0006_call_sessions` (`upgrade`/`downgrade`/`upgrade` verified on PG 18; metadata-only, zero SDP/ICE/IPs).
  - `app/calls/routes.py`: `POST /v1/calls/turn-credentials` (Cloudflare Calls TURN, `coturn` HMAC-SHA1 `TURN_SHARED_SECRET`, static TURN, STUN auto-fallback; `relay_only` auto-enabled when TURN configured), `POST /v1/calls/invite`, `accept`, `signal` (including `ringing`, `renegotiate`, `media_state`), `end`, `GET /v1/calls/pending` (`touch_idle=False`, ephemeral RAM signaling), and `GET /v1/calls/history` (metadata-only newest-first call records with caller name, direction, `duration_seconds`, and timestamps; zero SDP/ICE/IPs).
  - `Permissions-Policy` scoped to `camera=(self), microphone=(self), display-capture=(self)`.
  - `S19` integrated into `chat.html` + `app/static/js/call.js` + `app/static/js/chat.js` + `crypto.js`: silent incoming banner, `Calling…` -> `Ringing…` -> `Answered · Connecting…` -> `Connected` states, WebRTC DTLS-SRTP media with Ed25519-signed fingerprints & 4-digit SAS code, re-signed WebRTC ICE restart on reconnect (`renegotiate` + TURN credential refresh + loading spinners in overlay & mini-bar), `getStats()` low-network detection with audio-preserving video bitrate cap, chat offline/reconnecting spinner & auto-recovery banner, mic mute, camera toggle/flip, screen sharing (`getDisplayMedia` + `replaceTrack`), discreet video shield, **Minimize-to-Chat slim floating bar**, inline E2EE chat thread call-log cards (ended/declined/missed with duration, direction, timestamp), and `#call-history-modal` triggered via topbar `#call-history-btn`.
  - Fixed fresh-device E2EE key sync race in `chat.js` (refresh `/v1/conversations/current` after `syncOwnKeysAndDeviceList` + retry once on stale peer identity key in `sendEncryptedPayload`).
  - Redesigned mobile-only (`<= 900px`) top bar (`mobile-sessionbar` pill strip + single-row `.chatbar` with `⋮` overflow menu `#chat-more-menu` for Call History / Select / Clear / Verify) while keeping desktop unchanged; fixed `.bubble--call .callcard__text` specificity bug so inline call card title and meta stack cleanly.
  - `tests/test_phase7_calls.py` + full `pytest` (`34/34` passed in `29.56s`), `bandit` (`0`), `pip-audit` (`0`), and live two-browser Playwright WebRTC + Ringing + ICE-Restart + Call History E2E passed cleanly (`0` mobile/desktop overflow).

## In progress / Pending verification
- Phase 6 Launch sign-off (`H-05` residual-risk notice + pending `DECISIONS.md` owner confirmations) deferred by owner for later.
- Manual real-device tests: two phones/browsers WebRTC audio/video + mobile data TURN test once Cloudflare/Metered/coturn keys are set on Railway; real-iPhone discreet tap-reveal check.

## Do-not-break list
- Uniform 404 for unauthenticated/unapproved/revoked requests
- Two-account DB invariant (`accounts_one_per_role`)
- Server-only ciphertext/metadata storage (never plaintext messages, files, keys, SDP, ICE, IPs, or recovery phrases)
- Owner panel never shows chat content
- `lock` / `panic` / `404` show zero product or person names

## Environment
- Python 3.11.9 in `venv/` (`.\venv\Scripts\python.exe`)
- PostgreSQL 18.0 (`messenger` dev DB, `messenger_test` test DB)
- Run migrations: `.\venv\Scripts\flask.exe --app app db upgrade`
- Run tests: `$env:TEST_DATABASE_URL = ...; .\venv\Scripts\python.exe -m pytest -v`
- Run server: `.\venv\Scripts\python.exe wsgi.py`
