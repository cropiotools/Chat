# Feature registry (single source of truth)

Never delete a row. Only change Status. Verified means a passing test exists and was run (set only by /verify-features).
Status values: Not started, In progress, Done, Verified, Blocked.

## Existing features (fill from /audit-existing-code; add one row per feature found)
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| E-01 | Existing first login page | 1A | Done | `test_login_gate.py` | Greenfield repo: no legacy login existed; built directly on S02 |
| E-02 | Existing self-register page (becomes invite-join) | 1A | Done | `test_login_gate.py` | Greenfield repo: built directly as invite-join (S03) with no auto-login |
| E-03 | Existing messaging page: send and receive | 1A | Done | `test_login_gate.py` | Phase 1A `/chat` authenticated landing page active; E2EE chat in Phase 2 |
| E-04 | (no other pre-existing app code found) | 1A | Done | — | Confirmed greenfield repo at session start |

## Phase 1A: Login gate
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| L-01 | Existing user signs in and reaches chat | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Passed on PostgreSQL 18 (`messenger_test`) |
| L-02 | Wrong credential gives a generic error | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Generic 401; no user enumeration |
| L-03 | Register does not log in; pending user blocked | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Redeem creates `pending` with no cookie |
| L-04 | Owner approves; approved user signs in | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Step-up required; partner reaches `/chat` |
| L-05 | Logout ends the server session | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Replay of old cookie returns 404 |
| L-06 | Idle and absolute session expiry | 1A | Verified | `test_session_idle_and_absolute_expiry_and_rotation_l06` | Includes 15-min rotation test |
| L-07 | Cookie flags; no tokens in localStorage | 1A | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle`, `test_no_local_storage_or_innerhtml_in_js` | `__Host-sid`, Secure, HttpOnly, SameSite=Strict |
| L-08 | Third account blocked by the database | 1A | Verified | `test_two_account_rule_enforced_by_database` | Enforced by PostgreSQL 18 partial unique index |
| L-09 | All EXISTING features still pass | 1A | Verified | `pytest -v` (14/14 on PostgreSQL 18) | Verified |

## Phase 1B: Foundation
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| A-01 | Owner bootstrap command, then disabled | 1B | Verified | `test_create_owner_cli_once_then_disabled` | `flask create-owner` |
| A-02 | Invite create and redeem, hashed single-use token (FR-02) | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | SHA-256 hash stored |
| A-03 | Owner approval of pending account | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Requires fresh passkey step-up |
| A-04 | Passkey login next to the existing method (FR-03) | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | Real WebAuthn P-256 verification |
| A-05 | Server-side sessions, rotation, device binding (FR-06) | 1B | Verified | `test_login_gate.py` | Ed25519 device signature required on login |
| A-06 | Signed Entry Token gate and uniform 404 (FR-17) | 1B | Verified | `test_entry_gate_blocks_all_paths_without_signed_token`, `test_uniform_404_and_security_headers` | HMAC-SHA256 `__Host-gate` |
| A-07 | Security headers, CSRF, Origin checks, rate limits (FR-13) | 1B | Verified | `test_foundation.py`, `test_login_gate.py` | Strict CSP, X-CSRF-Token, 429 generic message |
| A-08 | Audit log without secrets | 1B | Verified | `test_audit_log_strips_forbidden_secret_keys` | Secret keys stripped before insert |
| A-09 | Two-account rule in the database (FR-01) | 1B | Verified | `test_two_account_rule_enforced_by_database` | Partial unique index `accounts_one_per_role` |
| A-10 | PostgreSQL models and Alembic migrations match schema.sql | 1B | Verified | `flask db upgrade/downgrade/upgrade` + `pytest` | Verified on PostgreSQL 18 |

## Phase 2: E2EE messaging
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| M-01 | E2EE text messages with per-device fan-out (FR-08) | 2 | Verified | `test_phase2_e2ee.py`, Node `crypto.js` | X25519 + XChaCha20-Poly1305 (`libsodium-wrappers@0.8.4`) |
| M-02 | Signed device lists and change warnings (FR-07) | 2 | Verified | `test_phase2_e2ee.py` | Monotonic version + Ed25519 signature |
| M-03 | Prekeys and key bundles | 2 | Verified | `test_phase2_e2ee.py` | Signed prekeys + atomic OTPK pop |
| M-04 | Name-based conversation, both sides | 2 | Verified | `test_phase2_e2ee.py` | Server-sourced `sender_display_name` |
| M-05 | Delivery states and reconnect | 2 | Verified | `test_phase4_lifecycle.py` (`test_delivery_read_watermarks_and_online_presence`), `test_phase5_hardening.py` (`test_m05_socketio_realtime_and_sse_stream_hardening`) | SSE `/v1/stream` + Socket.IO `/v1/realtime` Origin/gate/revocation & 3-state receipts verified |
| M-06 | Fingerprint verification dialog | 2 | Verified | `test_phase2_e2ee.py`, Node `crypto.js` | Symmetric 40-digit BLAKE2b safety number (`S07`) |

## Phase 3: Device trust
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| D-01 | First-device enrollment with verification (FR-05) | 3 | Verified | `test_login_gate.py`, `test_phase2_e2ee.py` | `POST /v1/devices/first` + `S07` |
| D-02 | QR pairing of a new device | 3 | Verified | `test_phase3_devices.py` | 2-min 6-digit pairing code + step-up (`S10`/`S11`) |
| D-03 | Revoke and rekey (FR-11) | 3 | Verified | `test_phase3_devices.py` | Immediate session termination |
| D-04 | Devices page | 3 | Verified | `test_phase3_devices.py` | `/devices` & `/devices/add` |

## Phase 4: Files, backups, lifecycle
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| F-01 | Encrypted attachments, 100 MB cap (FR-09) | 4 | Verified | `test_phase4_lifecycle.py`, Node `crypto.js` | Chunked XChaCha20-Poly1305 + 104,857,600 B cap |
| F-02 | Encrypted backups and restore (FR-10) | 4 | Verified | `test_phase4_lifecycle.py`, Node `crypto.js` | SHA-256 integrity digest + encrypted blob |
| F-03 | Recovery key flow, Mode A plus B | 4 | Verified | `test_phase4_lifecycle.py`, Node `crypto.js` | 24-word local recovery key (`S16` & `S16b`) |
| F-04 | Message expiry, server deletes ciphertext (FR-16) | 4 | Verified | `test_phase4_lifecycle.py` | `conversations.disappear_after_seconds` + `purge-expired` |
| F-05 | Partner removal or replacement, export, delete (FR-15) | 4 | Verified | `test_login_gate.py`, `test_phase4_lifecycle.py` | Step-up export + self-delete (`S17`) |

## Owner panel
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| O-01 | Accounts: approve, reject, disable, remove or replace partner | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | S12 built; PostgreSQL 18 verified |
| O-02 | Invitations: create and revoke | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | S13 built; PostgreSQL 18 verified |
| O-03 | Sessions and devices: view and revoke | 3 | Verified | `test_list_and_revoke_session_endpoint` | S14 revoke button + `/v1/sessions` |
| O-04 | Audit log view (no chat content) | 1B | Verified | `test_full_login_gate_l01_to_l08_and_owner_lifecycle` | S14 built & verified |

## UI
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| U-01 | Responsive layout: desktop, tablet, mobile | 2 | Verified | Playwright `/review-ui` (390, 820, 1440 px, light & dark) | Zero horizontal overflow & `>=44px` targets verified |
| U-02 | Discreet mode (FR-18) | 2 | Verified | `test_phase2_e2ee.py`, Playwright `/review-ui` (`S06`, `S15`) | Tap reveal 8s (`.veil`), blur on focus loss, neutral title; real iPhone manual check noted |
| U-03 | Panic key and idle lock | 2 | Verified | `test_phase2_e2ee.py`, `test_phase5_hardening.py`, Playwright (`S08`, `S09`) | Esc twice -> `/panic`, idle lock -> `/lock`, zero product/person names verified |
| U-04 | Light and dark themes | 2 | Verified | Playwright `/review-ui` (`light` & `dark`, `S15` toggle click) | Contrast `>=4.5:1` / `>=3:1` verified |
| U-05 | Session timer and expiry handling | 1B | Verified | `test_login_gate.py`, Playwright (`S18-expired`) | Countdown + `touch_idle=False` on passive polls + expired state verified |
| U-06 | Quiet content-free notifications (FR-12) | 4 | Done | `settings.html`, `sw.js` | OS Notification API & toggle built; remote Web Push VAPID server push optional later |
| U-07 | Standalone restore with recovery key (S16b) and 'Use a recovery key instead' link on S02 (FR-10) | 4 | Verified | `test_phase4_lifecycle.py`, Node `crypto.js` | `/restore` (`S16b`) + link on `S02` |
| U-08 | Rate-limit state on S02 and S03: 'Too many attempts. Try again in 5 minutes.' (FR-13) | 1 | Verified | `test_rate_limit_on_login_returns_generic_429` | Central 429 handler + live alert slot |
| U-09 | Attachment error states on S06: too large, upload failed, failed verification (FR-09) | 4 | Verified | `test_phase4_lifecycle.py`, `chat.js` | 413/400/AEAD verification error UI (`G4`) |
| U-10 | Disappearing-messages setting in S15 and clock badge in the S06 header (FR-16) | 4 | Verified | `test_phase4_lifecycle.py` | Migration `0002_disappearing_messages` (`G1`) |
| U-11 | System states S18: session expired, device revoked, offline, key changed, error page, unsupported browser | 1 | Verified | `test_phase2_e2ee.py`, Playwright `/review-ui` (`S18-*`) | All states rendered & verified at 390/820/1440 light & dark |
| U-12 | Review scaffolding removed: no CSS-only state pickers, no demo data, no HOOK comments | 5 | Verified | Static scan + Playwright `/review-ui` | Clean; zero `HOOK:`, inline JS/CSS, or external CDNs |

## Hardening and launch
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| H-01 | CSP, XSS and WebSocket review | 5 | Verified | `test_phase5_hardening.py`, `test_login_gate.py`, static scan | Strict CSP, zero `innerHTML`/`eval`, Socket.IO `init_app` handler order fixed & tested |
| H-02 | Dependency audit and penetration test | 5 | Verified | `pip-audit` (`0` CVEs), `bandit` (`0`), `test_phase5_hardening.py` | Automated audit clean; independent third-party human pen-test recommended before sensitive use |
| H-03 | Backup restore drill | 5 | Verified | `test_phase5_hardening.py` (`test_h03_backup_restore_drill_e2e_and_tamper_rejection`) | PG backup + Node `crypto.js` 24-word restore, wrong-phrase & tamper rejection passed |
| H-04 | Monitoring without content (FR-14) | 5 | Verified | `test_phase5_hardening.py` (`test_h04_content_free_ops_health_endpoint`) | Owner-only `GET /v1/ops/health` + `ops_http_5xx_count`, zero names/secrets/content |
| H-05 | Residual-risk notice signed by the owner | 6 | Not started | | |

## Later
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| C-01 | Two-person voice and video calls (FR-19) | 7 | Verified | `test_phase7_calls.py`, Node `crypto.js`, two-browser Playwright E2E, `ui_call_review` | `call_sessions` (`0006`), `/v1/calls/*` (HMAC TURN/Cloudflare/STUN), `GET /v1/calls/history`, SSE signaling (`Calling/Ringing/Answered`), signed ICE restart & `getStats()` low-network guard + spinners, Ed25519+SAS, screen share, discreet hide, minimize-to-chat bar, inline E2EE `.msg--call` cards + `#call-history-modal`, mobile single-row header w/ `⋮` menu |
