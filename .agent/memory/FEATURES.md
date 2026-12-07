# Feature registry (single source of truth)

Never delete a row. Only change Status. Verified means a passing test exists and was run (set only by /verify-features).
Status values: Not started, In progress, Done, Verified, Blocked.

## Existing features (fill from /audit-existing-code; add one row per feature found)
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| E-01 | Existing first login page | 1A | Not started | smoke test | Keep working |
| E-02 | Existing self-register page (becomes invite-join) | 1A | Not started | smoke test | Must not auto-login |
| E-03 | Existing messaging page: send and receive | 1A | Not started | smoke test | Keep working |
| E-04 | (other existing features found by the audit) | 1A | Not started | smoke test | |

## Phase 1A: Login gate
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| L-01 | Existing user signs in and reaches chat | 1A | Not started | | |
| L-02 | Wrong credential gives a generic error | 1A | Not started | | |
| L-03 | Register does not log in; pending user blocked | 1A | Not started | | |
| L-04 | Owner approves; approved user signs in | 1A | Not started | | |
| L-05 | Logout ends the server session | 1A | Not started | | |
| L-06 | Idle and absolute session expiry | 1A | Not started | | |
| L-07 | Cookie flags; no tokens in localStorage | 1A | Not started | | |
| L-08 | Third account blocked by the database | 1A | Not started | | |
| L-09 | All EXISTING features still pass | 1A | Not started | | |

## Phase 1B: Foundation
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| A-01 | Owner bootstrap command, then disabled | 1B | Not started | | |
| A-02 | Invite create and redeem, hashed single-use token (FR-02) | 1B | Not started | | |
| A-03 | Owner approval of pending account | 1B | Not started | | |
| A-04 | Passkey login next to the existing method (FR-03) | 1B | Not started | | |
| A-05 | Server-side sessions, rotation, device binding (FR-06) | 1B | Not started | | |
| A-06 | Signed Entry Token gate and uniform 404 (FR-17) | 1B | Not started | | |
| A-07 | Security headers, CSRF, Origin checks, rate limits (FR-13) | 1B | Not started | | |
| A-08 | Audit log without secrets | 1B | Not started | | |
| A-09 | Two-account rule in the database (FR-01) | 1B | Not started | | |
| A-10 | PostgreSQL models and Alembic migrations match schema.sql | 1B | Not started | | |

## Phase 2: E2EE messaging
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| M-01 | E2EE text messages with per-device fan-out (FR-08) | 2 | Not started | | |
| M-02 | Signed device lists and change warnings (FR-07) | 2 | Not started | | |
| M-03 | Prekeys and key bundles | 2 | Not started | | |
| M-04 | Name-based conversation, both sides | 2 | Not started | | |
| M-05 | Delivery states and reconnect | 2 | Not started | | |
| M-06 | Fingerprint verification dialog | 2 | Not started | | |

## Phase 3: Device trust
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| D-01 | First-device enrollment with verification (FR-05) | 3 | Not started | | |
| D-02 | QR pairing of a new device | 3 | Not started | | |
| D-03 | Revoke and rekey (FR-11) | 3 | Not started | | |
| D-04 | Devices page | 3 | Not started | | |

## Phase 4: Files, backups, lifecycle
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| F-01 | Encrypted attachments, 100 MB cap (FR-09) | 4 | Not started | | |
| F-02 | Encrypted backups and restore (FR-10) | 4 | Not started | | |
| F-03 | Recovery key flow, Mode A plus B | 4 | Not started | | |
| F-04 | Message expiry, server deletes ciphertext (FR-16) | 4 | Not started | | |
| F-05 | Partner removal or replacement, export, delete (FR-15) | 4 | Not started | | |

## Owner panel
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| O-01 | Accounts: approve, reject, disable, remove or replace partner | 1B | Not started | | |
| O-02 | Invitations: create and revoke | 1B | Not started | | |
| O-03 | Sessions and devices: view and revoke | 3 | Not started | | |
| O-04 | Audit log view (no chat content) | 1B | Not started | | |

## UI
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| U-01 | Responsive layout: desktop, tablet, mobile | 2 | Not started | | |
| U-02 | Discreet mode (FR-18) | 2 | Not started | | |
| U-03 | Panic key and idle lock | 2 | Not started | | |
| U-04 | Light and dark themes | 2 | Not started | | |
| U-05 | Session timer and expiry handling | 1B | Not started | | |
| U-06 | Quiet content-free notifications (FR-12) | 4 | Not started | | |
| U-07 | Standalone restore with recovery key (S16b) and 'Use a recovery key instead' link on S02 (FR-10) | 4 | Not started | | Gap G2 |
| U-08 | Rate-limit state on S02 and S03: 'Too many attempts. Try again in 5 minutes.' (FR-13) | 1 | Not started | | Gap G3 |
| U-09 | Attachment error states on S06: too large, upload failed, failed verification (FR-09) | 4 | Not started | | Gap G4 |
| U-10 | Disappearing-messages setting in S15 and clock badge in the S06 header (FR-16) | 4 | Not started | | Gap G1; needs conversations.disappear_after_seconds |
| U-11 | System states S18: session expired, device revoked, offline, key changed, error page, unsupported browser | 1 | Not started | | |
| U-12 | Review scaffolding removed: no CSS-only state pickers, no demo data, no HOOK comments | 5 | Not started | | |

## Hardening and launch
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| H-01 | CSP, XSS and WebSocket review | 5 | Not started | | |
| H-02 | Dependency audit and penetration test | 5 | Not started | | |
| H-03 | Backup restore drill | 5 | Not started | | |
| H-04 | Monitoring without content (FR-14) | 5 | Not started | | |
| H-05 | Residual-risk notice signed by the owner | 6 | Not started | | |

## Later
| ID | Feature | Phase | Status | Test | Notes |
| --- | --- | --- | --- | --- | --- |
| C-01 | Two-person voice and video calls (FR-19) | 7 | Not started | | |
