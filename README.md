# Private Two-Person E2EE Messenger

> Working name: **Duet** (placeholder, rename freely).
> A private, invite-only, end-to-end encrypted web messenger for exactly two people, hidden from the public and safe to use in a shared office.

**Status: design baseline.** The product requirements (PRD v1.1), the database schema, the UI design system and screens S01 to S19 are done. Nothing in this repository is implemented, audited or proven secure yet. Every security statement below is a design requirement, not a claim about running code.

Last updated: 4 December 2026.

---

## Table of contents

1. [Vision and principles](#1-vision-and-principles)
2. [Roles and permissions](#2-roles-and-permissions)
3. [Features](#3-features)
4. [Architecture](#4-architecture)
5. [Technology stack](#5-technology-stack)
6. [Repository layout](#6-repository-layout)
7. [Database (PostgreSQL)](#7-database-postgresql)
8. [Security model](#8-security-model)
9. [Owner control panel (admin)](#9-owner-control-panel-admin)
10. [UI/UX: theme, layout and screens](#10-uiux-theme-layout-and-screens)
11. [Workflows](#11-workflows)
12. [API overview](#12-api-overview)
13. [Configuration](#13-configuration)
14. [Planned local setup](#14-planned-local-setup)
15. [Testing and release gates](#15-testing-and-release-gates)
16. [Roadmap and the login-first rule](#16-roadmap-and-the-login-first-rule)
17. [Decisions and open questions](#17-decisions-and-open-questions)
18. [Working with an AI agent (.agent pack)](#18-working-with-an-ai-agent-agent-pack)
19. [Known limits (read this)](#19-known-limits-read-this)
20. [Glossary](#20-glossary)

---

## 1. Vision and principles

**Vision.** A calm, quiet, private room for two people. Only approved people on approved devices can see any page or any chat detail. A breach of the cloud alone must not reveal message contents.

**Principles**

1. **Quiet by default.** Calm colours, no badges, no noise, no social-media look.
2. **Security you can see, without fear.** Verified state, device changes and session time are always visible but never loud.
3. **Mobile first.** Every screen works one-handed on a phone; desktop adds space, not new ideas.
4. **Neutral when others are near.** Discreet mode, blur, hidden previews and a panic screen are part of the design.
5. **Honest states.** Every screen has loading, empty, error, offline and expired states in plain words.
6. **Honest claims.** The UI and docs never promise more than the system does (for example, messages are "encrypted on your device", not "never leave your device").
7. **Login first.** The existing login, register and messaging features keep working at every step of the build.

**Non-goals for v1:** groups, public discovery, bots, server-side search of message text, analytics or third-party scripts, server-side moderation of content, and any claim of perfect anonymity. Voice and video calls arrive only in Phase 7 (two people only).

---

## 2. Roles and permissions

| Role | Can | Cannot |
| --- | --- | --- |
| **Owner** (account A) | Create and revoke invites, approve or reject the pending account, remove or replace the partner, manage own devices, view and end sessions, read the security log, chat, upload, export or delete own account | Read the partner's local secrets, bypass the partner's device approval, see chat content in any admin screen |
| **Partner** (account B) | Chat, upload, manage own devices, request pairing, revoke own sessions, export or delete own account | Invite a third person, approve own account, open the owner panel |
| **Visitor** (anyone else) | Sees one identical blank 404 page on every path | Learn that the app exists, enumerate users, read any metadata |
| **Operator** (runs the servers) | Run infrastructure, read content-free security telemetry | Read plaintext, keys or recovery material |

Exactly **two accounts** exist at any time (one owner, one partner). Pending accounts count towards the limit. This is enforced by the database, not only by code.

---

## 3. Features

Requirement IDs match the PRD. Phase numbers match the roadmap.

| ID | Feature | Summary | Phase |
| --- | --- | --- | --- |
| FR-01 | Private membership | Max 2 accounts (pending plus approved), blocked atomically by a database constraint | 1 |
| FR-02 | Invite and approval | Single-use hashed invite token, then owner approval; registration never logs anyone in | 1 |
| FR-03 | Login | Passkeys (WebAuthn), server-side sessions, idle and absolute timeouts, client idle lock | 1 |
| FR-04 | Device trust | Every device has its own keys; unapproved devices cannot decrypt history | 3 |
| FR-05 | First-device enrollment | The first device of an account is trusted only after out-of-band fingerprint verification | 3 |
| FR-06 | Device-bound sessions | Sessions and WebSocket connections are bound to a device key; a stolen cookie alone fails | 1 |
| FR-07 | Signed device lists | Identity key signs each account's device list; clients verify and warn on any change | 2 |
| FR-08 | Text chat with fan-out | One encrypted envelope per recipient device and per sender's other devices; ordered, deduplicated, delivery states | 2 |
| FR-09 | Attachments | Encrypted in the browser in chunks, 100 MB cap, authenticated manifest, membership-checked download | 4 |
| FR-10 | History | Encrypted local cache and encrypted cloud backup; recovery key flow; no server-side search | 4 |
| FR-11 | Revocation | End sessions, publish a new signed device list, remove future key access | 3 |
| FR-12 | Notifications | Silent, content-free ("new activity"); no sender, text or count | 4 |
| FR-13 | Abuse controls | Rate limits, anti-enumeration, invite expiry, audit trail, WebSocket Origin checks | 1 |
| FR-14 | Observability | Metrics and alerts without message content or secrets (operations only) | 5 |
| FR-15 | Account lifecycle | Remove or replace partner, session list and revoke, export and delete | 4 |
| FR-16 | Disappearing messages | Optional per-conversation timer (Off, 1 hour, 1 day, 7 days); server deletes ciphertext at expiry | 4 |
| FR-17 | Public invisibility | One uniform generic 404 on every path, no indexing, no real hostname in public certificate logs, no third-party calls | 1 |
| FR-18 | Discreet mode | Neutral tab title and name, hidden previews, blur on focus loss, panic key, idle lock, quiet notifications | 2 |
| FR-19 | Calls | Two-person voice and video, relay-only by default, signed DTLS fingerprints, consent before microphone and camera | 7 |

**Cross-cutting features**

- **Name-based conversation, both sides.** Every account has a unique display name (3 to 32 characters). The sender name above each message comes from the server's account record, never from client-supplied data. A name change shows a notice to both people.
- **Owner control panel** (section 9).
- **Verified badge** for the other person, always visible in the chat header.
- **Session timer** in the sidebar (or top bar on phones).
- **Dark and light themes**, fully responsive on desktop, tablet and phone.

---

## 4. Architecture

```
Browser A  (HTML + CSS + vanilla JS: keys, encryption, UI, session UI)
   |  HTTPS / WSS
   v
Reverse proxy  (TLS, HSTS, Signed Entry Token gate, uniform 404)
   v
Flask app (blueprints) ---> PostgreSQL   (metadata and ciphertext only)
   |    |
   |    +-----------------> Redis        (session cache, rate limits, Socket.IO queue)
   +----------------------> Object store (encrypted attachments and backups)
   v
Browser B  (decrypts locally)

Phase 7 only:  coturn TURN relay for calls (short-lived credentials)
```

**Trust boundaries:** the browser application and its supply chain; the user's endpoint; the TLS network; the cloud API; the database and object store; the backup and recovery channel; out-of-band identity verification and device pairing.

**Key rule:** the server authenticates and authorizes every request but never holds content keys. Python never sees plaintext, because all encryption and decryption run in the browser.

---

## 5. Technology stack

| Layer | Choice | Notes |
| --- | --- | --- |
| Language and framework | Python 3.12+, Flask (app factory, blueprints), Gunicorn | Central authorization decorator on every route |
| Front end | Jinja2 templates, HTML5, CSS, vanilla JavaScript (ES modules) | No inline scripts or styles; no CDN; JS vendored with content-hashed names; strict CSP |
| Browser crypto | Web Crypto API plus a vetted primitives library (for example libsodium.js) | No custom protocol; browser support for X25519 and Ed25519 checked |
| Messaging protocol | A maintained, independently audited, browser-compatible library (to be chosen) | Pairwise per-device ratcheting with fan-out by default; MLS (RFC 9420) as an alternative |
| Realtime | Flask-SocketIO over WSS | Exact Origin allow-list, device-signed challenge on every connect |
| Authentication | WebAuthn passkeys (py_webauthn); device signatures verified with PyNaCl or `cryptography` | Passwords only as a temporary fallback during migration (Argon2id) |
| Database | PostgreSQL with SQLAlchemy and Alembic | `schema.sql` is the source of truth |
| Cache and queues | Redis | Session cache, Flask-Limiter, Socket.IO message queue |
| Security middleware | Flask-Talisman, Flask-WTF (CSRF), Flask-Limiter | Headers, CSRF and rate limits enforced app-wide |
| Files | Private S3-compatible object storage (boto3) | Ciphertext only, short-lived scoped URLs |
| Infrastructure | Docker, Nginx or Caddy, managed cloud, IaC, secret manager, WAF | Separate dev, staging and production |
| Testing | pytest, Playwright, Bandit, pip-audit, OWASP ZAP | All run in CI |
| Calls (Phase 7) | WebRTC, coturn | Relay-only by default |

Dependency rules: pin exact versions, avoid versions published in the last 14 days, check licenses, and justify every package.

---

## 6. Repository layout

Planned layout. Folders marked *(exists)* are already delivered.

```
.
├── README.md                    # this file
├── AGENTS.md                    # entry point for AI agents (exists)
├── .agent/                      # agent rules, memory and workflows (exists)
│   ├── README.md
│   ├── rules/                   # 00-core, 01-memory, 02-security, 03-login-first,
│   │                            # 04-architecture, 05-ui
│   ├── memory/                  # PROJECT_STATE, DECISIONS, TODO, FEATURES
│   └── workflows/               # start-session, audit-existing-code, login-first,
│                                # implement-feature, verify-features, db-migration,
│                                # security-review, handoff, refresh-context
├── docs/
│   ├── prd/                     # PRD v1.1, threat model, decisions
│   ├── design/                  # design system, screens S01-S19 and S16b (exists)
│   │   ├── design-system.css    # tokens and components (exists)
│   │   ├── foundations.html     # token and component reference (exists)
│   │   └── screens/             # 19 screens x light and dark (exists)
│   └── ai/                      # agent notes and handoffs
├── schema.sql                   # reference PostgreSQL schema (exists)
├── app/
│   ├── __init__.py              # create_app() factory
│   ├── config.py                # Dev / Prod config from environment variables
│   ├── extensions.py            # db, migrate, socketio, limiter, csrf
│   ├── models/                  # SQLAlchemy models matching schema.sql
│   ├── auth/                    # passkeys, login, logout, server-side sessions
│   ├── accounts/                # invitations, approvals, display names
│   ├── devices/                 # enrollment, pairing, signed device lists, prekeys
│   ├── messages/                # REST and Socket.IO ciphertext relay
│   ├── attachments/             # encrypted upload and download
│   ├── backups/                 # encrypted backups and restore
│   ├── owner/                   # owner control panel (owner only, step-up)
│   ├── calls/                   # Phase 7 only
│   ├── security/                # headers, CSRF, rate limits, entry-token gate, audit log
│   ├── templates/               # Jinja2 templates (one per screen)
│   └── static/
│       ├── css/app.css          # design system plus screen styles
│       └── js/                  # ES modules: crypto, session, chat, devices, owner
├── migrations/                  # Alembic migrations (reversible)
├── tests/                       # unit, integration, end-to-end, security
├── deploy/                      # Dockerfile, compose, Nginx or Caddy config, CI
├── scripts/                     # create-owner, backup, restore drill helpers
├── requirements.txt             # pinned versions
├── .env.example                 # fake values only
└── .gitignore
```

---

## 7. Database (PostgreSQL)

The full DDL is in [`schema.sql`](schema.sql). It stores **metadata and ciphertext only**: never plaintext messages, files, private keys or recovery keys.

### Tables

| Table | Purpose |
| --- | --- |
| `accounts` | Display name, role (`owner`, `partner`), status (`pending`, `approved`, `removed`) |
| `credentials` | WebAuthn passkeys: credential ID, public key, sign count |
| `invitations` | Hash of the invite token, creator, expiry, redeemed, approved, consumed and revoked times |
| `devices` | Public identity key, public device key, trust state, enrollment method, approver |
| `device_lists` | Append-only signed device lists with version and signature |
| `prekeys` | Signed and one-time prekeys for asynchronous session setup |
| `conversations`, `conversation_members` | The single two-member conversation and its authorization join |
| `message_envelopes` | One ciphertext row per recipient device, with sequence number, expiry and idempotency key |
| `attachments` | Encrypted manifest, size (at most 100 MB), storage key, conversation, uploader device |
| `backup_versions` | Location, version and digest of encrypted backups |
| `sessions` | Hash of the session cookie, device, CSRF secret hash, idle and absolute expiry, rotation chain, revoke reason |
| `security_audit_events` | Append-only event log with no secrets |

### Invariants enforced by the database

- At most **one non-removed owner and one non-removed partner**, so never more than two accounts.
- Display names are unique (case-insensitive) among active accounts.
- **One active session per device.**
- Attachment size is capped at 104,857,600 bytes.
- `device_lists` and `security_audit_events` are append-only (application role has no update or delete).
- All timestamps are UTC (`timestamptz`).

### Planned additions (not yet in `schema.sql`)

- `conversations.disappear_after_seconds` for FR-16 (disappearing messages).
- `call_sessions` for Phase 7: `id`, `conversation_id`, `initiator_device_id`, `callee_device_id`, `media_type`, `state`, `started_at`, `ended_at`, `end_reason`. It stores no SDP, ICE candidates, media or IP addresses.
- Push subscription storage for FR-12, if push notifications are enabled.

### Operations

- The app connects with a **least-privilege role** (`messenger_app`), never a superuser, with `sslmode=require`. The database is never exposed to the internet.
- Schema changes go through **reversible Alembic migrations**, tested on a copy (`upgrade`, `downgrade`, `upgrade`).
- Existing users are migrated with status `approved`, a role and a display name, so nobody is locked out.
- Daily encrypted `pg_dump` backups plus a scheduled restore drill.
- Expired ciphertext and sessions are purged by a scheduled job.

---

## 8. Security model

### 8.1 Layers

1. **Public invisibility.** A pre-auth gate at the reverse proxy (Signed Entry Token plus a device-bound gate cookie). Every other request, on every path, gets the same generic 404 with identical headers, size and timing. `X-Robots-Tag: noindex, nofollow, noarchive`, a neutral hostname, and a wildcard certificate so the real subdomain stays out of public certificate logs. mTLS client certificates are an optional later upgrade.
2. **Identity.** Passkeys (WebAuthn). Invite-only join, then owner approval.
3. **Sessions** (section 8.2).
4. **Device trust.** Signed device lists, first-device verification, approval by an existing trusted device, revocation.
5. **End-to-end encryption.** All crypto in the browser; the server relays and stores ciphertext only.
6. **Hardening.** CSP, CSRF, Origin checks, rate limits, audit log, secret hygiene.

### 8.2 Sessions (server and client)

| Control | Requirement |
| --- | --- |
| Session ID | 256 bits from `secrets.token_urlsafe(32)`; only its SHA-256 hash is stored |
| Cookie | `__Host-sid`: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain; Flask's signed cookie carries no auth state |
| Lifetimes (proposed) | Idle 30 min, absolute 12 h; enforced on every request and WebSocket event |
| Rotation | New ID on login, step-up, device approval and every 15 min of activity; old ID dies after a 30 s grace period |
| Fixation | The server never accepts a client-supplied ID |
| Device binding | Created only after a valid device-key signature over a server challenge |
| CSRF | Per-session secret; token in `X-CSRF-Token` on every state-changing request; Origin check |
| Step-up | Passkey assertion within 5 minutes for invites, approvals, removals, device changes, export and delete |
| Concurrency | One active session per device; at most 10 per account (proposed) |
| Revocation | Logout, device revocation, partner removal and passkey changes delete sessions at once; matching WebSocket connections close within 5 s |
| Client storage | No tokens, keys or recovery secrets in `localStorage` or `sessionStorage`; keys are non-extractable Web Crypto keys in IndexedDB |
| Client idle lock | 5 min by default (1, 5 or 15 selectable); clears in-memory keys and decrypted text; unlock by passkey |
| Client status check | `GET /v1/auth/session` on load, on focus and every 60 s; warn 2 min before expiry |
| Multi-tab | `BroadcastChannel` for lock, unlock and logout; one leader tab owns the WebSocket |

### 8.3 End-to-end encryption

- Use an audited, maintained messaging library. **Do not design a custom protocol.**
- One encrypted envelope per active device of both accounts (fan-out), including the sender's other devices.
- Identity and device keys are generated on the device; the server stores public keys, prekeys and signatures only.
- The true client timestamp, content type and file name are inside the ciphertext. Only `server_received_at` is visible to the server.
- Attachments: chunked authenticated encryption, per-file key, authenticated manifest; tampered, reordered, truncated or replayed chunks are rejected; padded to size buckets.
- **Recovery (recommended, pending approval): Mode A plus Mode B.** Normal restore goes through an existing trusted device. An optional offline recovery key is shown once at setup and is never stored on the server. Declining it means history cannot be restored if every device is lost, and the UI says so.

### 8.4 Hard rules

- Every route and Socket.IO event checks, through one central decorator: authenticated session, account `approved`, device `trusted`, conversation membership and the specific permission.
- User text is rendered with `textContent` only, never `innerHTML`.
- Headers on all responses: strict CSP (no inline script or style, no third-party hosts), HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store` on authenticated responses.
- Rate limits on login, redeem, pairing, messages and uploads; generic error messages; no user enumeration.
- Logs and audit events never contain message text, keys, tokens, cookies, invite tokens or recovery material.
- `debug=False` in production; no hardcoded `SECRET_KEY`; secrets only from environment or a secret manager; secret scanning in CI.
- **IP and MAC filtering are not access control.** A MAC address never reaches an internet server, and IPs change and are shared. Access is: approved account plus device-bound session plus signed requests. IP changes are a risk signal only.

### 8.5 Threat summary

| Threat | Main mitigation |
| --- | --- |
| Visitor or scanner finds the site | Pre-auth gate, uniform 404, noindex, neutral hostname |
| Stolen password or cookie | Passkeys, device-key proof, rotation, step-up, revocation |
| Cloud database leak | Ciphertext only, no server-held keys, padded sizes |
| Server adds or hides a device | Signed device lists, change warnings, enforced fingerprint verification |
| XSS, CSRF, WebSocket hijacking | CSP, safe rendering, CSRF tokens, Origin checks, device challenge |
| Malicious JavaScript delivery | Own static files, content-hashed names, signed reproducible builds, no CDN (residual risk, see section 19) |
| Replay, reordering, truncation | Protocol replay handling, AEAD, authenticated manifests |
| Insider or operator abuse | RBAC, audit, no plaintext access |
| Person nearby at the office | Discreet mode, hidden previews, blur, panic key, idle lock |
| Office network or IT | TLS hides content; hostname and timing remain visible; use a personal network |
| Office-managed device | Cannot be defended in software; use personal devices only |
| Open TURN relay abuse (Phase 7) | Short-lived HMAC credentials, quotas |

---

## 9. Owner control panel (admin)

Owner-only blueprint (`/owner`), protected by the central decorator and a fresh passkey step-up for sensitive actions. **It never shows chat content, message text or file contents.**

| Area | Screen | What the owner can do |
| --- | --- | --- |
| Accounts | S12 | See both accounts and their status; **approve or reject** the pending account; **remove the partner** (ends all their devices and sessions at once, frees a seat); shows "2 of 2 seats used" |
| Invitations | S13 | Create a single-use invite (token shown **once**, expiry 24 hours, sent over a separate channel); list past invites by ID with status (unused, used, expired, revoked); revoke. Disabled while both seats are taken |
| Sessions and log | S14 | List active sessions (account, device, expiry, "This one" tag for the current one) and **end** them; read the **security log** (newest first, no chat content) with filters |
| Devices | S10, S11 | Manage the owner's own devices; approve new devices; revoke lost devices |
| Account | S17 | Export own data; delete own account |

**Rules**

- Two accounts at most, enforced by the database.
- Removing the partner needs a passkey step-up and shows a clear warning: devices and sessions end at once; the partner keeps their own copy of the chat.
- Invites store only a hash; the UI shows invite IDs (for example "Invite 7F2C"), never token fragments.
- The security log records who did what and when, without secrets.
- Undecided: whether deleting the owner account also ends the room for the partner.

---

## 10. UI/UX: theme, layout and screens

Source files: `docs/design/design-system.css` (tokens and components), `docs/design/foundations.html` (reference), `docs/design/screens/` (S01 to S19 in light and dark).

### 10.1 Colour tokens

| Token | Light | Dark |
| --- | --- | --- |
| Page background | `#EEF1F4` | `#0D1319` |
| Surface | `#FFFFFF` | `#16202A` |
| Surface 2 (inputs, rows) | `#F4F6F8` | `#1C2833` |
| Text | `#14202B` | `#E8EEF3` |
| Muted text | `#5B6B7A` | `#93A4B3` |
| Border (decorative) | `#DBE2E8` | `#2A3846` |
| Border strong (form controls, 3:1+) | `#7A8896` | `#647A8D` |
| Accent (buttons, links, focus) | `#0F7B8A` | `#3FB7C8` |
| Accent tint | `#DFF1F3` | `#12343B` |
| My message bubble | `#17475F` | `#1D5A78` |
| Success | `#1F8F5F` | `#4CC58F` |
| Warning | `#A8680F` | `#E0A24A` |
| Danger | `#C2410C` | `#F0865A` |

### 10.2 Style rules

- **Type:** system UI font stack, no web fonts. Base 15 px, scale 12, 13, 15, 17, 22, 34. Weights 400 and 600 only. Sentence case. Monospace (`--font-mono`) for codes, tokens, fingerprints and the recovery key.
- **Shape:** controls radius 12, cards 16, bubbles 18 with a 5 px corner on the sender side. Hairline borders, very soft shadows. 4 px spacing grid.
- **Icons:** outline, 1.8 px stroke, 20 px. No emoji, stock photos or people illustrations.
- **Motion:** 150 to 200 ms fades and slides only; none when reduced motion is requested.
- **Accessibility (WCAG 2.2 AA):** text contrast at least 4.5:1, form-control edges at least 3:1, visible 3 px focus ring, labels on every field, status never shown by colour alone, touch targets at least 44 px, live regions for status and alerts.
- **Rules for primary actions:** teal is the primary colour; green is for status only.

### 10.3 Layout

| Device | Layout |
| --- | --- |
| Desktop (above 900 px) | Left sidebar 292 px (name and role, navigation, session timer, Lock now) and a main area. Chat fills the main area; settings, devices and owner pages use a centred column up to 860 px |
| Tablet and mobile (900 px and below) | Sidebar becomes a bottom tab bar (Chat, Devices, Owner for the owner, Settings). Dialogs become bottom sheets. Tables become stacked cards. Composer sits above the tab bar with safe-area padding |

Every page needs `viewport-fit=cover` in its viewport meta tag so safe-area padding works on phones with a notch.

### 10.4 Screen inventory

| ID | Screen | Requirements | Phase |
| --- | --- | --- | --- |
| S01 | Blank 404 (public) | FR-13, FR-17 | 1 |
| S02 | Sign in (with "Use a recovery key instead") | FR-03, FR-06, FR-13, FR-17 | 1 |
| S03 | Join with invite | FR-01, FR-02, FR-13 | 1 |
| S04 | Waiting for approval | FR-01, FR-02 | 1 |
| S05 | First-device setup (4 steps) | FR-04, FR-05, FR-10 | 3 |
| S06 | Chat | FR-07, FR-08, FR-09, FR-18 | 2 |
| S07 | Verify fingerprint dialog | FR-05, FR-07 | 2 |
| S08 | Lock screen | FR-03, FR-18 | 2 |
| S09 | Panic screen (neutral "Untitled note", light only) | FR-18 | 2 |
| S10 | Devices | FR-04, FR-11 | 3 |
| S11 | Add a device (new device and approve) | FR-04, FR-06, FR-07 | 3 |
| S12 | Owner: accounts | FR-01, FR-02, FR-15 | 1 |
| S13 | Owner: invitations | FR-02, FR-13 | 1 |
| S14 | Owner: sessions and security log | FR-11, FR-13, FR-15 | 3 |
| S15 | Settings (discreet mode, notifications, disappearing messages, appearance, lock) | FR-03, FR-12, FR-16, FR-18 | 2 |
| S16 | Recovery and backup | FR-10 | 4 |
| S16b | Restore with recovery key (standalone, signed out) | FR-10 | 4 |
| S17 | Export and delete | FR-15 | 4 |
| S18 | System states (expired, revoked, offline, key changed, error, unsupported browser) | FR-03, FR-07, FR-08, FR-11 | 1 to 3 |
| S19 | Calls (incoming banner, in-call, discreet call) | FR-19 | 7 |

Extra states from the gap review: rate-limit state on S02 and S03 ("Too many attempts. Try again in 5 minutes."), attachment errors on S06 (too large, upload failed, failed verification), and the disappearing-messages badge in the chat header.

### 10.5 Discreet mode (FR-18)

On by default for every new device. Neutral tab title and app name, hidden message text (tap to reveal for 8 seconds), blur when the window loses focus, silent content-free notifications, a panic key (press Esc twice) that shows a plain "Untitled note" page and locks the app, and an idle lock. The lock and panic screens show no product name and no names or message text.

---

## 11. Workflows

| ID | Workflow | Screens |
| --- | --- | --- |
| W1 | **First owner setup:** run the one-time setup command; create a passkey; create device keys; skip verification (nobody to verify yet); save or decline the recovery key; land in an empty chat | S05, S06 |
| W2 | **Invite the partner:** owner creates an invite; partner joins with name and token; waits; owner approves; partner sets up a device; both verify fingerprints | S02, S03, S04, S12, S13, S05, S07, S06 |
| W3 | **Daily chat:** sign in with passkey; chat; idle lock after 5 min; session ends after 30 min idle or 12 h | S02, S06, S08, S18 |
| W4 | **Add a device:** new device shows a pairing code; trusted device enters it and approves; partner sees a device-list-changed banner | S11, S10, S07, S06, S18 |
| W5 | **Lost device:** revoke from another trusted device; sessions end; partner is warned; if all devices are lost, restore with the recovery key | S10, S18, S16b |
| W6 | **Replace the partner:** remove the partner; seat frees; new invite; repeat W2; key-changed banner and re-verification | S12, S13, S03, S05, S07, S06, S18 |
| W7 | **Verify fingerprint:** read the numbers aloud; both tap "They match"; badge becomes Verified | S06, S07 |
| W8 | **Lock and panic:** Esc twice or Lock now; neutral note; unlock with passkey | S06, S09, S08 |

---

## 12. API overview

Names are stable. Every endpoint needs a request schema, the checks from section 8.4, and tests.

| Group | Endpoints |
| --- | --- |
| Auth | `POST /v1/auth/login`, `POST /v1/auth/logout`, `GET /v1/auth/session`, `POST /v1/auth/step-up`, `POST /v1/auth/passkeys`, `GET /v1/sessions`, `POST /v1/sessions/{id}/revoke` |
| Accounts | `POST /v1/invitations`, `POST /v1/invitations/redeem`, `POST /v1/accounts/{id}/approve`, `POST /v1/accounts/{id}/remove` |
| Devices | `POST /v1/devices/first`, `POST /v1/devices/pairing`, `POST /v1/devices/{id}/approve`, `POST /v1/devices/{id}/revoke`, `GET /v1/accounts/{id}/devices`, `POST /v1/devices/{id}/prekeys`, `GET /v1/accounts/{id}/key-bundle` |
| Messages | `GET /v1/messages?cursor=`, `POST /v1/messages`, `POST /v1/receipts`, WebSocket `/v1/realtime` |
| Files and data | `POST /v1/attachments/init`, `POST /v1/attachments/complete`, `GET /v1/attachments/{id}`, `GET` and `POST /v1/backups`, `POST /v1/export`, `DELETE /v1/accounts/{id}` |
| Calls (Phase 7) | `POST /v1/calls/turn-credentials`, WebSocket `call.*` events (invite, accept, offer, answer, ice, end) |

---

## 13. Configuration

All configuration comes from environment variables. Copy `.env.example` to `.env`. **Never commit real values.** Example (fake values):

```dotenv
FLASK_ENV=development
DATABASE_URL=postgresql+psycopg://messenger_app:CHANGE_ME@localhost:5432/messenger?sslmode=require
REDIS_URL=redis://localhost:6379/0
SECRET_KEY=generate-a-long-random-value
ENTRY_TOKEN_SIGNING_KEY=generate-a-long-random-value
WEBAUTHN_RP_ID=localhost
WEBAUTHN_ORIGIN=https://localhost:5000
ALLOWED_ORIGINS=https://localhost:5000
SESSION_IDLE_MINUTES=30
SESSION_ABSOLUTE_HOURS=12
CLIENT_IDLE_LOCK_MINUTES=5
MAX_ATTACHMENT_BYTES=104857600
LEGACY_AUTH=false                # true only during the login-first transition
OBJECT_STORAGE_BUCKET=messenger-ciphertext
OBJECT_STORAGE_ENDPOINT=https://storage.example.invalid
# Phase 7
TURN_URL=turns:turn.example.invalid:5349
TURN_SHARED_SECRET=generate-a-long-random-value
```

---

## 14. Planned local setup

> This is the intended workflow. The application code does not exist yet.

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                 # then edit with fake or dev values
docker compose up -d postgres redis  # local PostgreSQL and Redis
flask db upgrade                     # run Alembic migrations
flask create-owner                   # one-time owner bootstrap (disabled afterwards)
flask run --debug                    # development only; never use debug in production
pytest                               # run the tests
```

---

## 15. Testing and release gates

Tools: pytest (backend), Playwright (two-browser end to end), Bandit, pip-audit, a secret scanner, OWASP ZAP.

| Suite | Must pass |
| --- | --- |
| Authorization | A third account is denied under concurrency; every endpoint and socket event rejects unapproved users and devices; no cross-account access; a stolen cookie without device proof fails |
| Cryptography | Known-answer and interoperability tests; tamper, replay and nonce-misuse tests; independent review of the protocol integration |
| Device trust | Fake device injection, hidden revocation, downgraded device list, forged signatures, expired pairing and wrong QR are all rejected |
| Database breach simulation | An extracted database and object store cannot decrypt content without client-held keys |
| Backup recovery | Right secret restores; wrong secret, tampering, missing version and all-devices-lost cases are tested |
| Attachments | Tampered, reordered and truncated chunks rejected; non-members denied; 100 MB streaming works |
| Browser security | XSS, CSP, CSRF, WebSocket hijacking, dependency poisoning and malicious build delivery reviewed |
| Public invisibility | Crawler and scanner find nothing; every unapproved path returns the identical 404 |
| UI | 390, 820 and 1440 px, light and dark: no horizontal scroll, labels, focus, contrast, 44 px targets |
| Security audit | OWASP ASVS 5.0 aligned checklist and an independent penetration test; high and critical issues fixed |
| Operations | Restore drill, alerting, incident tabletop, secret rotation |
| Calls (Phase 7) | Non-members cannot signal or get TURN credentials; no IP leak in relay-only mode; no media or SDP in logs |

**Definition of done:** code written; tests added and passing; authorization checked on every new endpoint; no secrets in logs; error states handled; the feature registry (`.agent/memory/FEATURES.md`) and memory files updated; the regression of existing features passes.

---

## 16. Roadmap and the login-first rule

| Phase | Work | Exit criteria |
| --- | --- | --- |
| 0 Audit and decisions | Audit the existing code, confirm pending decisions, choose the protocol library, wireframes | Plan and library list approved |
| **1A Login first** | Keep the existing login, register and messaging working; fix auto-login; gate by approval; migrate existing users to `approved`; add login tests | **Login Gate L-01 to L-09 passes** |
| 1B Foundation | App factory, Postgres models and migrations, owner bootstrap, invites and approval, passkeys, server-side sessions, headers, uniform 404 gate, rate limits, audit log | Third account rejected under concurrency; unapproved users get 404 |
| 2 E2EE messaging | Browser keys, signed device lists, prekeys, fan-out, relay, name-based chat, discreet mode | Two real browsers exchange messages; the database holds only ciphertext |
| 3 Device trust | First-device verification, QR pairing, revocation, device-bound sessions | Revoked or unapproved browser cannot decrypt |
| 4 Files, backups, lifecycle | Encrypted attachments, backups, recovery key, disappearing messages, export and delete | Tamper and recovery tests pass |
| 5 Hardening | CSP and XSS review, dependency audit, load tests, penetration test, monitoring, restore drill | All release gates pass |
| 6 Launch | Deployment, alerts, residual-risk notice signed by the owner | Owner sign-off |
| 7 Calls | WebRTC calls, TURN relay | Only after Phase 6 |

**Login Gate (must pass before any other feature work)**

| ID | Test |
| --- | --- |
| L-01 | An existing user signs in and reaches the chat page |
| L-02 | A wrong credential gives a generic error, no user enumeration |
| L-03 | Register does not log in; the account is pending; a pending user cannot reach chat |
| L-04 | The owner approves a pending account; the approved user can sign in |
| L-05 | Logout ends the server session; the old cookie no longer works |
| L-06 | The session expires after the idle and absolute limits |
| L-07 | Cookie flags are Secure, HttpOnly, SameSite=Strict; no tokens in `localStorage` |
| L-08 | A third account cannot be created (database enforced) |
| L-09 | Every existing feature still passes its smoke test |

**How login-first works:** record every existing feature with a smoke test first; work on a branch with a database copy; keep old URLs and form fields; add new behaviour beside the old behind `LEGACY_AUTH`; add passkeys next to the old login method and remove the old method only with the owner's approval; registration creates a `pending` account and never a session.

---

## 17. Decisions and open questions

**Confirmed**

- Stack: Python, Flask, HTML, CSS, vanilla JavaScript; PostgreSQL.
- Exactly two accounts; invite plus owner approval; no public sign-up.
- Login first, with all existing features kept working.
- Name-based conversation; owner admin panel that never shows chat content.
- Public invisibility and discreet mode for office use.
- Calls in Phase 7; no IP or MAC filtering as access control.

**Recommended, waiting for the owner's confirmation**

| Decision | Recommendation |
| --- | --- |
| Pre-auth gate | Signed Entry Token with a device-bound gate cookie (mTLS as an optional upgrade) |
| Recovery | Mode A plus optional recovery key (Mode B) |
| Attachment cap and receipts | 100 MB; read receipts off by default |
| Session limits | Idle 30 min, absolute 12 h, client idle lock 5 min |

**Still open**

1. Hosting provider, region and domain; reverse proxy choice.
2. The browser messaging-protocol library (name, version, license, audit status).
3. Product name and whether the UI also needs Hindi.
4. Should "name already taken" on the join screen be a generic message?
5. What happens to the room when the owner deletes their account?
6. Browser support matrix (Web Crypto X25519 and Ed25519, WebAuthn PRF, IndexedDB, BroadcastChannel).
7. Office policy: are personal devices and a personal network allowed for this use?

**Pre-implementation gates:** scope frozen, decisions made, UI signed off, workflows walked through screen by screen, feasibility tests done, existing code audited, risks and policy checked, and process set up (git, environments, agent pack).

---

## 18. Working with an AI agent (.agent pack)

The `.agent/` folder lets an AI coding agent work without losing memory or missing features.

- **Rules (always on):** core working rules (never invent libraries, no fake security, never claim "tested" without running, smallest diff, one task at a time), the memory protocol, security rules, login-first, architecture decisions and UI rules.
- **Memory files:** `PROJECT_STATE.md`, `DECISIONS.md`, `TODO.md` and `FEATURES.md` (the single feature registry; an item is Verified only with a passing test).
- **Workflows (slash commands):** `/start-session`, `/audit-existing-code`, `/login-first`, `/implement-feature`, `/verify-features`, `/db-migration`, `/security-review`, `/handoff`, `/refresh-context`.
- **Daily routine:** `/start-session`, then `/implement-feature` (one feature), then `/verify-features`, then `/handoff`; commit after each phase.

The agent can still make mistakes. Review every diff, run the tests yourself, keep a branch and a database copy, never give it production secrets, and approve sensitive steps (migrations, deletions, deploys) yourself.

---

## 19. Known limits (read this)

- **End-to-end encryption does not protect against a compromised endpoint or malicious JavaScript** served to the browser. The mitigations (own static files, content hashes, signed reproducible builds, strict CSP) reduce the risk but do not remove it. A signed desktop or mobile client is the stronger long-term answer.
- **Office-managed devices cannot be defended in software.** They can read the screen and keystrokes, and a TLS-inspecting proxy can read and change the JavaScript the app downloads. Use personal, unmanaged devices only.
- **The office network or IT can still see** which server you connect to (DNS and TLS server name), traffic volume and timing, but not message content. A personal network such as mobile data avoids this.
- **Cameras and screenshots cannot be prevented.**
- **Metadata** (who, when, sizes) is partly visible to the server; padding and minimal logging reduce it.
- **Without a recovery key**, losing every trusted device means history cannot be recovered.
- This design is not a proof of security. An independent review and penetration test are required before real sensitive use.

---

## 20. Glossary

| Term | Meaning |
| --- | --- |
| E2EE | End-to-end encryption: only the two people's devices can read messages |
| Passkey (WebAuthn) | Phishing-resistant login using a device-held key instead of a password |
| Fan-out | Encrypting a separate copy of each message for every active device of both people |
| Signed device list | A list of an account's devices signed by that account's identity key |
| Fingerprint | Numbers derived from an identity key, compared aloud to confirm who you are talking to |
| Step-up | A fresh passkey check required before a sensitive action |
| Entry token | A signed, high-entropy value that lets the reverse proxy open the gate to the app |
| Discreet mode | Settings that keep the screen private when others are nearby |
| Pending account | A joined but not yet approved account; it counts towards the two-account limit |
| TURN relay | A server that carries encrypted call traffic so neither person sees the other's IP (Phase 7) |
