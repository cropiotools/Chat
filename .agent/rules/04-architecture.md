# 04 Architecture and decisions (always on)

Do not change anything here without the owner's approval. Overview: `README.md`. Source documents: PRD v1.1, `schema.sql`, `docs/design/`.

## Stack
Python 3.12+, Flask (app factory, blueprints), Gunicorn, Jinja2 + HTML + CSS + vanilla JavaScript (ES modules), PostgreSQL (SQLAlchemy + Alembic), Redis, Flask-SocketIO, py_webauthn, Flask-Talisman, Flask-WTF, Flask-Limiter. No inline JS or CSS, no CDN.

## Confirmed decisions
- Exactly two accounts (one owner, one partner). Pending accounts count. Enforced by the database.
- Invite-only. Partner redeems a single-use invite, then the owner approves. Registration never logs anyone in.
- Login first: existing login, register and messaging features keep working at every step.
- Name-based conversation: unique display name (3 to 32 characters); sender name comes from the server record.
- Owner control panel (owner only, step-up): accounts, invitations, sessions, security log. Never shows chat content.
- Public invisibility and discreet mode (on by default) for office use.
- Calls only in Phase 7 (WebRTC, relay-only by default). No IP or MAC filtering as access control.
- All encryption in the browser, per-device fan-out, signed device lists, first device verified out-of-band.
- Server-side sessions: `__Host-sid` cookie, only the hash stored, rotation, device-bound, one active session per device.
- Client: no tokens or keys in localStorage or sessionStorage; non-extractable Web Crypto keys in IndexedDB; idle lock.

## Recommended, waiting for owner confirmation (do not treat as final)
| Topic | Recommendation |
| --- | --- |
| Pre-auth gate | Signed Entry Token with a device-bound gate cookie (mTLS optional later) |
| Recovery | Mode A (restore through a trusted device) plus optional offline recovery key (Mode B) |
| Attachments | 100 MB cap, chunked; read receipts off by default |
| Sessions | Idle 30 min, absolute 12 h, rotate every 15 min, client idle lock 5 min (1, 5, 15 selectable), max 10 sessions per account |
| Disappearing messages | Off, 1 hour, 1 day, 7 days, per conversation |

## Open (ask the owner, do not guess)
Hosting provider and region; domain; browser protocol library; product name ("Duet" is a placeholder); Hindi UI; generic or specific "name already taken" message; what happens to the room if the owner deletes their account; browser support matrix; office policy for personal devices.

## Database
`schema.sql` is the source of truth. Invariants: at most one non-removed owner and one non-removed partner; unique display names among active accounts; one active session per device; attachment size at most 104857600 bytes; device lists and audit events are append-only. Details in `07-database.md`.

## Repository layout
```
README.md  AGENTS.md  schema.sql  requirements.txt  .env.example  .gitignore
.agent/ (rules, memory, workflows)
docs/ prd/  design/ (design-system.css, foundations.html, screens/, REVIEW.md)  ai/
app/ __init__.py config.py extensions.py
  models/ auth/ accounts/ devices/ messages/ attachments/ backups/ owner/ calls/(Phase 7) security/
  templates/ (one per screen)  static/css/app.css  static/js/
migrations/ tests/ deploy/ scripts/
```

## API names (keep stable)
Auth: `POST /v1/auth/login`, `/v1/auth/logout`, `GET /v1/auth/session`, `POST /v1/auth/step-up`, `/v1/auth/passkeys`, `GET /v1/sessions`, `POST /v1/sessions/{id}/revoke`.
Accounts: `POST /v1/invitations`, `/v1/invitations/redeem`, `/v1/accounts/{id}/approve`, `/v1/accounts/{id}/remove`.
Devices: `POST /v1/devices/first`, `/v1/devices/pairing`, `/v1/devices/{id}/approve`, `/v1/devices/{id}/revoke`, `GET /v1/accounts/{id}/devices`, `POST /v1/devices/{id}/prekeys`, `GET /v1/accounts/{id}/key-bundle`.
Messages: `GET /v1/messages?cursor=`, `POST /v1/messages`, `POST /v1/receipts`, WebSocket `/v1/realtime`.
Files and data: `POST /v1/attachments/init`, `/v1/attachments/complete`, `GET /v1/attachments/{id}`, `GET and POST /v1/backups`, `POST /v1/export`, `DELETE /v1/accounts/{id}`.
Calls (Phase 7): `POST /v1/calls/turn-credentials`, WebSocket `call.*` events.
Every endpoint needs a request schema, the checks from `02-security-rules.md`, and tests.
