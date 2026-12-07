# 07 Database rules (always on)

`schema.sql` is the source of truth. Models and Alembic migrations must match it. If a change is needed, show the SQL and the reason first and wait for approval.

## Tables
accounts, credentials, invitations, devices, device_lists, prekeys, conversations, conversation_members, message_envelopes, attachments, backup_versions, sessions, security_audit_events.

## Invariants (keep them in the database, not only in code)
- At most one non-removed owner and one non-removed partner (so never more than two accounts, pending included).
- Unique display names (case-insensitive) among active accounts.
- One active session per device.
- Attachment size at most 104857600 bytes.
- `device_lists` and `security_audit_events` are append-only: the app role has no update or delete.
- All timestamps are UTC `timestamptz`.

## Planned additions (propose, do not add silently)
- `conversations.disappear_after_seconds` for FR-16 (Off, 1 hour, 1 day, 7 days).
- `call_sessions` for Phase 7 (no SDP, ICE candidates, media or IP addresses stored).
- Push subscription storage for FR-12, if push is enabled.

## Rules
- Store only metadata and ciphertext. Never plaintext messages or files, private keys or recovery keys.
- Store only hashes of invite tokens and session cookies.
- App role `messenger_app` is least privilege (never a superuser); `sslmode=require`; the database is not exposed to the internet.
- Migrations are reversible and tested on a copy (`upgrade`, `downgrade`, `upgrade`). Never drop or rename a column that holds data without a data-copy step and approval. Existing users migrate with status `approved`, a role and a display name.
- Daily encrypted `pg_dump` and a scheduled restore drill. A scheduled job purges expired ciphertext and sessions.
