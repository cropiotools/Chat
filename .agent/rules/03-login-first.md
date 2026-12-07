# 03 Login first, existing features stay alive (always on)

Priority: the existing user login, register and messaging features must keep working at every step.
Login is the first thing we make correct. No chat, E2EE, owner panel or other feature work starts until the Login Gate below passes.

## Before touching anything
1. Run `/audit-existing-code`. Record every existing feature in `FEATURES.md` as EXISTING, each with a smoke test that proves it works today (a characterization test). Never delete or rename an EXISTING row.
2. Work on a git branch. Make a database backup or a copy.

## Login-first rules
- Keep existing URLs, form field names and visible behaviour of the login page where possible. If a change is needed, add the new behaviour next to the old one and switch with a config flag (`LEGACY_AUTH=true` during transition) so we can roll back.
- Existing users must still be able to sign in after the migration. Migrate them with status `approved`, a role and a display name. Use a reversible Alembic migration, tested on a copy first.
- Registration never creates a session. It creates a `pending` account and shows "waiting for approval".
- Remove the causes of auto-login: `login_user()` or session values set after register, remember-me cookie, permanent session, tokens in localStorage, missing status check, session not cleared before login.
- Login requires: valid credential (the existing method first, passkeys added next), account status `approved`, then a new server-side session (new ID, old one cleared). Idle 30 minutes, absolute 12 hours.
- Add passkeys next to the existing login method, not instead of it, until the owner approves removing the old method.
- Owner bootstrap: one controlled command (for example `flask create-owner`), disabled afterwards.
- Name-based conversation: each account has a unique display name. The sender name on each message comes from the server account record, never from the client.

## Screens that belong to login first
S02 Sign in, S03 Join with invite, S04 Waiting for approval, S12 Owner accounts (approve or reject), S13 Owner invitations, S18 session-expired state, and the rate-limit state. Build them with `/build-screen` after the old login keeps working.

## Login Gate (all must pass before any other feature)
| ID | Test |
| --- | --- |
| L-01 | An existing user signs in and reaches the chat page |
| L-02 | A wrong credential gives a generic error, with no user enumeration |
| L-03 | Register does not log in; the account is pending; a pending user cannot reach chat |
| L-04 | The owner approves a pending account; the approved user can sign in |
| L-05 | Logout ends the server session; the old cookie no longer works |
| L-06 | The session expires after the idle and absolute limits |
| L-07 | Cookie flags are Secure, HttpOnly, SameSite=Strict; no tokens in localStorage |
| L-08 | A third account cannot be created (enforced by the database) |
| L-09 | Every EXISTING feature in `FEATURES.md` still passes its smoke test |

Only then mark Phase 1A done and continue to Phase 1B.
