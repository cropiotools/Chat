---
description: Make the existing login correct first (Phase 1A) without breaking existing features.
---
Follow `.agent/rules/03-login-first.md`.
1. Confirm `/audit-existing-code` was done and every EXISTING feature has a smoke test that passes now. If not, stop and run it.
2. Create a git branch (`login-first`) and ask the owner to confirm a database backup or copy exists.
3. Add the database columns with a reversible Alembic migration (`status`, `role`, `display_name`). Set every existing user to `approved`. Test the migration and its downgrade on a copy.
4. Add a central `before_request` check: logged in, status `approved`. Unauthenticated gets the generic 404 for hidden pages and a normal redirect for the login page itself.
5. Change register so it creates a `pending` account, creates no session and shows the waiting-for-approval screen.
6. Remove the auto-login causes (post-register login, remember-me, permanent session, localStorage tokens). Clear the old session before login and issue a new ID.
7. Move sessions to server-side storage with idle 30 min and absolute 12 h limits and the cookie flags from the rules.
8. Build the screens that belong to login first (S02, S03, S04, S12, S13, S18 expired state, rate-limit state) with `/build-screen`, one at a time, keeping the old pages working behind `LEGACY_AUTH`.
9. Add `flask create-owner` and disable the bootstrap path afterwards. Add a minimal owner approval screen or command so a pending user can be approved.
10. Write tests L-01 to L-09 and run them together with every EXISTING smoke test.
11. Update `FEATURES.md` and `SCREENS.md`. Do not set Verified by hand: run `/verify-features`.
12. Stop. Report results in the standard format and wait for approval before Phase 1B.
