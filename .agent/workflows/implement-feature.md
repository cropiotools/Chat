---
description: Implement exactly one feature from FEATURES.md, with tests, regression and memory update.
---
1. Pick the first feature in `FEATURES.md` that is Not started and belongs to the current phase. State its ID. If the Login Gate (L-01 to L-09) is not Verified, only login-first work is allowed.
2. Re-read the relevant rules, the PRD section, the `schema.sql` tables and the matching rows in `SCREENS.md`. Re-read every file you will change.
3. If a decision this feature depends on is marked Pending or Open in `DECISIONS.md`, stop and ask the owner.
4. Write a short plan: files to change, the minimal diff, tests to add, risks. Show it and wait for "go" if the change touches auth, sessions, crypto, the owner panel or the database.
5. Write the tests first (or at least the failing test), including one failure case (unauthorized user, tampered data, expired session).
6. Implement with the smallest possible diff. No unrelated changes. If the feature has a screen, build it with `/build-screen`.
7. Run the new tests, then the full regression (all Verified features and all EXISTING smoke tests). Show the real output.
8. Run the security checks that apply from `02-security-rules.md`.
9. Update `FEATURES.md` (Done, never Verified), `SCREENS.md`, `PROJECT_STATE.md`, `TODO.md`, and `DECISIONS.md` if a decision was made. Run `/sync-docs` if a decision changed.
10. Report in the standard format and stop. One feature per run.
