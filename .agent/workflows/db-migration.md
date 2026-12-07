---
description: Change the PostgreSQL database safely with a reversible Alembic migration.
---
1. Confirm the owner has a backup or a copy of the database. Never run a migration against production without explicit approval.
2. Compare the change with `schema.sql`. If the schema must change, show the SQL and the reason first and wait for approval.
3. Generate the migration with Alembic. Review it line by line. It must have a working `downgrade()`.
4. Never drop or rename a column that holds data without a data-copy step and approval.
5. Run `upgrade`, then `downgrade`, then `upgrade` again on a copy. Show the output.
6. Check the invariants: one owner and one partner at most, unique active names, one session per device, attachment size limit, append-only tables.
7. Update the models, tests, `PROJECT_STATE.md` and `DECISIONS.md`.
8. Planned additions (`conversations.disappear_after_seconds`, `call_sessions`, push subscription storage) are added only after the owner approves the SQL. Keep `schema.sql` and `README.md` in sync (`/sync-docs`).
