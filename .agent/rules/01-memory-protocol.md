# 01 Memory protocol (always on)

You do not remember earlier sessions. The repository is your memory.

## Files (in `.agent/memory/`)
- `PROJECT_STATE.md`: current phase, what is done, in progress, known issues, how to run and test.
- `DECISIONS.md`: every decision, with reason and approval status. Append only.
- `TODO.md`: next steps, later items, open questions, suggestions.
- `FEATURES.md`: the single feature registry. Never delete a row. Only change its status.
- `SCREENS.md`: the screen registry (S01 to S19 and S16b): requirement, workflow, design file, template and status.

Project overview documents (read-only context, keep them true): `README.md` (root), `docs/prd/`, `docs/design/` (design system, screens, review notes).

## Start of every session
Run `/start-session`. It reads the rules, the memory files and `README.md`. Do not write code until the owner says "go".

## During work
- After every completed task update `PROJECT_STATE.md`, `FEATURES.md` and `TODO.md`, and show the updated text to the owner.
- When a decision is made, add one line to `DECISIONS.md`.
- If the chat is long or you are unsure what was decided, stop and run `/refresh-context`. Never fill a gap with a guess.
- Answer "status?" from the memory files, not from recollection.

## End of session
Run `/handoff`. Write what is done, in progress, next and blocked, and suggest a git commit message.

## Status vocabulary for FEATURES.md
Not started, In progress, Done (code written), Verified (a passing test exists and was run), Blocked.
Only `/verify-features` (features) and `/review-ui` (screens) may set Verified.
Screen status values in SCREENS.md: Design reviewed, In progress, Built, Verified, Blocked.
