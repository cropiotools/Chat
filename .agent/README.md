# .agent pack: how to use (v2, 4 December 2026)

## Install
1. Copy the `.agent/` folder and `AGENTS.md` into the root of your Flask project (next to `README.md`, `schema.sql` and `docs/`) and commit them.
2. In your IDE, make sure the rules in `.agent/rules/` are always active and the files in `.agent/workflows/` are available as slash commands.
3. If your IDE reads a different folder or file (for example `.cursor/rules/`, `CLAUDE.md` or `.github/copilot-instructions.md`), copy the same files there. The content does not change, only the location.

## Folder
```
.agent/
  README.md
  rules/        00-core  01-memory  02-security  03-login-first  04-architecture
                05-ui  06-owner-panel  07-database
  memory/       PROJECT_STATE  DECISIONS  TODO  FEATURES  SCREENS
  workflows/    start-session  audit-existing-code  login-first  implement-feature
                build-screen  review-ui  verify-features  db-migration
                security-review  sync-docs  handoff  refresh-context
```

## Daily routine
`/start-session` -> `/implement-feature` (one feature) or `/build-screen` (one screen) -> `/review-ui` or `/verify-features` -> `/handoff`

## Commands
- `/start-session`: read memory and README, show a Context check, wait for go
- `/audit-existing-code`: first-time audit and feature snapshot (no code changes)
- `/login-first`: make the existing login correct before anything else
- `/implement-feature`: one feature, with tests and regression
- `/build-screen`: one reviewed mockup into a Flask template with real behaviour
- `/review-ui`: render and check screens (the only way a screen becomes Verified)
- `/verify-features`: compare the registries, the code and the tests
- `/db-migration`: safe, reversible database change
- `/security-review`: security checklist
- `/sync-docs`: keep README, rules, registries and decisions consistent
- `/handoff`: end of session notes
- `/refresh-context`: use when the agent seems to forget

## What keeps features from being missed
- `memory/FEATURES.md` is the feature registry (every FR and workflow has rows; a feature is Verified only with a passing test).
- `memory/SCREENS.md` is the screen registry (S01 to S19, S16b and the gap states G1 to G4; a screen is Verified only after `/review-ui`).
- `/verify-features` compares both with the code and the PRD and adds rows for anything missing.

## Honest limits
An agent can still make mistakes. Always review the diff, run the tests yourself, keep a git branch and a database copy, never give the agent production secrets, and approve sensitive steps (migrations, deletions, deploys) yourself.
