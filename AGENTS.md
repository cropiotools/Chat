# AGENTS.md

This project has a full agent setup in `.agent/`. Before doing anything, read in this order:

1. `.agent/rules/*.md` (always follow them)
2. `.agent/memory/PROJECT_STATE.md`, `DECISIONS.md`, `TODO.md`, `FEATURES.md`, `SCREENS.md`
3. `README.md` (project overview: vision, features, theme, structure, database, security, owner panel)
4. Run the workflow `/start-session` (`.agent/workflows/start-session.md`)

Never write code before the Context check has been shown to the owner and the owner says "go".
The repository files are your memory. Chat history is not.

Key facts: private two-person E2EE messenger; Python, Flask, PostgreSQL, vanilla JavaScript; login first with existing features kept working; owner panel never shows chat content; design source of truth is `docs/design/`.
