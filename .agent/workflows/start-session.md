---
description: Start every session safely. Read memory, check the repo, show a Context check, wait for go.
---
1. Read `.agent/rules/*.md`, then `.agent/memory/PROJECT_STATE.md`, `DECISIONS.md`, `TODO.md`, `FEATURES.md` and `SCREENS.md`, then `README.md`.
2. Run `git status` and `git branch --show-current`. If there are uncommitted changes you did not make, tell the owner.
3. Run the test suite if one exists and note the baseline result (pass and fail counts).
4. Reply with a Context check, 12 lines maximum: what the project is, current phase, last completed task, next task, the Do-not-break list, rows in FEATURES.md and SCREENS.md that are not Verified, decisions still pending, open questions, and anything you are unsure about. Mark each fact Confirmed, Assumed or Unknown.
5. Stop. Do not write code until the owner says "go".
