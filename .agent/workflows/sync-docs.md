---
description: Keep README.md, the PRD notes, the registries and the decisions consistent after a change.
---
1. List what changed (decision, requirement, screen, table, endpoint or security rule).
2. Update every place that states it: `README.md`, `docs/prd/`, `.agent/rules/04-architecture.md`, `05-ui-rules.md`, `06-owner-panel.md`, `07-database.md`, `.agent/memory/DECISIONS.md`, `FEATURES.md`, `SCREENS.md`, and `schema.sql` if a table changed (needs owner approval).
3. Search the repository for the old wording or value and fix any leftover.
4. Check the numbers that repeat across documents: account limit (2), session timeouts, attachment cap, screen IDs, FR and workflow IDs, phase numbers.
5. Show the owner a short list of files changed and why. Do not commit.
