# Project state

Last updated: 2026-12-04
Current phase: 0 (audit and decisions). Next: 1A (login first).
Branch: (agent fills this in)

## Done (design and planning only; no application code yet)
- PRD v1.1 (requirements FR-01 to FR-19, workflows W1 to W8, threat model, roadmap).
- `schema.sql` (PostgreSQL reference schema).
- Design system (`docs/design/design-system.css`, `foundations.html`), reviewed and corrected (see `docs/design/REVIEW.md`).
- Screens S01 to S19 as HTML mockups (light and dark, 38 pages), reviewed with automated checks at 390, 820 and 1440 px.
- Requirements and workflows document with screen traceability and gaps G1 to G4.
- `README.md` (project overview) and this `.agent` pack (rules, memory, workflows).

## In progress
- Nothing yet. No code has been written or audited.

## Known gaps (design)
- S16b, the S15 disappearing-messages row, the rate-limit state and the attachment error states exist only in the overview poster; HTML mockups are not built yet.
- `schema.sql` lacks `conversations.disappear_after_seconds`, `call_sessions` (Phase 7) and push subscription storage.
- Mockups use CSS-only state pickers and demo data (review scaffolding).
- The shared stylesheet for the screens was reconstructed during review (`docs/design/build/shared_extra.css`); the original was missing.

## Known issues in the owner's existing project (severity, file)
- To be found by `/audit-existing-code` (the existing code has not been seen yet).

## Do-not-break list (every EXISTING row in FEATURES.md, plus)
- Existing user can sign in
- Existing messaging page can send and receive
- Register page keeps working (as invite-join, after approval)
- Logout works

## Where things live
- Overview: `README.md`. Rules: `.agent/rules/`. Registries: `.agent/memory/FEATURES.md`, `SCREENS.md`.
- Design: `docs/design/`. Schema: `schema.sql`. Application code: `app/` (not created yet).

## Environment
Python version, how to run, how to run tests, database name and host (no passwords):
(agent fills this in after the audit)
