# TODO

## Next (maximum 5, in order)
1. Owner confirms the pending decisions in DECISIONS.md (entry gate, recovery, limits, hosting, product name).
2. Owner sends the existing project code; run /start-session, then /audit-existing-code.
3. Fill the EXISTING rows in FEATURES.md and add a smoke test for each.
4. Run /login-first until the Login Gate (L-01 to L-09) passes.
5. Build the gap screens (S16b, S15 disappearing row, rate-limit state, attachment errors) as HTML mockups with /build-screen.

## Later
- Phase 1B to Phase 7 as listed in FEATURES.md and README.md.
- Add `conversations.disappear_after_seconds`, `call_sessions` and push storage to the schema (needs owner approval).

## Questions waiting for the owner
- Confirm the items marked "Pending owner confirmation" in DECISIONS.md.
- Hosting provider, region and domain; reverse proxy choice.
- Browser protocol library (name, version, license, audit status).
- Product name; does the UI also need Hindi?
- "Name already taken": generic or specific message?
- What happens to the room if the owner deletes their account?
- Office policy: are personal devices and a personal network allowed?
- Browser support matrix.

## Pre-implementation gates
Scope frozen, decisions made, UI signed off, workflows walked through, feasibility tests (browser crypto, passkeys, entry-token gate), existing code audited, risks and policy checked, process set up (git, environments, agent pack).

## Suggestions (not approved)
(none yet)
