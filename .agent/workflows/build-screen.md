---
description: Turn one reviewed design mockup into a Flask template with real behaviour and tests.
---
1. Pick one screen from `SCREENS.md` (state: Design reviewed, or gap state G1 to G4). If its HTML mockup does not exist (S16b and the gap states), build the mockup first from `docs/design/design-system.css` and the screen prompt in the requirements document, then review it with `/review-ui`.
2. Read the mockup in `docs/design/screens/`, the matching rules (`05-ui-rules.md`, `06-owner-panel.md` for owner pages) and the requirement rows in `FEATURES.md`.
3. Create the Jinja2 template under `app/templates/` and use `static/css/app.css` and `static/js/*.js`. Remove the review scaffolding: no CSS-only state pickers, no demo data, no `HOOK:` comments, no inline scripts or styles.
4. Wire every control to the real endpoint named in `04-architecture.md`. Handle loading, empty, error, offline, expired and revoked states. Use `textContent` for any user text.
5. Check the copy rules: honest wording, generic errors, no product name on lock, panic and 404 screens.
6. Add tests: route returns 404 for unapproved users, CSRF is required, the main path works, one failure case works.
7. Run `/review-ui` on the finished page. Update `SCREENS.md` (Built, never Verified by hand) and `FEATURES.md`.
8. Report in the standard format and stop. One screen per run.
