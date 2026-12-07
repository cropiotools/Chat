---
description: First-time audit of the existing project and snapshot of existing features. No code changes.
---
Do not modify any file except the memory files.
1. List the project structure and read the entry point, config, models, all routes, templates and static JavaScript.
2. Record every working feature in `FEATURES.md` as an EXISTING row (E-xx). Add a smoke test for each (a short test or exact manual steps) so we can prove it still works after every change.
3. Audit and mark each check Pass, Fail or Unknown, with file and line:
   - Auth: auto-login after register, register without invite, remember-me cookie, `SESSION_PERMANENT`, session fixation, status checks.
   - Sessions: tokens in localStorage, cookie flags, timeouts, logout, CSRF.
   - Access control: every route and socket event protected; any way to read another user's data.
   - Messages: XSS through `innerHTML`, sender name from the client, ordering and duplicates.
   - Encryption: is it real and in the browser, or plaintext to the server? Where are keys made and stored?
   - Database: plaintext passwords or messages, SQL built from strings, missing constraints.
   - Realtime: login check, Origin check, reconnect.
   - Files: size and type checks, download authorization.
   - Config: `debug=True`, hardcoded secrets, CORS, missing headers.
   - Libraries: any that do not exist, are unmaintained or unpinned.
   - UI: mobile layout, keyboard use, error messages.
4. For each Fail give: severity (Critical, Medium, Low), why it matters, the exact minimal diff, and how to test the fix.
5. Propose a safe order of fixes so that one fix does not break another.
6. Update `PROJECT_STATE.md` (known issues) and `TODO.md`, then stop and wait for the owner's approval.
