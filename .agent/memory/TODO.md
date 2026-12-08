# TODO

## Next (maximum 5, in order)
1. Install Playwright Chromium (`.\venv\Scripts\playwright.exe install chromium`) and run `/review-ui` across 390, 820, 1440 px (light & dark) on `S01`–`S18` and `S16b` to promote screens from `Built` to `Verified`.
2. Add Socket.IO `/v1/realtime` connect/Origin/disconnect test (`M-05`).
3. Phase 5 hardening: CSP/XSS/WebSocket audit, load test, backup restore drill, and Phase 5 observability (`FR-14`).
4. Owner confirms open decisions in `DECISIONS.md` (hosting/reverse proxy, final product name, owner-delete room behavior, generic vs specific name-taken message).
5. Phase 6 Launch sign-off (and Phase 7 Calls `S19` only after Phase 6).

## Later
- Phase 7: WebRTC two-person voice & video calls (`call_sessions`, TURN relay, `S19`).

## Questions waiting for the owner
- Confirm pending defaults in `DECISIONS.md` (`libsodium-wrappers@0.8.4` choice, entry gate, Mode A+B recovery, 100 MB/receipts, session limits).
- Hosting provider, region, domain, and reverse proxy (Caddy/Nginx).
- Product name (`Duet` vs final) and whether Hindi UI is needed.
- What happens to the room when the owner deletes their account?
- Office policy on personal devices/network and browser support matrix.

## Suggestions (not approved)
(none yet)
