# TODO

## Next (maximum 5, in order)
1. Owner confirms open decisions in `DECISIONS.md` (custom domain/reverse proxy, final product name, owner-delete room behavior, generic vs specific name-taken message, defaults confirmation).
2. Phase 6 Launch sign-off: production alert wiring (using `GET /v1/ops/health`), manual real-iPhone tap-reveal smoke test (`S06`), and residual-risk notice (`H-05`) sign-off.
3. Phase 7 Calls (`C-01`, `FR-19`, `S19`) and/or Encrypted Voice Notes (mobile-data TURN strategy: free Cloudflare/Metered TURN vs `coturn` VPS — awaiting owner decision).

## Later
- Optional independent third-party human penetration test before sensitive production use.
- Optional remote Web Push VAPID delivery (`U-06`).

## Questions waiting for the owner
- Confirm pending defaults in `DECISIONS.md` (`libsodium-wrappers@0.8.4` choice, entry gate, Mode A+B recovery, 100 MB/receipts, session limits).
- Hosting provider/custom domain confirmation (`*.up.railway.app` vs neutral custom domain).
- Product name (`Duet` vs final) and whether Hindi UI is needed.
- What happens to the room when the owner deletes their account?
- For Phase 7 Mobile Calling: Live Voice+Video Call (with Cloudflare/Metered free TURN) vs E2EE Walkie-Talkie Voice Notes vs both?

## Suggestions (not approved)
- Managed Cloudflare Calls TURN (`1 TB/month` free) or Metered.ca (`500 MB/month` free) for mobile data 4G/5G calling without needing a separate VPS.
