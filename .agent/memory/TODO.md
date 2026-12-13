# TODO

## Next (maximum 5, in order)
1. Optional TURN env setup on Railway (`CF_TURN_KEY_ID` + `CF_TURN_API_TOKEN`, or `TURN_URL` + `TURN_SHARED_SECRET`) for 99%+ 4G/5G mobile-data relay calling (`CALL_ICE_POLICY=auto` automatically enables `relay-only` when TURN is set).
2. Live two-device mobile test (4G/5G + Wi-Fi): Voice, Video, Minimize-to-Chat, Discreet video hide, and Desktop/Android screen share.
3. Phase 6 Launch sign-off (deferred by owner): confirm pending defaults/open questions in `DECISIONS.md` and sign off residual-risk notice (`H-05`).

## Later
- Optional E2EE Walkie-Talkie Voice Notes (if async voice clips are desired alongside live calls).
- Optional independent third-party human penetration test before sensitive production use.
- Optional remote Web Push VAPID delivery (`U-06`).

## Questions waiting for the owner
- Confirm pending defaults in `DECISIONS.md` (`libsodium-wrappers@0.8.4` choice, entry gate, Mode A+B recovery, 100 MB/receipts, session limits) when returning to Phase 6.
- Hosting custom domain confirmation (`*.up.railway.app` vs neutral custom domain).
- Product name (`Duet` vs final) and whether Hindi UI is needed.
- What happens to the room when the owner deletes their account?
- Generic vs specific 'name already taken' message on join screen.

## Suggestions (not approved)
- Managed Cloudflare Calls TURN (`1 TB/month` free) or Metered.ca (`500 MB/month` free) for mobile data 4G/5G calling without needing a separate VPS.
