# Review of src.zip (screens S01 to S19), 4 December 2026

## What was wrong with the upload itself
1. **No shared stylesheet.** About 55 classes (banner, error field, step bars, checkbox, word grid, attach chip, file bubble, empty state, setting rows, status rows, restore panes, state pickers...) had no CSS anywhere. Screens would look broken. Rebuilt from design tokens in `build/shared_extra.css` (reconstruction, compare with your original if you have it).
2. **Fragments, not pages.** No `<html>`, `<head>`, `lang`, viewport or title; placeholders `%%SPRITE%%`, `%%SHELL%%`, `%%TABS%%`, `%%LINK%%`, `%%IF_DARK%%` with no build step. `build/build.py` now assembles 19 screens into 38 full pages (light and dark).
3. **Cloudflare analytics and a hidden iframe script** were injected into 18 of the 19 files (host export). Removed. The product promises no third-party scripts.
4. **Seven icons missing** from the sprite (clip, download, file, phone, video, video-off, wifi-off). Added in the same outline style.

## Content and logic errors corrected
| ID | Screen | Problem | Fix |
| --- | --- | --- | --- |
| F2 | S02 | Said sessions end after 15 min idle; the PRD says 30 min | 30 minutes |
| F3 | S02, S06, S12, S17 | Claimed messages "never leave" or "stay on" your devices, which is untrue (encrypted copies pass through and are stored on the server) | "Messages are encrypted on your device. Only the two of you can read them." and similar |
| F3 | S17 | Delete dialog said message history is removed "on all devices"; the partner keeps her copy | "Your copy of the history. Meera keeps hers." |
| F4 | S10 | Said to show the pairing code on the trusted device; the new device shows it | Button "Enter pairing code" and corrected text (my S10 prompt had this error too; fixed in the prompt doc) |
| F5 | S12 | Main table showed 3 accounts (owner, partner, pending), breaking the two-account rule | Removed the third row; the pending case stays in its own variant |
| F6 | S13 | Past invites showed the last characters of the token, but only a hash is stored | Shows "Invite 7F2C" style IDs |
| F7 | S02, S03, S13 | Demo token had 16 characters and a product prefix; real tokens are 256-bit (about 43 characters) | 43-character sample, layout tested |
| F8 | S14 | Security log not in time order; current session not marked | Newest first; "This one" tag on your session |
| F9 | S16 | Red "Without a recovery key..." warning showed when a key IS set, and was missing when it is not | Warning moved to the Not set state; info note and "A new key replaces the old one" hint added |
| F11 | S05, S11, S16, S18, S19 | Loading and banners had no live-region roles | `role="status"` and `role="alert"` added |
| F12 | S15 | Switches lacked `role="switch"` | Added |
| F1 | S11 | `fill="var(--surface-2)"` as an SVG attribute is unreliable | Moved to `style` |
| F16 | S19 | "Relay connection" badge shown twice in the call | Duplicate removed |

## Found by rendering at 1440, 820 and 390 (light and dark)
- Incoming-call banner text ran together and its Accept icon was invisible (icon colour equal to button colour). Fixed.
- On phones all demo bottom sheets were fixed to the screen bottom and stacked on each other. Now in the page flow.
- Recovery word grid clipped on phones. Fixed.
- Discreet-mode bubbles had a tap target about 22 px high. Now the whole bubble (44 px or more).
- Finish setup button was active before "I wrote it down" was ticked. Now dimmed until ticked.

## Passed
No horizontal scroll at any width; no console errors; no external requests; every input labelled; no unnamed buttons; all targets 44 px or more; all text contrast 4.5:1 or better in light and dark; the lock screen and panic screen show no product name; owner pages show no chat text.

## Still to decide or test
- The state pickers (Default, Loading, Error...) and CSS-only `:has()` toggles are review scaffolding. Remove them in the real app and drive states from JavaScript.
- Discreet-mode tap reveal must be tested on a real iPhone; real app adds `.is-revealed` for 8 seconds.
- "Name already taken" on Join reveals that a name exists. Acceptable behind a single-use invite, but you may prefer a generic message.
- Deleting the owner account should be defined: does it end the room for the partner?
- "Duet" is a placeholder name.
