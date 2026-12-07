# 05 UI rules (always on)

Source of truth: `docs/design/` (`design-system.css`, `foundations.html`, `screens/`, `REVIEW.md`). Screen registry: `memory/SCREENS.md`.

## Look
- Calm, quiet, trustworthy. No social-media look, no emoji, no stock photos, no people illustrations, no gradients, no ads.
- Colours: use only the tokens in `design-system.css` (light and dark). Teal is the primary action colour; green is for status only. Product name "Duet" is a placeholder.
- Type: system UI font stack, base 15 px, scale 12, 13, 15, 17, 22, 34, weights 400 and 600, sentence case. Use `--font-mono` for codes, tokens, fingerprints and the recovery key.
- Shape: controls radius 12, cards 16, bubbles 18 with a 5 px corner on the sender side. 4 px grid. Soft shadows.
- Icons: outline, 1.8 px stroke, 20 px, from the shared sprite.

## Layout
- Desktop (above 900 px): sidebar 292 px plus main area; content column up to 860 px for settings, devices and owner pages.
- Tablet and phone (900 px and below): bottom tab bar (Chat, Devices, Owner for the owner, Settings), bottom sheets for dialogs, tables become stacked cards.
- Every page has `viewport-fit=cover` in its viewport meta tag, `lang`, a neutral `<title>`, and `noindex` meta.

## Accessibility (WCAG 2.2 AA)
- Text contrast at least 4.5:1; form-control edges at least 3:1 (use `--border-strong`, never `--border`, for inputs, selects, textareas, checkboxes and switch tracks).
- Visible 3 px focus ring; labels on every field; touch targets at least 44 px; status never by colour alone; `role="status"` for loading text and `role="alert"` for warnings.
- Switch markup: `<label class="switch" for="id">` with `role="switch"` on the input (a `<div>` is not clickable and has no name).
- Stacked tables on small screens: add `role="table"`, `role="row"`, `role="cell"` and `role="columnheader"` because `display: block` can remove table semantics.
- Reduced-motion support; no animation required to understand a screen.

## Discreet mode
- On by default. Neutral tab title, hidden message text (tap to reveal for 8 seconds by adding `.is-revealed` with JavaScript, remove it on lock, blur and panic), blur on focus loss, silent content-free notifications, panic key (Esc twice) to the plain "Untitled note" screen (light only), idle lock.
- Test the tap reveal on a real iPhone (focus behaviour differs).

## Required screens and states
S01 to S19 plus S16b, and these extra states: rate limit on S02 and S03, attachment errors on S06 (too large, upload failed, failed verification), disappearing-messages badge in the chat header and the setting in S15, "Use a recovery key instead" link on S02 leading to S16b. All screens need loading, empty, error, offline and expired states where relevant.

## Copy rules
- Honest wording (core rule 16). No exclamation marks. Plain, calm sentences.
- Generic errors; never reveal which account or token was wrong.
- Pairing direction: the new device shows the code; the trusted device chooses "Enter pairing code" and approves.
- Lists show newest first (security log) and mark the current session or device ("This one").

## Build and review
- CSS in `static/css/app.css`, JavaScript in `static/js/*.js` as ES modules. No inline scripts, styles or event handlers. No third-party scripts or analytics (a hosting export once injected Cloudflare scripts into the mockups; always check).
- The mockups use CSS-only state pickers and `:has()` toggles. These are review scaffolding: remove them and drive states from JavaScript.
- Replace every `HOOK:` or demo placeholder with a real call. No demo data or auto-replies in production code.
- Run `/review-ui` for every screen before it can be Verified.
