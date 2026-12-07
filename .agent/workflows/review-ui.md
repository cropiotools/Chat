---
description: Review one or more screens with real rendering and automated checks. The only way a screen becomes Verified.
---
1. For each screen, render it in a headless browser at 390, 820 and 1440 px, in light and dark. Take screenshots and look at them.
2. Check automatically and show the results:
   - no horizontal scroll and no console errors;
   - no external requests (no CDN, analytics or third-party scripts);
   - every icon reference exists in the sprite;
   - every input has an accessible name; every button and link has a name;
   - interactive targets are at least 44 px;
   - text contrast at least 4.5:1 and form-control edges at least 3:1 in both themes;
   - `lang`, `viewport-fit=cover`, neutral `<title>`, `noindex` meta are present.
3. Check the content against `SCREENS.md`, the requirements document and the rules: correct states, correct names (the other person's name in the chat header, sender name above each message), honest wording, no chat content in owner pages, no product name on lock, panic and 404 screens, only two accounts shown.
4. Test interactions by hand or with Playwright: switches toggle by click, state pickers or JavaScript states work, tap reveal works (note: test on a real iPhone).
5. List problems with severity, the minimal fix and how to re-test. Fix only after the owner approves, then re-run.
6. Update `SCREENS.md`. Set Verified only if every check passed in this run.
