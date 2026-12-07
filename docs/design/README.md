# Design package

- `design-system.css`: tokens (light and dark) and components. `foundations.html`: reference page.
- `screens/`: S01 to S19 as full HTML pages, each in `-light` and `-dark` (open any file in a browser). They are review mockups with demo data and CSS-only state pickers; the real app removes that scaffolding.
- `REVIEW.md`: what was wrong in the upload and what was corrected.
- `build/`: `build.py` assembles the screens from source fragments; `shared_extra.css` is the reconstructed shared stylesheet. Paths inside `build.py` point to the original working folders and must be adjusted if you rebuild.
- Not built yet as HTML: S16b, the S15 disappearing-messages row, the rate-limit state and the attachment error states (see `.agent/memory/SCREENS.md`).
