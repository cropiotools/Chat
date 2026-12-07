---
description: Check that no feature or screen is missing or broken. Compare the registries, the code and the tests.
---
1. Read `FEATURES.md` and `SCREENS.md`. For each feature row find the code (route, template, script, model) and the test that covers it. For each screen row find the template and its review result.
2. Run the full test suite and every EXISTING smoke test. Show real output.
3. For each feature decide:
   - Verified: code exists, a test exists, and the test passed in this run.
   - Done: code exists but no passing test yet.
   - Missing: the feature is in the registry or the PRD but no code exists.
   - Broken: a test that passed before now fails.
4. Check every requirement FR-01 to FR-19 and workflow W1 to W8 against the registries. Add rows for anything with no row, including the gap states G1 to G4.
5. Check the screen set: S01 to S19 and S16b all have a template, and screens in the owner panel never show chat content.
6. Look for code with no row in `FEATURES.md` (unplanned features) and list it as a Suggestion.
7. Update the Status columns. Only this workflow (features) and `/review-ui` (screens) may set Verified. Never mark Verified without a passing test or review from this run.
8. Output a table: counts per status, a list of Missing and Broken items, and the recommended next feature.
