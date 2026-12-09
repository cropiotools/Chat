# Decisions (append only)

| Date | Decision | Reason | Status |
| --- | --- | --- | --- |
| 2026-12-03 | Stack: Python, Flask, HTML, CSS, vanilla JavaScript | Owner request | Confirmed |
| 2026-12-03 | Database: PostgreSQL with SQLAlchemy and Alembic | Owner request | Confirmed |
| 2026-12-03 | Exactly two accounts; invite plus owner approval; no public sign-up | PRD | Confirmed |
| 2026-12-03 | Login first, with all existing features kept working | Owner request | Confirmed |
| 2026-12-03 | Name-based conversation, sender name from the server | Owner request | Confirmed |
| 2026-12-03 | Owner admin panel to manage every user (never shows chat content) | Owner request | Confirmed |
| 2026-12-03 | Public invisibility and discreet mode for office use | Owner request | Confirmed |
| 2026-12-03 | Calls in Phase 7; no IP or MAC filtering as access control | Owner request, then analysis | Confirmed scope |
| 2026-12-03 | Pre-auth gate: Signed Entry Token plus device-bound gate cookie | Recommended by Claude | Pending owner confirmation |
| 2026-12-03 | Recovery: Mode A plus optional recovery key (Mode B) | Recommended by Claude | Pending owner confirmation |
| 2026-12-03 | Attachment cap 100 MB; read receipts off by default | PRD proposal | Pending owner confirmation |
| 2026-12-03 | Session limits: idle 30 min, absolute 12 h, client idle lock 5 min | PRD proposal | Pending owner confirmation |
| 2026-12-04 | Owner control panel never shows chat content, message text or file contents | Owner request and security review | Confirmed |
| 2026-12-04 | Invite lists show IDs (for example Invite 7F2C); the token is shown once and only its hash is stored | UI review | Confirmed |
| 2026-12-04 | Honest wording: say messages are encrypted on your device, never that they never leave it; delete and export screens say what the partner keeps | UI review | Confirmed |
| 2026-12-04 | Design system tokens are final, plus --border-strong for form-control edges (3:1 contrast) | UI review | Confirmed |
| 2026-12-04 | Pairing direction: the new device shows the code; the trusted device enters it and approves | UI review | Confirmed |
| 2026-12-04 | Discreet mode is on by default; panic screen is a plain light 'Untitled note' page | Owner request | Confirmed |
| 2026-12-04 | Close gaps G1 to G4: disappearing-messages UI, standalone restore S16b with a link on S02, rate-limit state, attachment error states | Requirements mapping | Confirmed |
| 2026-12-04 | Calls: Phase 7, two people only, relay-only by default, no IP or MAC filtering | Owner request, then analysis | Confirmed scope |
| 2026-12-04 | Open: what happens to the room if the owner deletes their account | UI review | Open |
| 2026-12-04 | Open: generic or specific 'name already taken' message on the join screen | UI review | Open |
| 2026-12-09 | Office/any-device chat login via client-side PBKDF2+HKDF passphrase vault; sensitive owner/vault/delete actions stay Passkey-only | Owner confirmed (`go`) | Confirmed |
| 2026-12-09 | Encrypted key vaults and backup blobs (`backup_versions.ciphertext_blob`) stored directly in PostgreSQL (`0003_vault_and_db_backups`) for zero-loss Railway redeploys | Owner confirmed (`go`) | Confirmed |
