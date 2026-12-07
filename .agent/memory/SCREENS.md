# Screen registry

Source: `docs/design/screens/<id>-<name>-light.html` and `-dark.html` (mockups), `docs/design/REVIEW.md` (review notes), requirements document (traceability).
Never delete a row. Status values: Design reviewed, In progress, Built, Verified, Blocked.
Only `/review-ui` may set Verified (render at 390, 820 and 1440 px, light and dark; contrast, targets, labels, no overflow).

| ID | Screen | Requirements | Workflows | Phase | Design status | Template (planned) | Build status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S01 | Blank 404 (public) | FR-13, FR-17 | none | 1 | Design reviewed | app/templates/errors/404.html | Not started |
| S02 | Sign in (with 'Use a recovery key instead' link) | FR-03, FR-06, FR-13, FR-17 | W2, W3, W6 | 1 | Design reviewed | app/templates/auth/signin.html | Not started |
| S03 | Join with invite | FR-01, FR-02, FR-13 | W2, W6 | 1 | Design reviewed | app/templates/auth/join.html | Not started |
| S04 | Waiting for approval | FR-01, FR-02 | W2, W6 | 1 | Design reviewed | app/templates/auth/waiting.html | Not started |
| S05 | First-device setup (4 steps) | FR-04, FR-05, FR-10 | W1, W2, W6 | 3 | Design reviewed | app/templates/auth/setup.html | Not started |
| S06 | Chat | FR-07, FR-08, FR-09, FR-18 | W1 to W8 | 2 | Design reviewed | app/templates/chat/chat.html | Not started |
| S07 | Verify fingerprint dialog | FR-05, FR-07 | W2, W4, W6, W7 | 2 | Design reviewed | app/templates/chat/verify.html | Not started |
| S08 | Lock screen | FR-03, FR-18 | W3, W8 | 2 | Design reviewed | app/templates/chat/lock.html | Not started |
| S09 | Panic screen (plain 'Untitled note', light only) | FR-18 | W8 | 2 | Design reviewed | app/templates/chat/panic.html | Not started |
| S10 | Devices | FR-04, FR-11 | W4, W5 | 3 | Design reviewed | app/templates/devices/list.html | Not started |
| S11 | Add a device (new device and approve) | FR-04, FR-06, FR-07 | W4 | 3 | Design reviewed | app/templates/devices/add.html | Not started |
| S12 | Owner: accounts | FR-01, FR-02, FR-15 | W2, W6 | 1 | Design reviewed | app/templates/owner/accounts.html | Not started |
| S13 | Owner: invitations | FR-02, FR-13 | W2, W6 | 1 | Design reviewed | app/templates/owner/invites.html | Not started |
| S14 | Owner: sessions and security log | FR-11, FR-13, FR-15 | W5 | 3 | Design reviewed | app/templates/owner/sessions.html | Not started |
| S15 | Settings (discreet mode, notifications, disappearing messages, appearance, lock) | FR-03, FR-12, FR-16, FR-18 | W3 | 2 | Design reviewed | app/templates/settings/index.html | Not started |
| S16 | Recovery and backup | FR-10 | W1 | 4 | Design reviewed | app/templates/settings/recovery.html | Not started |
| S16b | Restore with recovery key (standalone, signed out) | FR-10 | W5 | 4 | Overview poster only (HTML mockup not built) | app/templates/auth/restore.html | Not started |
| S17 | Export and delete | FR-15 | none | 4 | Design reviewed | app/templates/settings/export_delete.html | Not started |
| S18 | System states | FR-03, FR-07, FR-08, FR-11 | W3, W4, W5, W6 | 1 to 3 | Design reviewed | app/templates/states/*.html | Not started |
| S19 | Calls (incoming banner, in-call, discreet) | FR-19 | none | 7 | Design reviewed | app/templates/calls/call.html | Not started |

## Extra states to design and build (gaps from the requirements mapping)
| ID | State | Where | Requirement | Design status | Build status |
| --- | --- | --- | --- | --- | --- |
| G1 | Disappearing messages: select (Off, 1 hour, 1 day, 7 days) and header clock badge | S15, S06 | FR-16 | Overview poster only | Not started |
| G2 | Standalone restore S16b and link on S02 | S02, S16b | FR-10 | Overview poster only | Not started |
| G3 | Rate-limit state: 'Too many attempts. Try again in 5 minutes.' with countdown | S02, S03 | FR-13 | Overview poster only | Not started |
| G4 | Attachment errors: too large, upload failed, failed verification | S06 | FR-09 | Overview poster only | Not started |

## Known review items carried into the build
- Remove CSS-only state pickers and `:has()` toggles; drive states from JavaScript.
- Add `.is-revealed` via JavaScript for the 8-second tap reveal; test on a real iPhone.
- Add table roles on stacked tables; `viewport-fit=cover` on every page.
- Product name 'Duet' is a placeholder.
