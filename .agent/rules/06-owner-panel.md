# 06 Owner control panel (always on)

Blueprint `owner/`, URL prefix `/owner`. Owner role only, enforced by the central decorator and by the database role column. Sensitive actions need a passkey step-up (fresh within 5 minutes).

## Pages
| Screen | Page | Actions |
| --- | --- | --- |
| S12 | Accounts | See both accounts and status; approve or reject the pending account; remove the partner (ends all their devices and sessions at once; frees a seat); show "2 of 2 seats used" (pending counts) |
| S13 | Invitations | Create a single-use invite (token shown once, expires in 24 hours); list past invites by ID with status unused, used, expired or revoked; revoke; button disabled with a message while both seats are taken |
| S14 | Sessions and security log | List active sessions (account, device, expiry, "This one" tag); end a session; read the security log newest first with filters |
| S10, S11 | Devices | Owner's own devices: approve a new device, revoke a lost one |
| S17 | Export and delete | Export own data, delete own account |

## Hard rules
- Never show chat content, message text, file names or file contents anywhere in the owner panel.
- Two accounts at most; the database enforces it.
- Every owner action writes an audit event without secrets.
- Remove-partner warning must say: devices and sessions end at once; the partner keeps their own copy of the chat.
- Ending your own current session logs you out: mark it "This one" and confirm.
- Open question: what happens to the room if the owner deletes their account. Do not decide it; ask.
