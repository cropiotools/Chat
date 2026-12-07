---
description: Run the security checklist on the current code and report findings.
---
1. Run Bandit, `pip-audit` and a secret scan. Show the output.
2. Check every route and socket event for the central authorization decorator, including the owner blueprint (owner role plus step-up).
3. Check cookie flags, CSRF, Origin checks, security headers, rate limits and generic 404 behaviour (every unapproved path identical).
4. Search for `innerHTML`, `eval`, string-built SQL, `debug=True`, hardcoded secrets, tokens in localStorage, third-party scripts or analytics, and sensitive data in logs.
5. Confirm nothing stores plaintext messages, files, keys or recovery material, including logs, caches and backups, and that invite tokens and session cookies are stored only as hashes.
6. Check public invisibility: the lock, panic and 404 screens show no product name; page titles are neutral; robots meta and header are present.
7. Check the owner panel shows no chat content.
8. Report each finding with severity (Critical, Medium, Low), file and line, the minimal fix and how to test it. Do not fix anything until the owner approves.
