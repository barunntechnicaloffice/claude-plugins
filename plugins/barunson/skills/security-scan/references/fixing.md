# Fixing after the report (SKILL.md step 5)

Read this only when the user wants the issues fixed. Until the report is delivered the scan is
read-only (ground rule 1).

## Order and size

- Fix in tier order (🛑 first, then 🔶, then 🔷 and ⚪ only if asked), one finding at a time,
  with the smallest change that closes the hole. Do not refactor or upgrade unrelated things.
- After fixing, rerun the scanner and update the verdict. Never mark something fixed that you
  did not re-verify. The re-scan's `changes_since_last_scan` shows what is gone and what is new.

## What you may change

- Move a hard-coded secret into an environment variable and add `.env` to `.gitignore`.
- Add missing auth/ownership checks, parameterize queries, add validation.
- Bind ports to localhost, pin versions, add a `.env.example` with placeholders.

## What needs an explicit request

- Rotating or revoking keys (you cannot; tell the user where to do it), rewriting git history,
  force-pushing, deleting data files, running `npm audit fix --force`.
- Dependency upgrades: propose the exact command and warn when it is a major version jump.

Moving a leaked key out of the code does **not** make it safe. Repeat that it must be revoked
and reissued, and keep that finding open until the user says it is done.

## Personal data

- You may: add data paths to `.gitignore`, remove personal data from log statements, narrow
  `select`/response fields, add masking, add `Cache-Control: private, no-store`, and replace
  fixtures with clearly synthetic values (홍길동, 010-0000-0000, `user@example.com`).
- You may not: open, move, copy, transform or "anonymise" a real data file, write any real
  value into a new file, or decide that a leak need not be reported. Deleting the real file is
  the owner's decision after the 개인정보 보호책임자 is informed.

## Afterwards

- When the user tells you what was decided about an item (key rotated, test data, risk
  accepted), record it as described in `scanner-guide.md` section 6.
- Once the 🛑 items are closed, offer the pre-push gate once (`scanner-guide.md` section 5).
