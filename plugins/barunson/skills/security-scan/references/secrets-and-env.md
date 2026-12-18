# Secrets & Environment Variables

## Hardcoded Credentials

Never hardcode API keys, tokens, passwords, or credentials in source code. This includes:
- Strings that look like API keys in source files
- Connection strings with embedded passwords
- Private keys or certificates in the repo

If a secret was ever committed to Git history, consider it compromised — deleting the file doesn't remove it from history. The key must be rotated immediately. Run `gitleaks detect` to scan for leaked secrets.

## Client-Side Environment Variable Prefixes

These prefixes cause env vars to be inlined into the client bundle at build time. Everything in the bundle is visible to anyone:

| Framework | Client Prefix | Danger |
|-----------|--------------|--------|
| Next.js | `NEXT_PUBLIC_` | Inlined into browser JS at build time |
| Vite | `VITE_` | Inlined into browser JS at build time |
| Expo / React Native | `EXPO_PUBLIC_` | Baked into the app bundle |
| Create React App | `REACT_APP_` | Inlined into browser JS at build time |

**What belongs client-side:**
- Stripe publishable key (`pk_live_*`, `pk_test_*`)
- Supabase anon key
- Firebase client config (apiKey, authDomain, projectId)
- Public analytics IDs

**What must NEVER be client-side:**
- Supabase `service_role` key (bypasses all RLS)
- Stripe secret key (`sk_live_*`, `sk_test_*`)
- Any database connection string
- Any third-party API secret key
- JWT signing secrets
- OAuth client secrets

## .gitignore

Ensure `.env`, `.env.local`, `.env.*.local`, and any file containing secrets is in `.gitignore` **before the first commit**. Check that `.env.example` or `.env.sample` files contain only placeholder values, not real keys: the scanner reads them, so a real-looking value there appears under `secrets_in_current_files`, and nothing listed means placeholders only.

## Detection Tips

When auditing, search for:
- Files named `.env` that are tracked by git (`git ls-files | grep .env`)
- Strings matching common key patterns: `sk_live_`, `sk_test_`, `AKIA`, `ghp_`, `glpat-`, `xoxb-`, `Bearer `
- `process.env.NEXT_PUBLIC_` or `import.meta.env.VITE_` referencing anything with "secret", "private", "service", or "key" in the name
- Hardcoded URLs containing credentials (e.g., `postgresql://user:password@host`)

## Where passwords actually hide (added for the barunson-security-scan skill)

Provider-prefixed keys (`sk_live_…`, `AKIA…`) are the easy case. In small projects and older
systems the password is more often in one of these, all of which the scanner now reads:

| Place | Example shape | Scanner rule |
|---|---|---|
| Database connection strings | `Server=…;User Id=…;Password=…;` in `appsettings.json`, `web.config`, an ASP include | `conn-string-password` |
| JDBC URLs | `jdbc:sqlserver://…;password=…`, `jdbc:mysql://…?user=…&password=…` | `jdbc-password` |
| Command lines in scripts and docs | `sqlcmd -P …`, `mysql -p…`, `sshpass -p …`, `PGPASSWORD=…`, `--password=…`, `curl -u user:pass` | `cli-password` |
| Notes written for colleagues | `비밀번호: …`, `관리자 비번 = …` in a README, a wiki export, a handover document (including `.docx`/`.xlsx`) | `korean-credential-note` |
| URLs with a login | `ftp://user:pass@host`, `https://user:pass@host`, `sftp://…` | `basic-auth-url` |
| Request headers pasted from a browser or Postman | `Authorization: Bearer …`, `KakaoAK …` | `auth-header` |
| Config files with unquoted values | `*.env` anywhere in the tree, `.properties`, `.ini`, `.tfvars`, `Dockerfile` `ENV`/`ARG`, compose `environment:`, shell `export NAME=…` | `config-credential` |
| Editor and transfer tools | `.vscode/sftp.json`, `sftp-config.json`, `.ftpconfig`, FileZilla `sitemanager.xml`, `WinSCP.ini`, `.rdp`, `.idea/dataSources.xml`, `.idea/webServers.xml` | `sensitive_files` |
| Password lists | A file *named* 비밀번호, 계정정보, 서버정보, `passwords`, `credentials` (xlsx, docx, txt, hwp…) | `sensitive_files` |
| Archives | A `.env` or key file inside `backup.zip` | Secrets reported as `backup.zip!path/in/archive` |
| Files git ignores | The real `.env`, a local settings file | `secrets_in_ignored_files` (see `verification.md`, rule 7) |
| Commit messages | A key or password typed into a commit message ("rotate: new key is …") | `git_history.secrets` with `file: "(commit message)"` |
| Un-tracked later | A file committed once, then removed with `git rm --cached` and added to `.gitignore` | `git_history.deleted_sensitive_files` with `still_on_disk: true` |

Two things follow for the review:

- `.gitignore` does nothing for a file that was already committed. The `hygiene` note "listed
  in .gitignore but STILL tracked" means the file is in the repository right now.
- The scanner redacts every value it echoes, in every section, and replaces any value it
  recognised as a secret anywhere else in its output. If you nevertheless see something that
  looks like a real password in `scan.json`, do not repeat it: report the location and treat it
  as a finding about the scanner as well.

Database passwords passed as a plain argument (`mysqli_connect('host', 'user', '…')`,
`new PDO(dsn, user, '…')`, a libpq string with `password=…`) are reported as
`db-connect-password`. They are as live as a password in `.env`, and in PHP projects they
usually sit in an include file that is also reachable by URL when the web server is
misconfigured.
