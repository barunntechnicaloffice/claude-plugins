# Scanner guide: what `scan.py` produces and how to use its other modes

Read sections 1 to 3 before you read `scan.json` (SKILL.md step 1). Sections 4 to 6 are for the
modes that are used only on request: the live-site check, the quick gate and recorded decisions.

The scanner is deterministic, uses only the Python standard library, never runs the project's
code, and redacts every secret value. It prints a short summary, writes the details to
`scan.json` and writes the work sheet `entry-points.md` next to it. It usually takes under 30
seconds (most of it the advisory and registry lookups; allow a few minutes on a big
repository). `scan.json` is JSON: if it is large, read it section by section.

## 1. Sections of `scan.json`

| Section | What it is | How to treat it |
|---|---|---|
| `stack`, `references_to_load` | Languages, frameworks, and the reference files the scanner suggests from file types | SKILL.md step 2 says how to use the list: skip what the project lacks, add what you see |
| `tools` | Which scanners ran (`ran` / `not_installed` / `skipped` / `failed`). `osv-api` is the built-in advisory lookup: `skipped` with `--no-tools` | Goes into the coverage table verbatim |
| `context` | Facts the tiers depend on: `repository_visibility` (asked from GitHub via `gh` when possible), whether a sign-up route, a rate-limit library, security headers or CSRF protection were seen anywhere, how many files call an LLM | Read before tiering (step 1c). `false` means "not seen", confirm before reporting it as missing |
| `sensitive_files`, `secrets_in_current_files` | Keys, passwords (including connection strings, command lines, `비밀번호:` notes, FTP/IDE settings), .env files, dumps in files git tracks or would add | Facts; check for placeholders and public-by-design keys |
| `secrets_in_ignored_files` | The same, in files git ignores (a local `.env`, an export). `also_in_git_history` says whether the same value was committed once | Not a leak through git. It matters when the folder is zipped, FTP-uploaded, built into a Docker image without `.dockerignore`, or sits under a served folder. `also_in_git_history: true` is a leak |
| `git_history` | Secrets and sensitive files that were committed at any time, even if deleted or un-tracked since (`still_on_disk` tells which). `scope` says how far it looked: the whole history, or in `--changed` mode the commits not pushed yet. Removed office files and archives are read from history too (`binary_files_inspected`) | Facts; a deleted secret is still exposed |
| `personal_data` | Files with 주민등록번호, phone, e-mail, card, account, licence, passport, address or CI/DI values, personal-data columns, or personal-data file names. Covers CSV/JSON/SQL/logs, xlsx/docx/hwpx, HTML tables saved as `.xls`, SQLite databases, and the members of zip/tar archives; `git_ignored: true` marks files git does not track. `basis` says why it was flagged | **Do not open them.** Judge from counts, `personal_data_columns`, `served_publicly`, `basis`; `--peek` only if needed |
| `git_history.personal_data_in_history`, `deleted_data_files` | Personal data and data files that were ever committed | Facts; deleted from the folder is still exposed |
| `personal_data[].synthetic_check` | CSV/TSV, JSON/JSONL, xlsx and HTML-table files: rows checked, placeholder names, real-looking identifiers, `all_values_look_synthetic` | True means obviously synthetic: one line under "문제 아님", no 🛑 (`personal-data.md` section 3) |
| `local_runtime` | Read-only look at **this computer**: containers publishing ports to every interface (with env variable *names* that set a password), servers listening on every interface, firewall state | Facts about the machine the scan ran on, not about production. Section 3 below |
| `coverage_gaps` | Files skipped because one of them took too long (`files_skipped_too_slow`) or made the scanner stop (`files_failed_to_scan`): read those yourself. Whole steps that did not finish (`scanner_parts_that_did_not_finish`: say which in the report). Lines too long to check in full (`long_lines_partly_scanned`). Files the scanner could not read or only partly read (binary .xls/.doc, .hwp, .pdf, 7z/rar and password-protected archives, huge dumps, Git LFS pointers), symlinks not followed, dependency manifests it could not turn into versions. Every key is always present; an empty list means nothing of that kind. Keys: `files_skipped_too_slow`, `files_failed_to_scan`, `scanner_parts_that_did_not_finish`, `long_lines_partly_scanned`, `code_files_too_large_not_scanned`, `data_files_partially_scanned`, `unreadable_data_files`, `office_files_not_extractable`, `archives_not_inspected`, `text_files_not_decodable`, `git_lfs_pointers`, `symlinks_pointing_outside_repo`, `dependency_manifests_not_checked`, `removed_office_or_archive_files_in_history_not_inspected` | "Not inspected", never "clean"; a personal-data name makes it a 🛑 item |
| `dependency_findings` | Advisories for the project's package versions: npm, PyPI, Packagist, Maven/Gradle, Go, RubyGems, NuGet, crates.io, Pub, and browser libraries copied into the repo (`copied_into_repo`) | Triage per `dependencies-and-supply-chain.md` |
| `dependency_inventory` | What was read from manifests and lockfiles: `packages_read`, `by_ecosystem`, `copied_libraries` (a `jquery-1.8.3.min.js` committed into the repo) and whether any advisory lookup ran | When `advisory_lookup` did not run, every package and copied library here is "not checked", not "clean" |
| `suspicious_packages` | Direct dependencies that are one typo away from a famous package, do not exist on the public registry, or were first published under 90 days ago | Leads; a name that does not exist is 🛑 until explained (`dependencies-and-supply-chain.md`) |
| `entry_points` | Every route, handler, page, server action, webhook, WebSocket handler and MCP tool the scanner found, each with `auth_check_visible` (`in handler` / `elsewhere in file` / `none`) and flags (`admin-like`, `takes-id`, `sensitive-name`, `get-changes-state`, `signup`). The same list is in `entry-points.md` | The work list for step 2. A hint, never a verdict |
| `decisions` | Earlier decisions loaded from `.security-scan/decisions.json` and which items they matched; matched items carry a `decision` field | SKILL.md ground rule 7; `verification.md`, "Decisions already recorded" |
| `changes_since_last_scan` | Only on a re-scan: items that are `new` and items that are `gone` since the previous `scan.json` | Goes into the report's "지난 점검 이후" section |
| `tool_findings` | gitleaks and semgrep results, if those tools are installed | Candidates to verify |
| `infrastructure_leads`, `code_leads`, `hygiene` | Places a reviewer must read | **Leads, not findings**: verify each one |

## 2. Reading the fields

- `code` excerpts are empty for data files, office files and archives (the row could be a
  customer's): go by `file:line` and the counts.
- A secret whose `file` is `(commit message)` was typed into a commit message: it is in
  history like any other.
- Every `severity_hint` is the scanner's technical guess from the pattern alone; you set the
  final tier with `verification.md` (a committed JWT signing secret is 🛑 운영 불가 even though
  the generic pattern says medium).
- `in_test_or_docs` and `looks_like_example` mean "probably not real, check before
  reporting", not "ignore".
- `meta.branch` and `meta.commit` go in the report header.
- Two secrets with the same `fingerprint` are the same value: merge them without opening the
  files. `sensitive_files[].state` says whether the file is tracked, untracked or git-ignored.
- In `git_history`: `commits_seen` is how many commits were read; `still_in_current_files`,
  `still_in_ignored_files` and `file_still_tracked` say where the same value lives today;
  `latest_commit_with_data` is the newest commit that still held the personal data. The same
  file can appear under `deleted_data_files` and `personal_data_in_history`: one finding.
- `hygiene` notes carry a `file` when they are about one file; otherwise cite the repository
  root. Their `severity` is explained in `verification.md`.
- `--peek` may also be used to learn what kinds of columns a file has when
  `personal_data_columns` is empty (a SQL dump), never to read values.
- The summary printed on the console lists only non-empty gaps; `scan.json` is the record.
  In the coverage table write each tool as `status (detail)`.
- `context.how` explains `repository_visibility` (looked up, offline, or no remote at all);
  `remote_host` is where `origin` points, `none` when there is no remote.
- `meta.files_listed` counts files git tracks or would add; `meta.git_ignored_files_checked`
  the ignored ones that were also read; `meta.text_files_scanned` every file read as text
  from both groups, so it can be higher or lower than `files_listed`.
- `entry_points.truncated` is how many rows did not fit on the sheet (0: all are there);
  `summary.in_test_or_docs_not_listed` counts routes in tests and examples that were left
  off. `git_history.binary_files_not_inspected` is the same list as the `coverage_gaps` key.
- `suspicious_packages`: `direct_dependencies_checked` is how many declared names were
  compared; `registry_lookups` and `registry_lookup_errors` are 0 offline.
- `sensitive_files[].severity` is the scanner's guess from the file name, like
  `severity_hint`; `info` on a `.env` means it is ignored by git and was never committed.
- A secret `rule` that the table in `secrets-and-env.md` does not list is a generic pattern:
  read its `what`. A lead may point at the line that uses a value while
  `secrets_in_current_files` points at the line that defines it: one finding.
- Excerpts are scrubbed generously: a harmless word next to a secret-looking name can show
  as `…[redacted, N chars]`. Read the source line when the excerpt is not enough.
- In `dependency_findings`, `upgrade_within_same_major` is the safest upgrade target and
  `advisories_needing_major_upgrade` counts what only a major upgrade fixes.
- More hints (`auth_check_visible`, `tainted-*`, `context.*_seen`) are explained in
  `verification.md`, "Reading the scanner's hints".

Without gitleaks/semgrep/osv-scanner the scan still works: secrets and history are covered by
the built-in patterns and dependencies by a lookup against the public OSV.dev database (only
public package names and versions are sent, never code; packages from a private registry or
scope are counted and kept home).

## 3. `local_runtime`: read it every time

Two scans of the same machine must give the same answer, so this is not optional:

- A database or DB admin UI container in `docker_containers_with_public_ports` with no
  `auth_setting_names_present` and no `auth_flag_in_command` is a database published without
  a password: 🛑 운영 불가 (`mongodb-nosql.md`), even when the compose file in the repo is fine,
  because the project's code connects to it. Name the container and port, never env values.
- The app's own server in `listening_on_all_interfaces` makes every "no login" finding
  reachable from the same Wi-Fi or office network today; say so in that finding.
- `firewall: disabled` is one line in "지금 바로 해야 할 일" when either of the above is present.
- If `local_runtime.status` is not `ran` or a note says docker or lsof was unavailable, write
  "이 PC의 실행 환경은 확인하지 못했습니다" in "점검하지 못한 것". Never connect to the
  database, open its shell, or read container env values to check further.

## 4. Live-site check (`--url`, only on the user's own site)

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" --probe-url "https://<site>" --i-operate-this-site \
        --out "<target>/.security-scan/probe.json"
```

Run it only after the user has said, in this conversation, that they operate the site. It
sends about 40 ordinary GET requests (home page, well-known file paths such as `/.env`,
`/.git/HEAD`, backup names, admin and debug pages, `robots.txt`, `sitemap.xml`), with normal
TLS checking, no login, no forms and no tampering, and stores only status codes and whether a
known signature matched, never a response body.

A `critical` finding (`/.env` or `/.git/HEAD` downloadable, a database dump served) is 🛑 운영
불가 and is the first line of "지금 바로 해야 할 일". Do not fetch those URLs yourself to
"look": the scanner has already confirmed the signature. Report its result under "실행 중인
사이트 확인"; without `--url`, the report says the live site was not tested.

## 5. Quick gate (`--gate`) and the pre-push hook

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" "<target>" --gate --mode changed    # "can I push this?"
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" "<target>" --install-hook           # run it on every git push
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" "<target>" --uninstall-hook
```

The gate is the scanner alone, offline, in a few seconds. It exits 2 and prints a short Korean
explanation when it finds a certain fact: a live key or password in the files or commits about
to be pushed, a secret file tracked by git, real-looking personal data in a tracked file or in
those commits, or a package reported as malware. It honours unexpired `false-positive`,
`test-data` and `rotated` decisions and says how many it honoured. When it could not check a
file or a step it says so ("점검하지 못한 파일·단계"): pass that on.

It does no code review, so it never says a project is safe; relay its output as it is and say
that the full scan is still needed before a deploy. Install the hook only when the user asks or
accepts the offer; it never overwrites an existing hook.

## 6. Recording a decision

Only under SKILL.md ground rule 7: the user said it in this conversation and named the person
deciding ("그 키는 어제 폐기했어요", "이건 제가 만든 가짜 데이터예요"). Ask who is deciding if
they have not said, then:

```bash
python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" "<target>" \
        --record-decision rotated|test-data|false-positive|accepted-risk|fixed \
        --item <id> --by "<name>" [--until YYYY-MM-DD] [--note "<why>"]
```

Item ids: `secret:<fingerprint>`, `pii:<content_id>`, `file:<path>`,
`dep:<ecosystem>/<name>@<version>`, `infra:<rule>:<file>`, `lead:<id>:<file>`,
`finding:<your finding id>`. Personal data that exists only in git history has no
`content_id`: use `file:<path>`. `lead:<id>:<file>` covers every hit of that lead in that
file: when only some of them are harmless, decide on `finding:<id>` instead.

The scanner refuses `accepted-risk` for a secret, for personal data and for a sensitive file
(`file:`). A `pii:` decision is tied to the file's content: if the file changes, it no longer
applies. How a recorded decision changes the report is in `verification.md`, "Decisions
already recorded".
