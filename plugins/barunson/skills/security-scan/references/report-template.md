# Report template

Write the report in the language the user is using (Korean by default at this company; polite
form). The reader is usually not a developer: a planner, designer or marketer who built an app
with an AI assistant. They must be able to answer three questions in under a minute: *Can I
put this into production? What must be fixed first? What do I do next?*

Rules for wording:

- Lead with the verdict. No preamble.
- Group findings by the four action tiers of `verification.md`, worst first, and say for each
  tier what it means in practice (the headings in the template below already do).
- Each finding starts with what could happen in everyday words ("아무나 고객 전화번호 전체를
  내려받을 수 있습니다"), then the technical name in parentheses for the developer who will fix
  it (SQL Injection, CWE-89).
- Give the location as `file:line`. Never print a secret value, a password, or real personal
  data: use the redacted preview from the scan (`AKIA…[redacted, 20 chars]`).
- Personal data is described only by category, count and location ("이름·휴대전화·주소 3종,
  약 120행, `data/guests.csv`"). No values, no partially masked values (`김*수`, `010-****-1234`,
  account tails), no column header text copied verbatim, no screenshots. The report file is
  shared more widely than the repository; it must contain nothing that identifies a person.
- Every finding has a concrete next step the reader can take or hand to an AI assistant.
- Do not pad. If a category is clean, it gets one row in the coverage table, not a section.
- Never write "the code is secure". Write what was checked and what was not.

## Verdict rules

| Verdict | When |
|---|---|
| 🔴 운영 투입 불가 (BLOCK) | At least one 🛑 운영 불가 finding. This includes every unresolved personal-data item (unknown real/synthetic, unreadable data file with a personal-data name, personal data in history) and every secret not yet revoked |
| 🟠 수정 후 투입 권장 (FIX FIRST) | No 🛑, but at least one 🔶 심각 finding, or a "개발자 확인 필요" item that would be 🛑 if confirmed. Going live without the fixes needs the responsible person's explicit risk acceptance and a fix date |
| 🟡 조건부 통과 (GO, FIX SOON) | Only 🔷 개선 필요 findings, other "개발자 확인 필요" items, or a core check could not run |
| 🟢 통과 (GO) | Only ⚪ 권장 findings or none, and the core checks actually ran |

If the scan script failed or a core check could not run (for example no dependency versions
could be read), the verdict cannot be 🟢: use 🟡 at best and say which check is missing.

Core checks: secrets in files, secrets in git history, personal data in files and in history,
dependency advisories (not looked up with `--offline`, see `dependency_inventory.advisory_lookup`:
🟢 is then not available), and your review of the entry points. Name the missing ones in
findings.json `core_checks_missing`.

## Template

```markdown
# 보안 점검 보고서

- 대상: <repo name> (<meta.branch>, <meta.commit>)
- 점검일: <YYYY-MM-DD HH:MM, scan.json `meta.scanned_at`> · 점검 범위: <전체 | 변경분만>
- 판정: 🔴 운영 투입 불가 | 🟠 수정 후 투입 권장 | 🟡 조건부 통과 | 🟢 통과
- 요약: 🛑 운영 불가 N · 🔶 심각 N · 🔷 개선 필요 N · ⚪ 권장 N · 개발자 확인 필요 N
- 전제: <저장소 공개 여부 · 운영 중 여부 · 가입 방식. 확인된 것과 가정한 것을 구분: "저장소 비공개(GitHub 확인), 운영 전(사용자 답변), 누구나 가입 가능(코드에서 확인)">

## 한눈에 보기
<2~4 sentences. The single worst problem in plain words, and the first thing to do.>

## 지난 점검 이후
<Only on a re-scan (scan.json `changes_since_last_scan`). 새로 생긴 것 N건 / 사라진 것 N건, 한 줄씩. "사라진 것"은 스캐너에 더 이상 보이지 않는다는 뜻이며, 키는 파일에서 지워도 폐기 전까지 해결이 아닙니다. 기록된 결정(decisions)이 있으면 누가 언제 무엇을 결정했는지, 만료된 결정이 있는지도 적습니다. 처음 점검이면 이 절을 생략합니다.>

## 지금 바로 해야 할 일
1. <가장 급한 조치 — who does it, where>
2. ...
(최대 5개, 🛑 항목부터. 유출된 키가 있으면 "키 폐기·재발급"이 항상 1번입니다. 🛑가 5개를 넘으면 같은 조치끼리 묶습니다. 🛑·🔶가 없으면 실행하지 못한 핵심 점검을 다시 하는 것이 1번입니다.)

## 🛑 운영 불가 — 운영 전에 반드시 고쳐야 합니다
<이 항목이 하나라도 남아 있으면 운영에 쓰면 안 됩니다. 위험을 감수하고 진행하는 선택지도 없습니다. 없으면 "없음" 한 줄.>

### 🛑 1. <일상 언어 제목> (F-001)
- 위치: `path/to/file.js:42`
- 무슨 문제인가요: <1~2 sentences, plain words>
- 실제로 일어날 수 있는 일: <concrete scenario: who, does what, gets what>
- 고치는 방법: <step or short before/after code>
- 기술 분류: <SQL Injection (CWE-89)> · 확인 방법: <how it was verified: "로그인 없이 호출 가능한 경로임을 routes/users.js:3에서 확인">
- 분류 이유: <only when promoted or conditional: "가입만 하면 누구나 할 수 있으므로 운영 불가로 분류했습니다", "공개 저장소라면 운영 불가입니다">

## 🔶 심각 — 운영 전에 고치기를 강력히 권장합니다
<고치지 않고 운영하려면 책임자가 위험을 알고 받아들인다는 확인과 수정 기한이 있어야 합니다. 같은 형식(위치·무슨 문제·일어날 수 있는 일·고치는 방법·기술 분류). 없으면 "없음".>

## 🔷 개선 필요 — 운영 후 정한 기간 안에 고칩니다
<다음 배포, 늦어도 30일 안에. 항목당 2~3줄로 줄여도 됩니다: 제목, `file:line`, 고치는 방법.>

## ⚪ 권장 — 여유 있을 때 개선합니다
<한 줄 목록: 제목 · `file:line` · 한 줄 조치.>

## 개발자 확인이 필요한 항목
<Items where the trace could not be completed. Say what was seen, what question remains, and which tier it becomes if confirmed ("확인되면 🛑 운영 불가").>

## 문제 아님으로 판단한 항목
<One line each, only if any: what the scanner flagged and why it is harmless. For an item closed by a recorded decision: what, who decided, when ("테스트 데이터로 확인 — 홍길동 팀장, 2026-12-01"). Omit the section if empty.>

## 개인정보 안전조치 점검
<Only when the app stores customers' personal data. The table from `safety-measures-checklist.md`: 항목 | 결과(확인됨 / 미흡 / 코드로는 확인 불가) | 근거 `file:line`. "미흡" rows are also findings above; do not repeat the detail here.>

## 직접 확인할 콘솔 설정
<At most about ten lines from `owner-console-checklist.md`, only for services this project uses: where to click, what it should say, why. End with: "이 항목들은 이번 점검에서 확인하지 못했습니다. 결과에 따라 위 문제의 심각도가 달라질 수 있습니다.">

## 실행 중인 사이트 확인
<Only when the passive live-site check ran (`--url`, `.security-scan/probe.json`): the address, requests sent, each finding in plain words with its path, and what was good. Otherwise omit the section; "점검하지 못한 것" then says the live site was not tested.>

## 점검 범위
| 항목 | 결과 | 방법 |
|---|---|---|
| 비밀키·비밀번호 (현재 파일) | ✅ 이상 없음 / ⚠️ N건 | 내장 패턴 + gitleaks(실행됨/미설치) |
| 비밀키·개인정보 (git이 무시하는 파일: .env, 내보낸 파일 등) | ... | 파일 N개 확인(`meta.git_ignored_files_checked`). git으로는 올라가지 않지만 폴더 복사·FTP·Docker 이미지에는 들어갑니다 |
| 비밀키 (git 과거 기록) | ... | 커밋 N개 확인 (범위: 전체 기록 / 아직 올리지 않은 커밋) |
| 민감한 파일 (.env, 키, DB 덤프, FTP·IDE 접속 설정) | ... | |
| 개인정보 — 저장소 파일 (주민번호·연락처·계좌·주소 등; 엑셀·SQLite·압축 파일 포함) | ... | 파일 N개 확인(`meta.files_listed`), 읽지 못한 파일 N개 |
| 개인정보 — git 과거 기록 | ... | 삭제된 데이터 파일(엑셀·압축 파일 포함) N개 |
| 진입점 (경로·핸들러·페이지·MCP 도구) | 진입점 N개 중 M개 확인 / ⚠️ 로그인 확인 없는 곳 K개 | `.security-scan/entry-points.md` 를 한 줄씩 검토 |
| 개인정보 — 코드 처리 (로그·외부 전송·국외 이전·캐시·과다 조회) | ... | 직접 코드 검토 |
| 계정 흐름·비즈니스 로직 (비밀번호 재설정, 소셜 로그인, 쿠폰·결제 경합) | ... | 직접 코드 검토 |
| 라이브러리 취약점 | ... | osv.dev 조회 / 조회 안 함(오프라인), 패키지 N개 (`dependency_inventory`: 생태계별 개수, 저장소에 복사해 넣은 라이브러리), 확인하지 못한 목록 파일 N개 |
| 의심스러운 패키지 (오타 이름·존재하지 않는 이름·신규 등록) | ... | 직접 의존성 N개, 공개 레지스트리 조회 / 오프라인 이름 비교만 |
| 파일 업로드·저장소 / AI 도구·MCP / 구형 ASP·JSP·MSSQL | ... | 직접 코드 검토 (해당하는 주제마다 행을 하나씩, 없는 주제는 뺍니다) |
| 실행 중인 사이트 | ... / 확인하지 않음 | 수동 확인 약 40회 요청 (`--url` 지정 시) |
| 코드 취약점 (인젝션·XSS 등) | ... | 직접 코드 검토 + semgrep(실행됨/미설치) |
| 로그인·권한 | ... | 직접 코드 검토 |
| 서버·Docker·CI 설정 | ... / 해당 없음 | |
| 이 PC의 실행 환경 (열린 포트·도커 컨테이너·방화벽) | ... / 확인하지 못함 | scan.json `local_runtime` (읽기 전용, DB 접속 없음) |

도구 실행 상태: <each entry of scan.json `tools` with its status, e.g. gitleaks 미설치 · osv-api 실행됨 · npm-audit 건너뜀(lockfile 없음)>

## 점검하지 못한 것
- <tools not installed, history scan cut off, folders skipped, live server not tested, cloud console settings not visible, ...>
- <every entry of scan.json `coverage_gaps`: files the scanner skipped because they took too long or that made it stop (say whether you read them yourself), steps that did not finish (`scanner_parts_that_did_not_finish`: name the step, for example the git history check), lines too long to check in full, unreadable data files (binary .xls/.doc, .hwp, .pdf…), archives that could not be opened (7z, rar, password-protected), partially scanned large files, Git LFS pointers, symlinks not followed, office files that could not be extracted, dependency manifests without readable versions. These are "not inspected", never "clean".>
- <entry points you could not review, and why; routes the scanner cannot see (cron, queues, dynamic registration)>
- 이 점검은 코드와 설정 파일만 봅니다. 실제 서버·클라우드 콘솔 설정과 실행 중인 서비스는 확인하지 못했습니다.

## 개인정보가 노출되었을 때
<Only if a 🛑 personal-data finding exists: the four steps from `personal-data.md` section 7, including the 72-hour reporting rule and "오늘 개인정보 보호책임자에게 알리기".>

## 키가 노출되었을 때
<Only if a secret was exposed: the five steps from "When a secret was exposed" below, with the console location for each leaked key type.>

## 고친 뒤
문제를 고친 다음 보안 점검을 다시 실행해 판정이 바뀌는지 확인해 주세요.
```

If a 🛑 personal-data finding exists (data in a tracked or served file, in git history, in
an image or upload, or readable through a route without login), "지금 바로 해야 할 일" always includes "개인정보 보호책임자에게 오늘
알리기" right after any key revocation.

The summary counts are confirmed findings per tier. Prompt-injection text, missing lockfiles
and other `hygiene` notes are ordinary findings once you have verified them; tier them like
anything else. The exception is a note with `severity: info`: context, no F-number, not
counted (`verification.md`).

In the conversation, show one line per finding in the form
`🛑 고객 주문 목록을 로그인 없이 내려받을 수 있음 — src/app/api/orders/route.ts:12`, grouped by tier.

## findings.json

Save the same findings in machine-readable form as `.security-scan/findings.json`, so the next
scan, a ticket system or a dashboard can use them. No secret values and no personal data, by
the same rules as the report. `scan.py --check-report` validates this shape.

What `--check-report` refuses (SKILL.md step 4): a secret value (a key, a login token, a
password written out in a sentence), a phone or landline number, an account, card, licence,
passport or registration number, any e-mail address that is not an example or an agency
contact, a partly masked value of any of these (`김*수`, `박○연`, `010-2345-****`, `ab***@…`), a
verdict that contradicts the findings, a missing section (한눈에 보기, 지금 바로 해야 할 일,
🛑 운영 불가, 🔶 심각, 점검 범위, 점검하지 못한 것), a 요약 line whose tier counts differ from
the open findings in `findings.json` (pass both files in one call), an `entry_points.total`
below the scanner's own count, or work-sheet rows left empty while they are claimed as
reviewed. It cannot recognise a full name or a birth date: keeping those out is your job. It
checks form, not judgement: passing it does not make a finding right.

```json
{
  "scanned_at": "2026-12-18 14:02",
  "commit": "a1b2c3d",
  "mode": "full",
  "verdict": "red",
  "assumptions": {"repository": "private (confirmed)", "live": "not yet (user)", "signup": "open (code)"},
  "core_checks_missing": [],
  "entry_points": {"total": 26, "reviewed": 26, "why_not_all": ""},
  "findings": [
    {
      "id": "F-001",
      "tier": "blocker",
      "title": "고객 주문 목록을 로그인 없이 내려받을 수 있음",
      "category": "access-control",
      "cwe": "CWE-306",
      "where": "src/app/api/orders/route.ts:12",
      "other_locations": [],
      "how_verified": "로그인 확인 없이 호출되는 경로임을 route.ts:12에서 확인",
      "fix": "핸들러 첫 줄에서 세션을 확인하고 본인 주문만 조회",
      "status": "open",
      "decision_item": "lead:routes-without-auth:src/app/api/orders/route.ts"
    }
  ],
  "needs_developer": [{"id": "Q-001", "title": "...", "where": "...", "tier_if_confirmed": "blocker"}],
  "not_checked": ["실행 중인 서버", "클라우드 콘솔 설정"]
}
```

`verdict` is `red` / `orange` / `yellow` / `green` (🔴 🟠 🟡 🟢). `tier` is `blocker` (🛑),
`serious` (🔶), `moderate` (🔷) or `hardening` (⚪). `id` values stay stable across re-scans
of the same problem so that a `finding:<id>` decision keeps pointing at it. `status` is
`open`, `fixed-unverified`, `accepted-risk` or `closed-by-decision`. `decision_item` is the id
to pass to `--record-decision` when the finding maps to one scanner item; omit it otherwise
(a finding merged from several items has none; personal data that is only in git history is
`file:<path>`). The id is shown at the end of the finding's title in the report and is what
the work sheet's "문제 있음(F-번호)" refers to.

`category` is free text in kebab-case (`secret`, `personal-data`, `access-control`,
`injection`, `xss`, `file-handling`, `dependency`, `configuration`, `ai`, `business-logic`).
`cwe` is optional: leave it out when none fits. `where` is `file:line`; for something that is
missing (no lockfile, no `.gitignore`) name the file or folder where it belongs, without a
line. `entry_points.total` is the number of rows on the work sheet as you left it. `cwe` holds
the main one (name a second in the report text). `core_checks_missing` and `assumptions` are
free text. A `needs_developer` entry may carry `other_locations`. For something about the
repository as a whole, `where` is `.`. A finding that comes from a `hygiene` note or from
several items merged has no scanner item id: leave `decision_item` out (`finding:<id>`
still works for a decision).

A finding closed by a recorded decision (a key the owner rotated, a file the owner confirmed
as test data) stays in the list with `status: "closed-by-decision"` and the name behind the
decision in `how_verified`; it does not count toward the verdict. Every other status does,
including `accepted-risk` and `fixed-unverified`.

## When a secret was exposed

Always include this, in this order, because non-developers commonly believe that deleting the
line is enough:

1. **폐기·재발급이 먼저입니다.** 해당 서비스 콘솔에서 키를 폐기하고 새로 발급받습니다.
   파일에서 지우는 것만으로는 소용이 없습니다. git 기록에 남아 있고, 이미 복사됐을 수 있습니다.
2. 새 키는 `.env`(git에 올리지 않는 파일)나 배포 서비스의 환경변수 설정에만 넣습니다.
3. `.gitignore`에 `.env`를 추가합니다.
4. 해당 서비스의 사용 내역·청구 내역에서 모르는 사용이 있었는지 확인합니다.
5. git 기록에서 지우는 작업(history rewrite)은 모든 팀원에게 영향을 주므로 개발 담당자와
   상의해서 진행합니다. 키를 폐기했다면 급하지 않습니다.

Name the service and where its key page is when you can tell from the key type.
