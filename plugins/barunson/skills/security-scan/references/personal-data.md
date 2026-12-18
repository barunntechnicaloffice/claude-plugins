# Personal data (개인정보): strict mode

This company handles wedding-invitation orders: names of couples and parents, phone numbers,
addresses, bank accounts for gifts (마음 전하실 곳), photos, guest lists, RSVP answers and
sometimes identity-verification results. Under 개인정보 보호법 a leak brings notification and
reporting duties and fines whether or not the project was "just a prototype". Non-developers
leak personal data less through code bugs than by committing a real export to make a prototype
look realistic, logging it, or sending it to an outside service.

This skill is **deliberately strict about personal data**. When in doubt, assume it is real,
assume it is reachable, and say so.

## 1. How you handle personal data during the scan (non-negotiable)

Reading a file sends its contents to the AI model provider. Opening a customer export is
therefore itself a disclosure of customer data to a third party outside Korea. So:

1. **Never open a file listed in `personal_data` or `git_history.personal_data_in_history`**
   with Read, `cat`, `head`, `grep`, `git show`, `git log -p`, a notebook viewer or any other tool.
   Judge from the scanner's counts, `personal_data_columns`, `file_name_suggests_personal_data`
   and `served_publicly`. If that is genuinely not enough to decide real vs synthetic, run
   `scan.py --peek <file>`, which prints only column categories and value shapes (가/a/0).
   Never open the raw file even then.
2. **Never search for personal data yourself.** No `grep 010-`, no regex hunts over data
   folders, no `git log -p` on data paths. Those print the values into the conversation. The
   scanner already counts them without printing.
3. **Never connect to a database, an admin API or a business MCP server** (orders, customers,
   delivery, editor documents, mongodb) to "check whether the data is real" or to test an
   endpoint. The scan is about the repository. Live data is out of scope.
4. **Never copy personal data anywhere**: not into the report, the conversation, a subagent
   prompt, a commit message, a test fixture, an issue, a web search or a fetched URL. This also
   applies to masked forms that still identify someone (`김*수`, `010-****-1234`, the last four
   digits of an account). Report file, line range, field categories and counts only.
5. **Source code is different**: you must read it. If a source line contains a real-looking
   phone number, e-mail or name, do not quote that line; describe it ("`src/seed.ts:12`에 실제
   고객으로 보이는 휴대전화 번호가 있습니다").
6. **Screenshots, photos and PDFs** (ID cards, bank-book copies, invitation proofs) are not
   opened. If their names or folders suggest personal documents, report them from the file name.

## 2. What the scanner reports

`personal_data` lists every file with:

| Field | Meaning |
|---|---|
| `resident_registration_numbers`, `foreigner_registration_numbers` | 주민등록번호/외국인등록번호 shapes, with or without hyphen |
| `resident_registration_numbers_placeholder` | Textbook examples only (`900101-1234567` and the like, wrong check digit, in docs/tests/forms). Not counted as real and never a blocker by itself; mention once if the file is a data file |
| `approx_rows`, `first_line`, `column_count`, `partially_scanned`, `tracked` | Lines in the file (not records: one long SQL `INSERT` holding 50 people is 1, so quote the identifier counts instead), first line with an identifier, number of columns, whether only the start of a large file was read, whether git tracks it |
| `synthetic_looking_names`, `synthetic_check.name_columns`, `.rows_with_placeholder_names`, `.real_looking_identifiers`, `.not_judged` | Occurrences of placeholder names (홍길동, 김철수, test…) anywhere in the file; how many columns hold names; rows whose name is a placeholder; identifiers that pass as real; a fixed reminder of what the check cannot judge (it does not say such columns exist). A count key that is absent is 0 |
| `rrn_with_old_checksum` | How many pass the pre-2020 checksum. **Numbers issued since October 2020 do not follow the checksum**, so a low value does NOT mean the numbers are fake. |
| `mobile_numbers_real_looking`, `mobile_numbers_synthetic` | Distinct mobile numbers; synthetic means 010-0000-0000, 010-1234-5678, repeated digits |
| `emails_real_looking` | Distinct addresses that are not example/test/noreply domains |
| `card_numbers_luhn_valid`, `test_card_numbers` | Card numbers passing the Luhn check; published test cards counted apart |
| `bank_account_like_numbers`, `driver_licence_numbers`, `passport_like_numbers`, `korean_addresses`, `identity_verification_ci_di`, `landline_numbers` | Further identifiers. Passport shapes are counted only where the line or the column header says 여권/passport (product and order codes have the same shape) |
| `personal_data_columns` | Categories of the header/keys (name, phone, address, resident_registration_number, guest_or_rsvp, health_or_sensitive, …). The header text itself is never output. |
| `file_name_suggests_personal_data` | 고객/회원/주문/하객/명단/customers/members/export/backup… |
| `served_publicly` | Under `public/`, `static/`, `uploads/`… : downloadable by URL once deployed |
| `source` | `text`, `office document text` (xlsx/docx/pptx/hwpx read from XML), `text/HTML table saved with an office extension` (the usual "Excel download" of old admin pages), `sqlite database, opened read-only`, `archive, read in memory (N of M members inspected)`, `binary office file: readable text fragments only (partial)`, or "not readable" |
| `basis` | Why the file was flagged: `identifiers found`, `personal-data column names` (a table with name/phone/address-like columns even if no identifier pattern matched), or `file name only` |
| `korean_name_shaped_cells` | How many cells look like a Korean personal name (count only). Supports the call when a table has names and birth dates but no phone numbers |
| `git_ignored` | The file is not tracked by git. It still exists in the folder: see `verification.md`, rule 7, for when that is a finding |
| `archive` | For archives: member counts, members with personal-data names, sensitive members (`.env`, keys, dumps), whether it was encrypted or cut off. Member names are never listed |
| `content_id` | A short hash of the file's content, used as the id for a recorded decision (`pii:<content_id>`). It changes when the file changes |

Also check `git_history.personal_data_in_history`, `git_history.deleted_data_files` and
`coverage_gaps` (binary `.xls/.doc`, `.hwp`, `.pdf`, 7z/rar and password-protected archives,
partially scanned huge dumps, Git LFS pointers, symlinks). Files the scanner could not read are
**not cleared**: list them as not inspected.

What the counts include:

- Files under `tests/`, `samples/`, `fixtures/`, `docs/` are flagged like any others
  (`in_test_or_docs` is a hint for the real-or-synthetic question, not an excuse).
- Git-ignored exports, dumps, archives and `.env` files are inspected and marked `git_ignored`.
- Archives and SQLite files are read in memory, read-only, never extracted to disk. An archive
  inside an archive is not opened.
- Office files and archives that were committed and later removed are read from git history
  (`git_history.binary_files_inspected`); the ones that could not be read are in
  `coverage_gaps.removed_office_or_archive_files_in_history_not_inspected`.
- Images are flagged by name only when the name says it is an identity or financial document
  (주민등록증, 신분증, 통장사본, 여권, passport, id card…) or a personal-data name under an
  upload folder. An icon called `customer.png` is not personal data.
- A `.sql` file counts as a dump only when it carries rows (`INSERT`/`COPY`) or is named like
  one. Schema migrations are code.
- The synthetic check also runs on JSON/JSONL, xlsx and HTML-table files.

## 3. Real or synthetic?

Treat data as **real** unless the evidence that it is synthetic is clear:

- Synthetic evidence: every name is a placeholder (홍길동, 테스트, 고객1), every phone is
  `mobile_numbers_synthetic`, e-mails only on example domains, addresses only
  `korean_addresses_synthetic` (샘플구, 예시로, OO동), the file is generated by a seed
  script you can read and that uses a faker library.
- For CSV/TSV files the scanner does this check per row: `synthetic_check.all_values_look_synthetic`
  is true only when every name cell is a placeholder and no real-looking identifier of any kind
  was found. When it is true, the file is **obviously synthetic**: not a finding, no notice to
  the 개인정보 보호책임자. Write one line under "문제 아님으로 판단한 항목" giving the basis
  (rows checked, placeholder names, synthetic phones/addresses, `not_judged`). If the file sits
  in a served folder, add a ⚪ 권장 line "keep exports out of `public/`", because the next export
  dropped there may be real. When `all_values_look_synthetic` is false or missing, or
  the file has free-text columns you cannot judge from the counts, the normal rule applies:
  unknown origin is 🛑 until the owner confirms.
- Not synthetic evidence: the file is in `tests/` or `fixtures/` (people copy real exports into
  fixtures), a low `rrn_with_old_checksum`, "it is a prototype", a single `test` row.
- Mixed (some synthetic, some real-looking): treat the whole file as real.
- Business data (wedding-hall addresses and phone numbers, company representative numbers) is
  not personal data. Say why you judged so, in one line under "문제 아님으로 판단한 항목".

When you cannot tell, report it as a 🛑 운영 불가 finding with the line "실제 개인정보가
아님을 담당자가 확인하기 전까지는 실제 데이터로 취급합니다". Do not park it as a mere question.

## 4. Tier (stricter than the general scale)

Personal-data findings use the four tiers of `verification.md`, with this stricter table. Nothing
here may be demoted by the general rules.

| Situation | Tier |
|---|---|
| Real personal data in a tracked file, or anywhere in git history | 🛑 운영 불가 |
| Any real 주민등록번호, 외국인등록번호, passport or driver-licence number, card number, bank account with owner, health or other 민감정보, CI/DI, password, even a single one | 🛑 운영 불가 |
| Personal data in a folder that is served publicly (`served_publicly`) | 🛑 운영 불가 |
| Pages showing a person's contact details, address, account or 민감정보 that open without login **and** are listed in a sitemap or open to crawlers (no `noindex`, `robots.txt` allows them) | 🛑 운영 불가 |
| Real data in an untracked file that is not git-ignored (one `git add .` away) | 🛑 운영 불가: fix before the next push |
| Data of unknown origin (cannot tell real vs synthetic) | 🛑 운영 불가 until the owner confirms it is synthetic |
| A data file the scanner could not read, whose name or folder suggests personal data | 🛑 운영 불가 until the owner confirms |
| Obviously synthetic data | Not a finding; one line saying it looks synthetic and why |

For the code-level checks in section 5, the levels written there map as follows:

| Level written in section 5 | Tier |
|---|---|
| Critical | 🛑 운영 불가 |
| High | 🔶 심각, **promoted to 🛑** when it involves 고유식별정보, 민감정보, card or account data, or is reachable without a login (or with an open sign-up) |
| Medium | 🔶 심각 (these are legal duties under 개인정보 보호법, so fix them before production) |
| Low | 🔷 개선 필요 |

Removing the file in a new commit does not remove it from history. If real personal data was
ever pushed, the report must say plainly that this is a possible 개인정보 유출 and must go to the
개인정보 보호책임자 and the development lead **today**: section 7.

## 5. Code-level checks

Every item below is a finding when present; rate it with the mapping table at the end of section 4.

**Collection and storage**
- **주민등록번호**: 개인정보 보호법 제24조의2 forbids processing it unless a law specifically
  requires it. Any collection field (`rrn`, `jumin`, `ssn`, `resident_no`, `주민번호`) is a finding
  even if encrypted: ask what law requires it. Stored without encryption: Critical (제24조의2②
  requires encryption). Sign-up must work without it (제24조의2③). When you see the field but
  not how it is stored (no schema in the repository): 🛑, with the condition written out
  (처리 근거와 암호화 여부를 확인하기 전까지).
- **고유식별정보** (passport, driver-licence, 외국인등록번호) and **민감정보** (health, religion,
  union, political views, biometric data; 제23조): need separate consent and encryption.
- **Passwords**: bcrypt/scrypt/argon2 only. Plain text, reversible encryption, MD5/SHA-1/plain
  SHA-256: High (🔶), plain text or reversible: Critical. Being used by the login route is not
  "reachable without a login" for the promotion rule; hashes that an open route or an
  injection hands out are.
- **Card number, expiry, CVC**: never stored by the app. Any field for them: Critical.
- **Bank accounts for gifts** (청첩장 계좌): stored and shown only for the invitation's life;
  not in list APIs, search, logs, OG tags or analytics.
- **Collecting more than the screen needs** (birth date, full address, parents' phone numbers for
  a feature that does not use them): Medium. Data minimisation is a legal duty (제16조).
- **Children under 14** (sign-up without age check where children may join): Medium; 법정대리인
  consent is needed.
- **Identity verification** (NICE, KCB, PASS, PortOne certification): CI/DI values are
  고유식별정보-grade identifiers. Stored in plain text, logged, or sent to the browser: High.

**Who can read it**
- **List/search APIs** returning phone, address or account fields without login, or to any
  logged-in user (IDOR): Critical / High.
- **Over-fetching**: `SELECT *`, whole documents, `res.json(user)`, `fields='__all__'` returning
  phone, address, password hash or internal notes the screen does not show: High on a public
  route, Medium behind login.
- **Order or invitation lookup** by name + phone with no rate limit: enumeration of customers
  (High). Lookup by short or sequential ID: High.
- **Public invitation pages** (모바일 청첩장, RSVP, 방명록): unguessable IDs, `noindex`
  (`<meta name="robots" content="noindex">` or `X-Robots-Tag`), no names/phones/accounts in
  `og:` tags, sitemaps or page titles, an expiry or deletion after the event, guest lists and
  RSVP answers visible only to the couple. Missing any of these: Medium; indexed or listable
  guest lists: High.
- **Search-engine exposure** (`sitemap-personal-pages`, `robots-allow-all`, `search-indexing`,
  `html-page-with-pii` leads). Once a crawler has a page, the data sits in search results,
  caches and web archives long after the code is fixed, so judge this strictly:
  - A sitemap that lists one URL per customer, member, order, invitation or guest list hands
    every such page to every crawler and to anyone who fetches `/sitemap.xml`. An
    "unguessable" ID or slug stops protecting the page the moment the sitemap publishes it.
    Pages with contact details, address, account or memo fields, open without login: Critical.
    Pages that need a login or show names only: High. Pages whose content is not in the
    repository, or that show no personal field yet: 🔶 with the condition in the finding (🛑
    once the page shows contact, account or memo fields); the promotion rule of section 4
    is for pages that do show personal data.
  - `robots.txt` that allows everything (`Allow: /`, empty `Disallow:`, Next.js `allow: '/'`)
    while personal or admin pages are reachable without login, and those pages lack
    `noindex` / `X-Robots-Tag`: High (Critical together with a sitemap, as above).
  - A person's name, phone, e-mail or address in `<title>`, meta description, OG or Twitter
    tags: High. Search results and link previews show it without anyone opening the page.
  - Comments such as "intentional", "test only" or "not for production" next to the code do
    not lower the tier: the route is live whenever the server runs.
  Fix: remove the personal URLs from the sitemap, `Disallow` those paths, send
  `X-Robots-Tag: noindex, nofollow` on every personal or admin response, keep personal values
  out of titles and meta tags, and put the pages behind login. If the site was ever reachable
  from the internet, ask for removal in Google Search Console (Removals) and Naver Search
  Advisor (웹 페이지 수집 요청 삭제) as part of the leak response in section 7.
- **Admin screens**: server-side role check, masked display (홍*동, 010-****-5678) in lists with
  full view on demand, and an access record (접속기록) of who viewed or downloaded what.
  Missing access records on screens that show or export customer data is a finding here
  (🔷; 🔶 when the screen lists or exports customers in bulk, as in
  `safety-measures-checklist.md`), even though audit logging is not a finding elsewhere: 「개인정보의 안전성
  확보조치 기준」 requires it.
- **Excel/CSV export** (`pii-export` lead): admin-only, logged, generated in memory and not left
  in `public/`, `tmp/` or the repository. Export endpoint without role check: Critical.
- **Uploaded photos and documents**: private bucket or signed URLs with short expiry, random
  names, not listable. Strip EXIF metadata (photos carry GPS location of the home) before
  publishing: Medium if missing.

**Where it travels**
- **Logs and error trackers** (`pii-logging` lead): request bodies, user objects, phone, e-mail,
  tokens, passwords. Passwords, tokens, 주민등록번호, card data in logs: High. Phone/e-mail/
  address in logs: Medium. Sentry `sendDefaultPii: true` or session replay without masking: Medium.
- **URLs** (`pii-in-url` lead): personal data or tokens in query strings end up in browser
  history, server logs, Referer headers and analytics. Medium; High for tokens and 주민등록번호.
- **Browser storage** (`pii-client-storage`): profiles, phone numbers, addresses in
  `localStorage`/`AsyncStorage` survive logout and are readable by any script. Medium.
- **Third parties** (`third-party-tracking`, `pii-to-third-party`): analytics, ad pixels,
  session-replay (Hotjar, Clarity, LogRocket, FullStory), chat widgets, Slack/Discord webhooks,
  Google Sheets, e-mail/SMS providers. Each recipient of personal data is a 처리위탁 (제26조)
  that must be disclosed in the 개인정보 처리방침. Personal data sent to ad/analytics tools
  (`identify(email)`, phone in event properties, URLs with personal data on tracked pages):
  High. Other undisclosed recipients: Medium, "needs owner confirmation that it is disclosed".
- **LLM and other overseas APIs** (OpenAI, Anthropic, Google, US-hosted SaaS): sending customer
  data abroad is a 국외 이전 (제28조의8) and needs consent or disclosure of the items,
  country, recipient and purpose. Customer data in prompts: Medium, and High if 고유식별정보,
  민감정보 or accounts are included. Also check that prompts and responses are not logged to
  observability tools (LangSmith, Helicone) with the personal data in them.
- **Caching**: a page or API response that contains one user's data but is cached for everyone
  (CDN, Next.js static rendering or `revalidate`, `Cache-Control: public`) shows one customer's
  data to the next visitor: Critical. See `frontend-privacy-and-caching.md`.
- **Transport**: personal data over plain `http://` (APIs, webhooks, image URLs): High.

**Retention and deletion**
- No way to delete an account or an invitation, or data kept forever after the purpose ended
  (제21조 파기): Medium.
- Backups, dumps and exports kept in the repository, in a web-served folder or on a shared
  drive without expiry: see the tier table above.

## 6. Wording for the report

Plain and specific, and never with the values: "고객 14명의 휴대전화 번호와 주민등록번호 형식
값 2건이 들어 있는 파일(`data/customers.csv`)이 git에 올라가 있습니다. 이 저장소를 볼 수 있는
모든 사람이 내려받을 수 있습니다." Say which categories (이름, 연락처, 주소, 계좌…), how many,
where, and who can reach it.

## 7. When real personal data has been exposed

Put this section in the report whenever a 🛑 personal-data finding involves data that is or was in git, in a served folder or sent elsewhere. In order:

1. **더 퍼지지 않게 막습니다.** 저장소 공유, 배포, 외부 전송을 멈춥니다. 공개 저장소라면 바로
   비공개로 바꿉니다. 파일 링크를 다른 사람에게 보내지 않습니다. 개인정보 페이지가 검색엔진에
   노출되었을 수 있다면 Google Search Console(삭제)과 네이버 서치어드바이저에서 색인 삭제를
   요청하고, 서버 접속 기록에서 `/sitemap.xml`과 해당 페이지를 가져간 크롤러를 확인합니다.
2. **오늘 개인정보 보호책임자와 개발 책임자에게 알립니다.** 유출인지, 신고 대상인지는 그분들이
   판단합니다. 1천 명 이상이거나, 민감정보·고유식별정보(주민등록번호 등)가 포함되었거나, 외부의
   불법 접근으로 유출된 경우에는 알게 된 때부터 **72시간 이내**에 개인정보보호위원회 또는
   한국인터넷진흥원(KISA)에 신고해야 합니다(개인정보 보호법 제34조, 시행령 제40조). 정보주체에
   대한 통지도 지체 없이 해야 합니다. 그래서 "나중에"가 아니라 "오늘" 알려야 합니다.
3. 실제 데이터 파일을 지우고 가짜 예시 데이터로 바꿉니다. 파일을 지운 새 커밋만으로는 git 기록에
   남으므로, 기록에서 지우는 작업은 개발 담당자와 함께 진행합니다.
4. 그 파일이 이미 복사되었을 수 있는 곳(포크, 배포 서버, 공유 드라이브, AI 도구 대화 기록)을
   담당자에게 함께 알립니다.

An AI assistant must not decide that a leak is "not reportable", must not rewrite history, and
must not delete the evidence on its own. Recommend, then let the responsible people decide.

## 8. Two counting rules

- Author and maintainer e-mail addresses in package manifests, lock files, licences,
  changelogs and READMEs are published on purpose. In those files e-mail addresses alone do
  not make a personal-data entry; any other identifier (a phone number, a resident number)
  still does.
- An e-mail-shaped string inside a URL login (`scheme://user:password@host`) is counted as a
  secret, not as an e-mail address.
