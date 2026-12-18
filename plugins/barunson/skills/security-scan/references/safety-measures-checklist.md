# Legal minimum for systems that hold personal data

Load this when the application stores customers' personal data (members, orders, guests,
recipients) or sends advertising messages. It maps the Korean rules a small service is actually
held to onto what a code review can and cannot show.

Sources (checked against the law text, 2026-12):

- 「개인정보의 안전성 확보조치 기준」 (개인정보보호위원회고시 제2026-9호, 2026-07-01 시행). The
  notice that says what "안전조치" under 개인정보 보호법 제29조 means in practice.
- 「정보통신망 이용촉진 및 정보보호 등에 관한 법률」 제50조 (영리목적의 광고성 정보 전송 제한).

This is a review checklist, not legal advice. Article numbers are given so the 개인정보
보호책임자 or a lawyer can look them up; the notice is revised from time to time, so when a
decision depends on the exact wording, read the current text. Never tell the reader "법 위반이
아닙니다"; say what the code shows.

## How to use it

For each row decide one of three results and put the table in the report when the app stores
customer data:

- **확인됨**: you saw the control in the code or configuration (`file:line`).
- **미흡**: the code shows the control is missing or wrong. This is a finding; tier it with the
  guide in the last column and `verification.md`.
- **코드로는 확인 불가**: the control lives in a console, a policy document or an operating
  procedure. It goes to "직접 확인할 콘솔 설정" (`owner-console-checklist.md`), not into the
  findings.

Put in the table only the rows that apply: leave out what the app does not do (no advertising
messages: no 제50조 rows). When the feature a requirement needs is absent altogether (customer
data is stored but nothing asks for a login in front of the admin pages), the result is **미흡**
if the requirement cannot be met without it, otherwise **코드로는 확인 불가**.

The tier in the last column is the floor for a missing legal minimum. When `personal-data.md`
section 5 rates the same problem higher (a public route, 고유식별정보), use the higher tier.

A 미흡 row that is only the consequence of another finding (no login at all, so no lockout
and no access record either) points to that finding's F-number: it is not a new finding. And
when no code in the repository stores or reads personal fields (a prototype with a fixture
file and nothing else), leave the table out and say so under "점검하지 못한 것".

A missing legal minimum is a finding in its own right even when no attack path is visible:
the duty exists regardless, and after a leak the absence of these measures is what the
regulator looks at first.

## 1. Access rights and accounts (고시 제5조)

| Requirement | What to look for in the code | Tier guide when 미흡 |
|---|---|---|
| ① 업무에 필요한 최소한의 범위로 접근 권한을 차등 부여 | Admin screens and APIs: is there more than one role, and does each endpoint check it? A single "admin" flag that opens every customer record to every staff account | 🔷; 🔶 when every logged-in user can reach all customer data |
| ③ 권한 부여·변경·말소 내역을 기록하고 최소 3년 보관 | A log or table written when a staff account or role is created, changed or removed | 🔷 |
| ④ 취급자별로 계정을 발급하고 공유하지 않음 | One shared admin login (`admin` / one password in `.env`, a hard-coded admin password, HTTP basic auth with a single credential) | 🔶 for a shared hard-coded admin login |
| ⑥ 일정 횟수 이상 인증 실패 시 접근 제한 | Lockout or throttling on the admin/staff login and on customer login (`rate-limiting.md`) | 🔶 on the admin login, 🔷 on others |

## 2. Access control (고시 제6조)

| Requirement | What to look for | Tier guide |
|---|---|---|
| ① 접속 권한을 IP 주소 등으로 제한, 불법적인 유출 시도 탐지 | Admin pages and database ports reachable from anywhere (compose `ports`, security-group rules, no IP restriction in nginx/Caddy/IIS config). Much of this is console-only | Database or DB admin UI open to the internet: 🛑 |
| ② 외부에서 개인정보처리시스템에 접속할 때 안전한 인증수단(인증서, 보안토큰, 일회용 비밀번호 등) 적용 | Admin/staff login from the internet with a password only, no second factor, no VPN | 🔶 |
| ③ 인터넷 홈페이지, P2P, 공유설정 등으로 개인정보가 공개·유출되지 않도록 조치 | Everything in `personal-data.md` about public pages, sitemaps, `served_publicly` files, public buckets, open directory listings | Usually 🛑 |
| ④ 일정 시간 업무처리를 하지 않으면 자동으로 접속 차단 | Session lifetime for staff/admin sessions: cookies or tokens that never expire, `expiresIn` of months (`jwt-weak-options`) | 🔷 |

## 3. Encryption (고시 제7조)

| Requirement | What to look for | Tier guide |
|---|---|---|
| ① 인증정보를 저장·송수신할 때 암호화, 비밀번호는 복호화되지 않도록 일방향 암호화 | Passwords stored in plain text, with reversible encryption, or with a fast unsalted hash (MD5, SHA-1, plain SHA-256); passwords sent in a URL or written to logs (`weak-hash`, `weak-crypto`) | Plain text or reversible: 🛑. Fast unsalted hash: 🔶 |
| ② 이용자의 주민등록번호, 여권번호, 운전면허번호, 외국인등록번호, 신용카드번호, 계좌번호, 생체인식정보는 암호화하여 저장 | Columns or fields holding these in clear text (schema files, models, `personal_data_columns` categories). For this company: bank accounts on "마음 전하실 곳" pages count | 🛑 for 주민등록번호, 🔶 for the others; 🛑 when combined with a readable list API |
| ④ 인터넷망 구간으로 송수신할 때 암호화 | `http://` endpoints for login or data, `sslmode=disable`, `Encrypt=false`, `TrustServerCertificate=true`, `verify=False`, `rejectUnauthorized: false` on connections that leave the host | 🔶; 🛑 for login or payment pages served without TLS |
| ⑤ 취급자 컴퓨터, 모바일 기기, 보조저장매체에 저장할 때 암호화 | Customer exports written to a laptop folder, the repository, a shared drive; unencrypted database dumps and backups | A customer export in the repository is already 🛑 by the personal-data rules |

Encryption with a key committed next to the data (`weak-crypto`: hard-coded key, fixed IV, ECB
mode) does not satisfy these rows.

## 4. Access records (고시 제8조)

| Requirement | What to look for | Tier guide |
|---|---|---|
| ① 개인정보취급자의 접속기록을 1년 이상 보관 (5만 명 이상의 정보주체, 고유식별정보 또는 민감정보를 처리하면 2년 이상) | Is there any record of *who* (staff account) viewed, searched, changed or downloaded *which* customer record, and *when*, from *where*? An ordinary web-server access log does not say which staff member saw which customer | 🔷 when absent; 🔶 with bulk export or download features |
| ② 접속기록과 개인정보 다운로드를 점검 | Export/download endpoints (`pii-export`): is each download recorded with a reason, and is anyone alerted on bulk downloads? | 🔷; say it as a recommendation when the review itself is an operating procedure |
| ③ 접속기록이 위·변조, 도난, 분실되지 않도록 보관 | Access records in the same table the application can update or delete; logs only on the web server's disk | 🔷 |

Log the fact of access, never the personal data itself (`personal-data.md`, logging).

## 5. Output, copying and destruction (고시 제12조, 제13조)

| Requirement | What to look for | Tier guide |
|---|---|---|
| 제12조 ① 출력(화면 표시, 인쇄, 파일 생성)할 때 용도를 특정하고 항목을 최소화 | List and export APIs that return every column (`over-fetch`), admin tables showing full phone, address, account by default, Excel export of everything | 🔷; 🔶 when reachable by low-privilege accounts |
| 제13조 파기: 보유기간이 지나거나 목적을 달성한 개인정보는 복구할 수 없게 파기 | Is there any deletion or anonymisation job? Does "회원 탈퇴" delete or only flag? Are uploaded files, backups and logs covered? A schema with no retention field and no deletion code | 🔷; 🔶 when data of past events (weddings long over, cancelled orders) accumulates without limit |

## 6. Advertising messages (정보통신망법 제50조)

Lead `marketing-message`. Applies to SMS/LMS, 알림톡·친구톡, e-mail and push sent for
commercial advertising. Information messages about the customer's own order are not
advertising, but a "주문 안내" that carries a promotion is.

| Requirement | What to look for | Tier guide |
|---|---|---|
| ① 수신자의 명시적인 사전 동의 (거래관계가 있는 경우의 예외 있음) | A separate marketing-consent field that the send code actually checks. A single "약관 전체 동의" checkbox, or a campaign query that selects every customer | 🔶 when sends ignore consent |
| ② 수신거부·동의 철회 시 전송 금지 | An opt-out flag checked at send time; an unsubscribe link or 수신거부 number that really updates it | 🔶 |
| ③ 오후 9시부터 다음 날 오전 8시까지 전송하려면 별도의 사전 동의 | Scheduled or batch sends with no time-of-day check; queues that retry at night | 🔷 |
| ④ 전송자의 명칭·연락처, 수신거부 방법을 명시 | Message templates: sender name, the "(광고)" marking, free opt-out instructions | 🔷 |
| ⑧ 수신동의 여부를 정기적으로 확인 | A stored consent date and a re-confirmation job | ⚪ as a reminder; it is an operating duty |

Violations here are fined per case, so a bulk-send feature with no consent check is worth
raising even in a prototype.

## 7. What code can never show

Put these in "직접 확인할 콘솔 설정" / "점검하지 못한 것", not in the findings: the internal
management plan (내부 관리계획), staff training, contracts with processors (위탁 계약) for hosting,
SMS, printing and delivery partners, the privacy policy's match with what the code really
collects and sends abroad (국외 이전 고지), physical security, and backup and recovery tests.
When the code shows a third party or an overseas API receiving personal data, name it so the
owner can check it against the privacy policy (`personal-data.md`).
