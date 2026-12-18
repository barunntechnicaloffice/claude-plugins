# Settings that are not in the code: the owner's console checklist

A repository scan cannot see what was clicked in a console. For an app built with an AI
assistant, some of the worst exposures live exactly there: a bucket made public, a database
open to the internet, a key that was never restricted. This file turns "we could not check
that" into a short list the owner can go through in a few minutes.

## How to use it

1. Pick only the services this project really uses (from `stack.frameworks`, the dependency
   list, environment variable *names*, config files). Do not print the whole file.
2. Put at most about ten lines in the report section "직접 확인할 콘솔 설정", most dangerous
   first, each as: where to click, what it should say, and why it matters, in plain words.
3. These are questions, not findings. They do not change the verdict, with one exception: when
   the code itself shows the unsafe setting (a public ACL in code, a rule file in the repo),
   that is a normal finding.
4. Do not log in to any console, call any cloud API, or ask the user for a console password or
   token to check for them. If the user reports a result ("버킷이 공개로 되어 있어요"), treat
   it as a new finding and tier it.

## Every project

- **Leaked or exposed keys**: revoke and re-issue in the provider's console. Deleting the line
  from the code does nothing to the key (see `report-template.md`, "When a secret was exposed").
- **Who has access**: the list of people on the hosting, database, storage, domain and git
  accounts. Former staff and contractors removed; no shared logins; two-factor on for all.
- **Spending limits and alerts** on anything billed per use (LLM APIs, SMS, e-mail, maps,
  cloud): a hard limit or at least an alert, so a leaked key or an abused endpoint is noticed
  the same day.
- **Backups**: they exist, they are not in a public place, and a restore was tried once.
- **Git hosting**: repository visibility (private unless meant to be open), branch protection,
  secret scanning / push protection turned on, deploy keys and tokens reviewed.

## By service

| Service | Where | It should say | Why |
|---|---|---|---|
| Supabase | Authentication → Policies; Table editor | Row Level Security enabled on every table in `public`, with policies | Without it, the public anon key reads and writes every row |
| Supabase | Storage → buckets | Customer-file buckets are private, with policies | A public bucket serves every file to anyone with the URL |
| Supabase | Project settings → API | `service_role` key used only on the server; rotate if it ever reached a browser bundle or git | It bypasses every rule |
| Supabase | Authentication → URL configuration / providers | Redirect URLs limited to your domains; e-mail confirmation on | Open redirects and fake accounts |
| Firebase | Firestore / Realtime DB / Storage → Rules | No `allow read, write: if true`; no expired "test mode" rules | Test-mode rules leave the whole database open |
| Firebase | Project settings → App Check; API key restrictions (Google Cloud console) | App Check on; keys restricted by app and API | Stops other people's scripts using your project |
| Vercel / Netlify | Project → Environment variables | Secrets not prefixed `NEXT_PUBLIC_` / `VITE_`; preview and production use different keys | Public-prefixed variables ship to every browser |
| Vercel / Netlify | Deployment protection / access | Preview deployments need login; old previews with real data removed | Preview URLs are guessable and indexed |
| AWS | S3 → bucket → Permissions | "Block all public access" on, unless the bucket is only site assets | Public buckets are the most common cloud leak |
| AWS | IAM | No access keys on the root account; app keys limited to what the app needs; unused keys deleted | A leaked admin key is the whole account |
| AWS / GCP / Azure / NCP | Security groups / firewall rules | Database, Redis, admin and SSH/RDP ports not open to `0.0.0.0/0` | Open database ports are found by scanners within hours |
| Cloud databases (RDS, Cloud SQL, Atlas, PlanetScale, Azure SQL) | Network access / IP allow-list | Not "allow from anywhere"; TLS required; automatic backups on | Password-only protection on the open internet |
| MongoDB Atlas | Network Access; Database Access | No `0.0.0.0/0` entry; application user is not `atlasAdmin` | Same as above |
| Cloudflare | SSL/TLS mode; WAF | "Full (strict)"; admin paths restricted | "Flexible" sends traffic to the origin unencrypted |
| Domain / DNS | DNS records | No records pointing at services you no longer own (old Heroku, S3, GitHub Pages names) | Someone else can claim the name and serve pages on your domain |
| Google Cloud APIs (Maps, etc.) | APIs & Services → Credentials | Each key restricted to your sites/apps and to the APIs it uses | An unrestricted key is billed to you by anyone who copies it |
| Google Workspace / OAuth | OAuth consent screen; client settings | Internal user type for staff tools; redirect URIs exact | "Login with Google" that accepts any Google account is not a staff login |
| Kakao / Naver developers | App settings → platform, redirect URI, key security | Registered domains and redirect URIs only; admin key never in client code; IP restriction for server keys where offered | Stops other sites using your login and messaging quota |
| 결제 (Toss Payments, PortOne 등) | 상점 관리자 → API 키, 웹훅 | 라이브 시크릿 키는 서버에만; 웹훅 주소와 서명 검증 설정; 테스트 키와 라이브 키 구분 | 유출된 시크릿 키로 결제 취소·조회가 가능 |
| 문자·알림톡 발송 (Solapi, Aligo, NCP SENS 등) | 콘솔 → API 키, 발신번호, 허용 IP | 허용 IP 제한, 일일 발송 한도, 발신번호 관리 | 키가 유출되면 요금 폭탄과 스팸 발송 |
| LLM providers (Anthropic, OpenAI, Google 등) | Console → API keys, usage limits | Separate keys per app; monthly limit set; unused keys deleted; data-retention settings reviewed | An open endpoint or leaked key drains the budget |
| GitHub | Settings → Actions; Secrets | Secrets scoped to the environments that need them; fork pull requests cannot read secrets; third-party actions pinned | CI is a common path to every secret at once |
| Docker Hub / registries | Repository visibility | Images with the app's code are private | Public images often contain `.env` files and source |
| IIS / Windows server | IIS Manager; Windows Firewall; accounts | Directory browsing off; detailed errors off for remote; RDP not open to the internet; app pool not running as administrator; FTP replaced by SFTP/FTPS | Typical for older sites (`legacy-stacks.md`) |
| SQL Server | Logins; surface area | `sa` disabled or renamed with a strong password; application login limited to its database; `xp_cmdshell` off; port 1433 not public | One injection otherwise owns the server |
| Sentry / logging / analytics / session replay | Project settings → data scrubbing, masking | Personal-data scrubbing on; inputs masked in replays; who can view | These tools quietly collect customer data (`frontend-privacy-and-caching.md`) |

## Wording for the report

Write each line so a non-developer can do it:

`Supabase 콘솔 → Authentication → Policies: 모든 테이블에 "RLS enabled" 표시가 있는지 확인해
주세요. 꺼져 있으면 누구나 고객 정보를 읽을 수 있습니다.`

End the section with one sentence: these were not checked by the scan, and the answers decide
whether some findings are worse than reported.
