# Legacy stacks: classic ASP, ASP.NET WebForms, JSP, MyBatis, stored procedures, MSSQL, IIS

Load this when the repository contains `.asp`, `.aspx`/`.ascx`/`.ashx`/`.asmx`, `.vb`, `.jsp`
files, MyBatis/iBatis mapper XML, `.sql` stored procedures, `web.config`, or connects to SQL
Server. Scanner leads: `asp-danger`, `jsp-danger`, `mybatis-dollar`, `sql-dynamic`,
`db-superuser`, `webconfig-risk`, plus the connection-string and FTP secret rules.

Old systems are where the customer database usually lives. They were written before frameworks
escaped anything by default, so the framework-protection table in `verification.md` mostly does
not apply: assume nothing is protected until you see the protection in the code. Every page
file is its own entry point, with no router and no central login check.

## 1. Classic ASP (VBScript / JScript)

| Pattern | Problem | Fix |
|---|---|---|
| `sql = "select … where id=" & Request("id")` then `conn.Execute(sql)` / `rs.Open sql` | SQL injection. Classic ASP has no parameter binding unless the code uses `ADODB.Command` with `CreateParameter` | `ADODB.Command` + parameters. Escaping quotes by `Replace(x, "'", "''")` is not enough for numeric fields and is not a fix |
| `Response.Write Request("q")`, `<%= Request.QueryString("q") %>` | Reflected XSS: nothing is encoded by default | `Server.HTMLEncode(...)` on every output |
| Login check by `If Session("id") = "" Then Response.Redirect` in *some* pages, or in an include that not every page includes | Pages without the include are public. Check every `.asp` file, including popups, `*_proc.asp`, `*_ok.asp`, Excel-download and AJAX pages | The same include at the top of every page, followed by `Response.End` after the redirect |
| `Response.Redirect` with no `Response.End` | The rest of the page still runs and its output is sent | Add `Response.End` |
| Authorization by a hidden form field or cookie (`Request.Cookies("level")`, `admin=Y`) | The visitor sets it | Keep role in the server session |
| `Server.Execute(Request("page"))`, `<!--#include file=…-->` built from input, `Execute(Request(...))`, `Eval(...)` | Runs attacker-chosen code or pages | Fixed allow-list |
| `Server.MapPath(Request("f"))` with `FileSystemObject`, `ADODB.Stream`, download pages | Reads any file on the server, including `web.config` and `.asp` source | Look the file up by ID; check the resolved path stays in the folder |
| Upload components (`ABCUpload`, `DEXT.FileUpload`, `SiteGalaxy`) saving under the web root with the original name | Upload `shell.asp`, then request it: code execution | Random name, no script extensions, a folder with execute permission removed |
| Connection string in an include (`dbconn.asp`, `conn.inc`, `global.asa`) with `uid=sa;pwd=…` | Password in the repository; `.inc` files are served as plain text if requested directly | Secret out of the code; least-privilege DB account; never the `.inc` extension |
| `On Error Resume Next` everywhere, or detailed errors sent to the browser | Hides failed checks, or shows SQL and paths to visitors | Central error page; log on the server |
| Passwords stored in plain text or `MD5`; 주민등록번호 stored at all | Legal violation as well as a security one (`safety-measures-checklist.md` 제7조) | One-way salted hash for passwords; encrypt identifiers; stop collecting 주민등록번호 without a legal basis |

The `.asa`, `.inc`, `.bak`, `.old`, `.asp~`, `Copy of …asp` files next to the real pages are
often downloadable as text and contain the same source and passwords: list them.

## 2. ASP.NET WebForms / .NET Framework

- **String-built SQL** in code-behind: `new SqlCommand("… where id='" + txtId.Text + "'")`.
  Fix with `SqlParameter`. `SqlDataSource` with `<%# %>`-built commands has the same problem.
- **`ValidateRequest="false"`**, `<pages validateRequest="false">`, or
  `requestValidationMode="2.0"`: the built-in XSS filter is off for that page or site. Check
  every output of user input for `HttpUtility.HtmlEncode` / `<%: %>`. `<%= %>` and
  `Response.Write` do not encode.
- **ViewState**: `EnableViewStateMac="false"` or a `machineKey` committed in `web.config` lets
  an attacker forge ViewState, which leads to code execution. 🛑.
- **Handlers and services** (`.ashx`, `.asmx`, `[WebMethod]`, page methods): each is an entry
  point that does not inherit the page's login check. `[WebMethod]` on a static page method is
  callable directly.
- **Authorization** by hiding menu items or buttons only; `<location>` rules in `web.config`
  that do not cover every admin path.
- **`web.config`** (lead `webconfig-risk`): `customErrors mode="Off"`, `debug="true"`,
  `<trace enabled="true">`, `httpOnlyCookies="false"`, `requireSSL="false"`,
  `directoryBrowse enabled="true"`, connection strings and `appSettings` secrets in clear text.
  A production `web.config` in git is a committed secret file.
- **Deserialization**: `BinaryFormatter`, `LosFormatter`, `ObjectStateFormatter`,
  `JavaScriptSerializer` with a type resolver, `TypeNameHandling` other than `None` on
  untrusted input: code execution. 🛑 when reachable.
- **File upload** with `FileUpload.SaveAs(Server.MapPath("~/upload/") + FileName)`: same as
  classic ASP.
- **End of life.** .NET Framework 4.6.1 and older, .NET Core 1–3, .NET 5/6/7 no longer get
  security fixes (the scanner notes the target framework under `hygiene`).

## 3. JSP and servlets

| Pattern | Problem | Fix |
|---|---|---|
| `<%= request.getParameter("q") %>`, `${param.q}`, `out.print(request.getParameter(...))` | Reflected XSS. EL `${…}` does not escape in JSP | `<c:out value="…"/>` or `fn:escapeXml` |
| `stmt.executeQuery("… where id=" + id)`, `prepareStatement` built by `+` | SQL injection | `PreparedStatement` with `?` placeholders only |
| `<jsp:include page="${param.page}">`, `RequestDispatcher.forward(request.getParameter(...))` | Includes any internal file, including `WEB-INF` | Allow-list |
| `Runtime.getRuntime().exec(…)`, `ProcessBuilder` with request data | Command injection | Argument list; no user input |
| `ObjectInputStream.readObject` on request data, old Struts/Spring/commons-collections versions | Deserialization code execution; these libraries are among the most exploited | Upgrade; never deserialize untrusted bytes |
| Login check in a filter mapped to `/admin/*` only, while `*.do` or `/api/*` reach the same controllers | Bypass through the unmapped path | One filter covering every path, deny by default |
| File upload saved under the web application folder with a `.jsp` name allowed | Web shell | Outside the web root, random name, extension allow-list |
| Error pages showing stack traces; Tomcat manager (`/manager/html`) reachable with default accounts | Information disclosure; full server takeover | Custom error page; remove or lock down the manager |

## 4. MyBatis / iBatis mappers

`#{value}` is a bound parameter and is safe. `${value}` (iBatis: `$value$`) pastes the text into
the SQL and is injectable. The lead `mybatis-dollar` marks every `${…}` in a mapper file.

- `${…}` in `WHERE`, `LIKE`, `IN (…)`, `VALUES`: 🛑 when the value comes from a request. Use
  `#{…}`; for `LIKE` use `CONCAT('%', #{q}, '%')`; for `IN` use `<foreach>`.
- `${…}` in `ORDER BY`, a column or table name: binding is impossible there, so the code must
  map the input to a fixed allow-list (`"name" → "name"`, anything else → default) before it
  reaches the mapper. Without that allow-list: 🛑.
- Trace each `${…}` back through the mapper interface and service to the controller parameter.
  A value that is a server-side constant or enum is harmless: one line under "문제 아님".

## 5. Stored procedures and SQL files

"We only use stored procedures" is not protection if the procedure builds SQL itself.

- `EXEC(@sql)`, `EXEC @sql`, `sp_executesql @sql` where `@sql` is concatenated from a
  parameter: SQL injection inside the database (lead `sql-dynamic`). Fix:
  `sp_executesql` with typed parameters, `QUOTENAME()` for identifiers.
- `xp_cmdshell`, `OPENROWSET`, `sp_OACreate`: operating-system access from SQL. Combined with
  any injection it is full server takeover. They should be disabled; a script that enables them
  is 🔶 at least.
- `GRANT ALL`, `db_owner` or `sysadmin` for the application's account, `EXECUTE AS OWNER`: a
  single injection then owns the whole database, including other services' tables.
- PostgreSQL `SECURITY DEFINER` functions without a fixed `search_path`; MySQL `PREPARE … FROM
  @x` with concatenated input: the same class.

## 6. SQL Server connection and accounts

Lead `db-superuser` and the connection-string secret rules.

- Application connects as `sa` or another administrator: 🔶 on its own, and it promotes every
  SQL injection finding to full takeover. The application needs its own login with rights on
  its own tables only.
- `TrustServerCertificate=true` or `Encrypt=false` on a connection that crosses a network:
  database traffic, including personal data, can be read and altered on the way
  (`safety-measures-checklist.md` 제7조 ④). 🔷 inside one host, 🔶 across networks.
- Port 1433 published to the internet (compose file, firewall script, cloud config):
  🛑 together with a weak or committed password.
- The same account and password shared by several services and by staff tools: access records
  cannot tell who did what (제5조 ④). Say so; it is the owner's decision.
- Linked servers, `OPENQUERY`: an injection in one database reaches the others.

## 7. IIS, FTP and how old sites are deployed

- **FTP or SFTP settings in the repository**: `sftp-config.json`, `.vscode/sftp.json`,
  `.ftpconfig`, FileZilla `sitemanager.xml`, `WinSCP.ini`, `.rdp` files. These hold the server
  address and password and are listed under `sensitive_files`. 🛑 when committed.
- **The whole folder is the deployment.** With FTP upload, every file in the folder reaches the
  server: `.git`, backups (`site_20240101.zip`, `default.asp.bak`), database exports, notes with
  passwords. This is why `secrets_in_ignored_files` and git-ignored `personal_data` matter here:
  git ignoring a file does not stop it from being uploaded.
- **IIS**: directory browsing, WebDAV enabled, detailed errors to remote clients, old TLS
  versions, the application pool running as an administrator. Most of this is not in the
  repository: it goes to `owner-console-checklist.md`.
- **Old components**: jQuery 1.x/2.x, old CKEditor/FCKeditor/SmartEditor/Namo with their own
  upload handlers, old Flash uploaders. The scanner checks copied browser libraries by version
  (`copied_into_repo`); editor upload handlers must be read by hand
  (`files-uploads-and-storage.md`).

## 8. Reporting legacy findings

- A legacy site usually has dozens of pages with the same flaw. One finding per root cause,
  with the count and a few locations ("문자열로 SQL을 조립하는 페이지 37개, 예: …"), and a
  realistic fix order: the pages reachable without login first, then those handling personal
  data.
- Say plainly when the practical fix is a guard in front (web application firewall, IP
  restriction to the office, taking an unused admin area offline) while the code is repaired.
  That is the owner's decision; it lowers exposure, it does not close the finding.
- Do not connect to the database, run procedures or query tables to confirm anything
  (ground rule 3). Verify from the code path.

## Scanner lead for PHP queries (`php-sql-variable`)

A PHP variable inside a double-quoted SQL string (`"… where name like '%$kw%'"`) or joined to
one with `.` is injection unless that variable is a number the code has checked or cast
(`(int)$id`, `intval`). Follow each hit back to where the variable is filled. From `$_GET`,
`$_POST`, `$_REQUEST`, `$_COOKIE` or a function that returns them: 🛑 on a page reachable
without login, 🔶 behind an admin login. The fix is a prepared statement with bound parameters
(`mysqli_prepare` / PDO `prepare` + `execute`); `addslashes` and `mysql_real_escape_string`
are not a fix for `like`, `order by` or numeric positions.
