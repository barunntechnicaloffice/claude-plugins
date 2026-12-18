# Other back ends: PHP/Laravel, Java/Spring, Go, Ruby on Rails, C#/.NET

(Added for the barunson-security-scan skill.) The same rules as everywhere apply (no string-built
SQL, ownership checks, no secrets in code); these are the stack-specific traps.

## PHP and Laravel

- `$_GET`/`$_POST` concatenated into `mysqli_query`/`->query`: SQL injection (Critical on a
  public page). Use prepared statements (`$stmt->bind_param`, PDO with placeholders).
- `include`/`require` with request data: remote/local file inclusion (Critical).
- `eval`, `system`, `shell_exec`, `passthru`, backticks, `unserialize` on request data: Critical.
- `extract($_POST)` overwrites variables such as `$is_admin`: High.
- Loose comparison for secrets (`if ($token == $input)`; `"0e123" == "0e456"` is true): use
  `hash_equals`. Passwords: `password_hash`/`password_verify`, never `md5`.
- Uploads via `move_uploaded_file` into a web-served folder with a `.php` extension allowed:
  remote code execution (Critical).
- Laravel: `{!! $value !!}` is unescaped; `DB::raw`/`whereRaw` with input; `Model::create($request->all())`
  without `$fillable` (mass assignment); `APP_DEBUG=true` in production (shows env and secrets);
  `APP_KEY` committed; routes missing `auth` middleware; `/telescope`, `/horizon` public.
- `phpinfo()` pages, `display_errors=On`, `.php.bak`/`.php~` backups in the web root.

## Java / Kotlin and Spring

- `Statement`/`createStatement` with string concatenation, JPA `createQuery("... " + input)`,
  MyBatis `${}` (unlike `#{}`) in mappers: SQL injection.
- Spring Security: `permitAll()` on sensitive paths, `csrf().disable()` with cookie sessions,
  `@CrossOrigin("*")` with credentials, method security missing on service methods.
- Actuator: `management.endpoints.web.exposure.include=*` exposes `/actuator/env` (secrets) and
  `/actuator/heapdump` (memory, including personal data and keys): Critical on a public host.
  H2 console enabled in production: Critical.
- `ObjectInputStream`, XStream, Jackson default typing (`enableDefaultTyping`) on untrusted
  data: remote code execution.
- XML parsers (`DocumentBuilderFactory`, `SAXParserFactory`) without disabling external
  entities: XXE (file read, SSRF).
- Log4j 2 < 2.17.1 (`dependency_findings`): Critical.
- Thymeleaf `th:utext`, JSP `<%= %>` with user data: XSS.

## Go

- `fmt.Sprintf` into `db.Query`/`Exec`: SQL injection; use `?`/`$1` placeholders.
- `exec.Command("sh", "-c", input)`: command injection; pass arguments separately.
- `html/template` escapes; `text/template` and `template.HTML(userInput)` do not.
- `InsecureSkipVerify: true`; `http.ListenAndServe` with no timeouts (slowloris, Low).
- `filepath.Join(base, userPath)` without checking the result stays under `base`; `archive/zip`
  extraction without path checks (zip slip).
- Handlers without auth middleware on the router group; `pprof` handlers registered in
  production (`net/http/pprof` import): exposes memory and internals (High).

## Ruby on Rails

- `where("name = '#{params[:name]}'")`, `find_by_sql` with interpolation, `order(params[:sort])`:
  SQL injection.
- `params.permit!` or `update(params[:user])` without strong parameters: mass assignment
  (`admin: true`).
- `html_safe`, `raw`, `<%== %>` on user data: XSS.
- `skip_before_action :verify_authenticity_token`, `protect_from_forgery with: :null_session` on
  cookie-authenticated controllers: CSRF.
- `Marshal.load`, `YAML.load` (use `YAML.safe_load`), `constantize`/`send` on params: code execution.
- `secret_key_base` or `config/master.key` committed: anyone can forge sessions (Critical).
- `before_action :authenticate_user!` missing; `authorize`/Pundit policy not called in actions.

## C# / .NET

- `FromSqlRaw`/`ExecuteSqlRaw` with interpolation or concatenation, `SqlCommand` with `+`:
  SQL injection (use `FromSqlInterpolated` or parameters).
- `BinaryFormatter`, `TypeNameHandling.All/Auto` in Json.NET on untrusted input: code execution.
- `[AllowAnonymous]` on controllers or actions that handle personal or admin data; missing
  `[Authorize]` and policy checks; IDOR on `{id}` routes.
- `Html.Raw` with user data: XSS. `ValidateRequest=false`.
- Connection strings with passwords in `appsettings.json`/`web.config` committed: secret leak.
- Developer exception page (`UseDeveloperExceptionPage`) or detailed errors in production.
