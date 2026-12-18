# Python backends (Django, Flask, FastAPI, Streamlit)

## Django

- `DEBUG = True` in the settings used for production: debug pages show settings, SQL and source.
- `SECRET_KEY` hard-coded in `settings.py` (the scaffold's `django-insecure-...` key counts):
  anyone with it can forge sessions and password-reset links. Load it from the environment.
- `ALLOWED_HOSTS = ['*']`; missing `SECURE_SSL_REDIRECT`, `SESSION_COOKIE_SECURE`,
  `CSRF_COOKIE_SECURE` in production (Low/Medium).
- `@csrf_exempt` on views that change data with cookie login.
- Views without `@login_required` / `LoginRequiredMixin` / DRF `permission_classes`; DRF default
  `AllowAny`; `ModelViewSet` with `queryset = Model.objects.all()` and no owner filter (IDOR).
- DRF `fields = '__all__'` serializers exposing or accepting `is_staff`, password hashes.
- SQL: `.raw(f"...")`, `.extra()`, `cursor.execute(f"...")` or `%` formatting. Parameters go in
  the second argument: `cursor.execute("... WHERE id = %s", [id])`.
- XSS: `mark_safe`, `|safe`, `{% autoescape off %}` on user data.
- `/admin/` exposed with weak or default superuser credentials.

## Flask

- `app.run(debug=True)` reachable from outside is remote code execution (the Werkzeug console).
- `app.secret_key = "dev"` or any committed value: session cookies can be forged.
- `render_template_string(user_input)` or templates built with f-strings: server-side template
  injection, which is code execution.
- No CSRF protection unless Flask-WTF/`CSRFProtect` is set up.
- Routes without an auth decorator; `send_file(request.args["path"])`.
- `host="0.0.0.0"` on a dev server that is used as the production server.

## FastAPI

- Endpoints missing `Depends(get_current_user)`; a dependency that decodes a JWT without
  verifying it (`options={"verify_signature": False}`) or accepts `alg: none`.
- Bodies typed as `dict` / `Any` instead of a Pydantic model: no validation, and with MongoDB
  this is operator injection.
- Response models returning whole ORM objects (password hash, internal flags): set
  `response_model` to a schema with only public fields.
- `allow_origins=["*"]` together with `allow_credentials=True`.
- `text(f"SELECT ... {value}")` in SQLAlchemy: use bound parameters (`text("... :id")`).
- `/docs` and `/openapi.json` public on an internal API (Low; mention).

## Streamlit / Gradio / notebooks turned into apps

Popular with non-developers and usually deployed with no login at all:

- The app is reachable by anyone with the URL: is there authentication in front of it?
- Secrets typed into the script instead of `st.secrets` / environment variables.
- `share=True` in Gradio publishes a public tunnel to the local machine.
- User text passed to `eval`, `exec`, `pd.eval`, `df.query`, `subprocess`, or an SQL string.
- File uploads read with `pickle`, `joblib.load`, `torch.load`: code execution.
- Notebooks (`.ipynb`) committed with outputs that contain keys, tokens or customer data.

## Everywhere in Python

- `subprocess(..., shell=True)` / `os.system` with interpolated values.
- `pickle.loads`, `yaml.load` (use `yaml.safe_load`), `eval`.
- `requests.get(url, verify=False)`; `requests.get(user_supplied_url)` (SSRF).
- `hashlib.md5/sha1` for passwords; `random` instead of `secrets` for tokens.
- `tempfile.mktemp`, world-readable files holding secrets, `chmod 777`.
- `zipfile.extractall` / `tarfile.extractall` on uploaded archives (path traversal).
