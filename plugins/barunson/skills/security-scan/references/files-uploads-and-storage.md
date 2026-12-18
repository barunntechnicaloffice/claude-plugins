# Files: uploads, downloads, storage and processing

Load this when the project accepts files, serves files, stores them in a bucket or on disk, or
converts them (thumbnails, PDF, office documents, print files). Scanner leads: the upload
leads, `path-traversal`, `tainted-path`, `storage-public`, `file-processing`, `tainted-fetch`,
`backup-to-web`, and `personal_data` entries with `served_publicly: true`.

For a company that takes customers' photos, guest lists and print designs, uploaded files *are*
the personal data. Treat every upload path as a personal-data path.

## 1. Upload: what may come in

| Check | Vulnerable | Safe |
|---|---|---|
| Who may upload | Endpoint with no login, or a presigned-URL endpoint anyone can call | Login required; presigned URL issued per user, per object, short-lived |
| File type | Trusting the extension or the `Content-Type` header sent by the browser | Allow-list of types; check the file's first bytes; re-encode images on the server |
| Dangerous types | `.html`, `.svg`, `.js`, `.php`, `.asp`, `.jsp`, `.htaccess` accepted and later served from the site's own domain | Reject them, or serve all uploads from a separate domain with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` |
| File name | Saved under the name the user sent (`../../app.js`, `shell.php`, a name with a customer's phone number) | Server-generated random name; original name kept only in the database |
| Size and count | No limit: one request fills the disk or the bill | Limit in the web server and in the handler; limit per user |
| Where it lands | Inside the web root or the code folder (`public/uploads`, `wwwroot/files`) | Outside the web root or in a private bucket |
| Archives | Extracting an uploaded zip without checking member paths or total size (zip-slip, zip bomb) | Check every member path stays inside the target; cap total size and member count |

An uploaded `.svg` or `.html` served from the main domain runs script as the site: that is
stored XSS (🔶, 🛑 when sessions or admin pages are on the same domain). An executable type
saved under the web root of a PHP/ASP/JSP server is remote code execution: 🛑.

## 2. Download: who can fetch a stored file

- **Guessable or sequential URLs.** `/uploads/1024.jpg`, `/files/<order number>.pdf`. If the
  only protection is "nobody knows the address", it is public. For customer files: 🛑.
- **Ownership.** The download handler must check that this user owns this file, exactly like
  any record with an ID (`authentication.md`, IDOR).
- **Path from the request.** `sendFile(path.join(dir, req.query.name))` lets `../` walk out of
  the folder. Resolve the path and check that it still starts with the base folder, or look the
  file up by ID. The scanner's `path-traversal` and `tainted-path` leads point here.
- **Directory listing.** `autoindex on`, `Options +Indexes`, `file_server browse`,
  `directoryBrowse enabled`: everything in the folder is listed for anyone. On a folder that
  holds uploads or exports: 🛑.
- **Backups and exports in a served folder.** A `backup.zip`, `export.xlsx` or `dump.sql`
  under `public/`, `static/`, `wwwroot/`, `htdocs/` is downloadable by guessing the name
  (`served_publicly: true`). This is true whether or not git tracks the file.

## 3. Object storage (S3, R2, GCS, Azure Blob, Supabase Storage, Firebase Storage)

| Setting | What it means | Tier guide |
|---|---|---|
| Public bucket, `ACL: public-read`, `makePublic()`, `getPublicUrl()` on a bucket holding customer uploads | Anyone with the URL reads the file; public buckets are also listable or guessable | 🛑 for customer files, fine for product images and site assets |
| Signed URL lifetime of days or longer (`expiresIn` in the hundreds of thousands of seconds) | A leaked link works for a long time; links end up in chat logs, e-mail and browser history | 🔷, 🔶 for identity documents or full guest lists |
| Signed upload URL where the client chooses the object key | A user overwrites another user's file | 🔶 |
| Supabase Storage bucket without policies, Firebase `storage.rules` with `allow read, write: if true` | Same as a public bucket, plus anyone can upload | 🛑 (`database-security.md`) |
| Service key or root access key in browser or mobile code | Full control of every bucket | 🛑 (`secrets-and-env.md`) |
| Bucket CORS `*` with credentials, or a bucket that also serves user HTML | Script from an uploaded file acts on the bucket's origin | 🔶 |

What the code cannot show (the bucket's public-access block, versioning, access logs, lifecycle
rules) goes into the owner's console list (`owner-console-checklist.md`).

## 4. Processing: converters are an attack surface

Image, PDF and office converters parse complicated formats and have a long history of remote
code execution and file-read bugs. The lead `file-processing` marks where they are called.

- **ImageMagick / GraphicsMagick / Ghostscript.** Old versions and default policies let a
  crafted image, SVG, PS/EPS or PDF read local files or run commands. Check: is the input
  format restricted (re-check by content, not by name), is `policy.xml` hardened (no MVG, MSL,
  PS, EPS, PDF, URL coders unless needed), does the process run without access to secrets, and
  is the version current?
- **Shell command built with the file name.** `exec("convert " + name + " out.png")` is command
  injection through the file name. Use an argument array, never a shell string.
- **Headless browser / HTML-to-PDF** (Puppeteer, Playwright, wkhtmltopdf, WeasyPrint). If any
  part of the HTML comes from a user, the page can load `file:///etc/passwd`, cloud metadata
  (`http://169.254.169.254/`) and internal services: server-side request forgery and local file
  read. Block network and file access for the renderer, or render only server-built templates
  with escaped values.
- **Fetching a URL the user supplies** ("import image from URL"): SSRF. Allow-list schemes and
  hosts, resolve and reject private addresses, do not follow redirects blindly.
- **Office documents and XML** (docx/xlsx/hwpx/svg): XML external entities in older parsers;
  macros in files handed back to staff. Disable external entities; never open customer office
  files with macros enabled.
- **Metadata.** Photos carry GPS position and device details (EXIF). A photo published on a
  public page should be re-encoded without metadata.
- **Resource limits.** A 20,000 × 20,000 pixel image or a deeply nested archive takes the
  server down. Limit pixel count, pages, time and memory per job.

## 5. Retention and deletion

Uploaded customer files are personal data with a purpose and an end date
(`personal-data.md`, `safety-measures-checklist.md` 파기). Check that files are deleted when the
order or account is deleted, that temporary and converted copies are deleted too, and that
"deleted" does not mean "still in the bucket with a flag in the database". No deletion path at
all for customer uploads: 🔷, 🔶 when identity documents or large guest lists accumulate.

## 6. How to verify without opening anything

Do not download or open a customer's uploaded file, and do not list a bucket. Verify from
code and configuration: the route and its auth check, the storage call and its ACL, the bucket
policy file if it is in the repo. If the user asked for `--url`, the passive check reports
directory listings and downloadable backup names without reading their contents.
