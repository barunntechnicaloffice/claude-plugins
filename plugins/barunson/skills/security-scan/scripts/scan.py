#!/usr/bin/env python3
"""barunson-security-scan: deterministic pre-scan for a git repository.

- Standard library only. Never runs the target's code, build or install scripts.
- Secret values are never printed: only a redacted preview and a length.
- Personal data is never printed: only counts, column categories and file:line.
  Spreadsheets (xlsx/docx/pptx/hwpx/ods) are read from their XML; UTF-16 and
  CP949 exports are decoded; files it cannot read are listed, never ignored.
- Git runs with hooks, fsmonitor, external diff and pagers disabled, so an
  untrusted repository cannot make the scan execute anything.
- local_runtime looks at THIS computer read-only (docker ps, listening ports,
  firewall state). It never connects to a service and reads env variable names only.
- External scanners (gitleaks, semgrep, osv-scanner, npm audit, pip-audit) run
  only if they are already installed; each one reports ran / not_installed /
  failed / skipped so the report can say honestly what was measured.

Usage:
  (If osv-scanner is missing, package names + versions are checked against the
  public api.osv.dev database instead. Use --no-tools to stay fully offline.)

  python3 scan.py <target> [--out FILE] [--mode full|changed] [--no-history]
                           [--no-tools] [--no-runtime] [--history-seconds N]
  python3 scan.py --peek <data file>     masked shape of a data file (가/a/0 only)
  python3 scan.py <target> --gate        fast yes/no before a push: exit 2 when a certain fact blocks it
  python3 scan.py <target> --install-hook    install that gate as this repository's pre-push hook
  python3 scan.py --probe-url https://my.site [--out FILE]   passive check of a site YOU operate (about 30 GETs)
  python3 scan.py --check-report FILE [FILE...]   refuse a report/findings file that contains secrets or personal data
  python3 scan.py <target> --record-decision KIND --item ID --by NAME [--until YYYY-MM-DD] [--note TEXT]
"""
import argparse
import base64
import csv
import datetime
import io
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

SKIP_DIRS = {
    ".git", "node_modules", "vendor", ".venv", "venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", "out", "coverage", ".cache", "target", ".gradle", ".terraform",
    "Pods", ".expo", ".turbo", ".svelte-kit", "bower_components", ".security-scan", ".pytest_cache",
    "site-packages", ".mypy_cache", ".dart_tool", ".vercel", ".netlify", ".serverless", ".angular", ".parcel-cache",
}  # .idea is NOT skipped: dataSources.xml / webServers.xml hold database and FTP passwords
SKIP_FILES = {
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock",
    "composer.lock", "Cargo.lock", "go.sum", "Gemfile.lock", "bun.lockb", "bun.lock",
}
BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z",
    ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".psd", ".ai",
    ".exe", ".dll", ".so", ".dylib", ".class", ".jar", ".pyc", ".wasm", ".bin", ".svg", ".map",
    ".xlsx", ".xlsm", ".xls", ".docx", ".doc", ".pptx", ".ppt", ".hwp", ".hwpx", ".cdr", ".heic", ".tif", ".tiff",
    ".ods", ".odt", ".numbers", ".pages",
}
DATA_EXT = {".csv", ".tsv", ".json", ".sql", ".txt", ".xml", ".ndjson", ".jsonl", ".dump", ".bak", ".log", ".har",
            ".vcf", ".eml", ".mbox", ".ldif", ".ipynb", ".dat"}
# Office files that are zip archives of XML: their text is extracted with the standard library and scanned.
OFFICE_ZIP_EXT = {".xlsx", ".xlsm", ".docx", ".pptx", ".hwpx", ".ods", ".odt"}
# Data containers this scanner cannot read: always listed so the report says they were not inspected.
OPAQUE_DATA_EXT = {".xls", ".doc", ".ppt", ".hwp", ".pdf", ".numbers", ".mdb", ".accdb", ".sqlite", ".sqlite3", ".db",
                   ".parquet", ".feather", ".pkl", ".pickle", ".pst", ".msg", ".dmp", ".hprof", ".core", ".rdb", ".bson"}
IMAGE_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".tif", ".tiff", ".bmp", ".pdf"}
# Archives: zip and tar are read in memory (member names and data members); the rest are listed as not inspected.
ARCHIVE_EXT = {".zip", ".tar", ".tgz", ".gz", ".bz2", ".xz", ".7z", ".rar", ".war", ".egg"}
SQLITE_EXT = {".sqlite", ".sqlite3", ".db"}
MAX_ARCHIVE_MEMBERS = 400
MAX_ARCHIVE_BYTES = 40_000_000
MAX_CODE_BYTES = 1_000_000
MAX_DATA_BYTES = 8_000_000
MAX_OFFICE_UNCOMPRESSED = 60_000_000
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|mocks?|__mocks__|examples?|samples?|docs?|e2e|cypress)(/|$)|\.(test|spec)\.[a-z]+$|(^|/)test_[^/]+\.py$", re.I)
# Folders a web server or framework usually serves as-is: anything here is downloadable by URL.
PUBLIC_PATH = re.compile(r"(^|/)(public|static|www|wwwroot|htdocs|web|assets|uploads?|media|files)(/|$)", re.I)
# File names that suggest personal data even when the content cannot be read.
PII_NAME = re.compile(
    r"(?i)(고객|회원|주문|명단|연락처|주소록|전화번호|청첩|하객|참석|방명록|축의|신분증|등본|초본|가족관계|통장|사본|계좌|급여|인사|직원|"
    r"customer|member|order|contact|address[_-]?book|guest|rsvp|attendee|subscriber|leads?\b|crm|payroll|employee|staff|"
    r"users?[_-]?(?:list|export|dump|data|backup)|export|backup|dump|personal|private|pii|id[_-]?card|passport|driver[_-]?licen[cs]e)")
# Pictures are flagged by name only when the name says "document of a person"; icon-customer.png or order-complete.jpg is UI art.
IMG_PII_NAME = re.compile(
    r"(?i)(신분증|주민등록|등본|초본|가족관계|통장|사본|여권|면허증|증명서|재직|진단서|id[_-]?card|passport|driver[_-]?licen[cs]e|"
    r"bank[_-]?book|bankbook|kyc|selfie|resident[_-]?card)")
# Folders where a picture or PDF is somebody's upload rather than part of the design.
UPLOAD_PATH = re.compile(r"(?i)(^|/)(uploads?|user[_-]?files?|attachments?|kyc|documents?|scans?|증빙|첨부)(/|$)")
# File names that say "this is where the passwords are kept".
CRED_NAME = re.compile(r"(?i)(비밀번호|비번|계정\s?정보|접속\s?정보|서버\s?정보|서버\s?계정|passwords?|passwd|credentials?|account[_-]?info|server[_-]?info|secrets?)[^/]*\.(?:xlsx?|docx?|hwpx?|txt|md|csv|pdf|pptx?|numbers|pages|one)$")

# Package names that look internal (company scopes) are never sent to api.osv.dev.
PRIVATE_PKG = re.compile(r"(?i)^@(?:barunson|barunn|internal|private|company)[\w.-]*/")

# Git must never run hooks, filters, pagers or fsmonitor programs that an untrusted repository configures.
GIT = ["git", "-c", "core.fsmonitor=", "-c", "core.hooksPath=" + os.devnull, "-c", "diff.external=",
       "-c", "core.pager=cat", "-c", "core.sshCommand=false", "-c", "protocol.allow=never",
       # signature display would start the configured gpg program for every signed commit
       "-c", "log.showSignature=false", "-c", "gpg.program=false", "-c", "gpg.ssh.program=false", "-c", "gpg.x509.program=false",
       "-c", "diff.ignoreSubmodules=all", "-c", "submodule.recurse=false", "-c", "status.submoduleSummary=false",
       # file names as they are (Korean names come back octal-escaped otherwise and no path rule matches them)
       "-c", "core.quotePath=false", "--no-pager"]
GIT_ENV = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0")


def harden_git(target):
    """Switch off every filter, diff and merge driver that the repository's or the machine's git config defines.

    A driver is a program. 'git diff' and 'git status' run the clean filter named in .gitattributes on every changed
    file, so a repository that arrives with its own .git/config could otherwise make the scanner run a program.
    Reading the config with 'git config' runs nothing. The overrides go on the command line and, for names that the
    command line cannot express, into GIT_CONFIG_* variables (git 2.31+)."""
    try:
        p = subprocess.run(GIT + ["-C", target, "config", "--name-only", "-z", "--get-regexp",
                                  r"^(filter|diff|merge)\..*\.(clean|smudge|process|textconv|command|driver)$"],
                           capture_output=True, timeout=20, env=GIT_ENV)
        keys = sorted({k for k in p.stdout.decode("utf-8", "replace").split("\0") if k.strip()})
    except (OSError, subprocess.TimeoutExpired):
        return 0
    pairs = []
    for k in keys:
        pairs.append((k, ""))
        if k.startswith("filter."):
            pairs.append((k.rsplit(".", 1)[0] + ".required", "false"))
    pairs = sorted(set(pairs))
    done = {x for x in GIT if "=" in x}
    for k, v in pairs:
        if "=" not in k and "\n" not in k and (k + "=" + v) not in done:
            GIT[-1:-1] = ["-c", k + "=" + v]
    base = int(GIT_ENV.get("GIT_CONFIG_COUNT", "0") or 0)
    for i, (k, v) in enumerate(pairs):
        GIT_ENV["GIT_CONFIG_KEY_%d" % (base + i)] = k
        GIT_ENV["GIT_CONFIG_VALUE_%d" % (base + i)] = v
    GIT_ENV["GIT_CONFIG_COUNT"] = str(base + len(pairs))
    return len(keys)


def xml_blocks(text, tag, limit=5000):
    """Bodies of <tag>...</tag>, found with str.find: thousands of unclosed openers cost one pass, not one pass each."""
    out, pos, opener, closer = [], 0, "<%s>" % tag, "</%s>" % tag
    while len(out) < limit:
        i = text.find(opener, pos)
        j = text.find(closer, i) if i >= 0 else -1
        if j < 0:
            break
        out.append(text[i + len(opener):j])
        pos = j + len(closer)
    return out


def xml_without(text, tags):
    for tag in tags:
        opener, closer, parts, pos = "<%s>" % tag, "</%s>" % tag, [], 0
        while True:
            i = text.find(opener, pos)
            j = text.find(closer, i) if i >= 0 else -1
            if j < 0:
                break
            parts.append(text[pos:i])
            pos = j + len(closer)
        parts.append(text[pos:])
        text = "".join(parts)
    return text


def loads(text):
    """json.loads with every failure reported as ValueError (deeply nested input raises RecursionError otherwise)."""
    try:
        return json.loads(text)
    except (RecursionError, MemoryError) as e:
        raise ValueError("unparseable JSON (%s)" % type(e).__name__)


def as_dict(x):
    return x if isinstance(x, dict) else {}


class UnsafePath(Exception):
    pass


def path_problem(target, path, tracked=None):
    """Why a file under the scanned folder must not be written to, or trusted as the owner's local record.

    None when it is fine. A repository can ship .security-scan as a symbolic link, or commit it under another letter
    case (on macOS and Windows .Security-Scan and .security-scan are the same folder)."""
    target_abs, path_abs = os.path.abspath(target), os.path.abspath(path)
    if os.path.islink(path_abs):
        return "it is a symbolic link"
    try:
        inside = os.path.commonpath([target_abs, path_abs]) == target_abs
    except ValueError:
        inside = False
    if not inside:
        return None
    rel = os.path.relpath(path_abs, target_abs)
    cur = target_abs
    for part in rel.split(os.sep)[:-1]:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return "its folder is a symbolic link"
    if tracked is not None:
        low = {t.lower() for t in tracked}
        names = {rel.replace(os.sep, "/").lower()}
        try:
            names.add(os.path.relpath(os.path.realpath(path_abs), os.path.realpath(target_abs)).replace(os.sep, "/").lower())
        except ValueError:
            pass
        if names & low:
            return "it is committed to git"
    return None


def safe_write(path, text, inside=None):
    """Write a file the scanner owns, never through a symbolic link (a repository could point one at any file the user can write)."""
    why = path_problem(inside, path) if inside else ("it is a symbolic link" if os.path.islink(path) else None)
    if why:
        raise UnsafePath("refusing to write %s: %s" % (path, why))
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)

# --- secrets ---------------------------------------------------------------
# (id, label, regex, severity, group index holding the secret value)
SECRET_PATTERNS = [
    ("private-key", "Private key block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY", "critical", 0),
    ("aws-access-key", "AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "critical", 0),
    ("aws-secret-key", "AWS secret access key", r"(?i)aws_?secret_?access_?key\W{1,6}([A-Za-z0-9/+=]{40})\b", "critical", 1),
    ("github-token", "GitHub token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", "critical", 0),
    ("gitlab-token", "GitLab token", r"\bglpat-[A-Za-z0-9_\-]{20,}", "critical", 0),
    ("slack-token", "Slack token", r"\bxox[baprs]-[A-Za-z0-9-]{10,}", "critical", 0),
    ("slack-webhook", "Slack webhook URL", r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "high", 0),
    ("stripe-secret", "Stripe live secret key", r"\b[sr]k_live_[A-Za-z0-9]{16,}", "critical", 0),
    ("anthropic-key", "Anthropic API key", r"\bsk-ant-[A-Za-z0-9_\-]{32,}", "critical", 0),
    ("openai-key", "OpenAI-style API key", r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}", "critical", 0),
    ("google-api-key", "Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b", "high", 0),
    ("gcp-service-account", "GCP service account key file", r"\"type\"\s*:\s*\"service_account\"", "critical", 0),
    ("sendgrid-key", "SendGrid API key", r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}", "critical", 0),
    ("npm-token", "npm token", r"\bnpm_[A-Za-z0-9]{36}\b", "critical", 0),
    ("telegram-bot", "Telegram bot token", r"\b\d{8,10}:AA[A-Za-z0-9_\-]{33}\b", "high", 0),
    ("azure-storage-key", "Azure storage account key", r"AccountKey=([A-Za-z0-9+/=]{60,})", "critical", 1),
    ("stripe-test-secret", "Stripe test secret key", r"\b[sr]k_test_[A-Za-z0-9]{16,}", "medium", 0),
    ("stripe-webhook-secret", "Stripe webhook signing secret", r"\bwhsec_[A-Za-z0-9]{24,}", "high", 0),
    ("toss-secret", "TossPayments secret key", r"\b(?:live|test)_(?:g?sk)_[A-Za-z0-9]{16,}", "critical", 0),
    ("coolsms-key", "CoolSMS/Solapi API key", r"\bNCS[A-Z0-9]{13}\b", "high", 0),
    ("google-oauth-secret", "Google OAuth client secret", r"\bGOCSPX-[A-Za-z0-9_\-]{24,}", "critical", 0),
    ("huggingface-token", "Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b", "critical", 0),
    ("replicate-token", "Replicate API token", r"\br8_[A-Za-z0-9]{30,}\b", "critical", 0),
    ("groq-key", "Groq API key", r"\bgsk_[A-Za-z0-9]{40,}\b", "critical", 0),
    ("xai-key", "xAI API key", r"\bxai-[A-Za-z0-9]{60,}\b", "critical", 0),
    ("perplexity-key", "Perplexity API key", r"\bpplx-[A-Za-z0-9]{40,}\b", "critical", 0),
    ("langsmith-key", "LangSmith API key", r"\blsv2_(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}\b", "high", 0),
    ("pinecone-key", "Pinecone API key", r"\bpcsk_[A-Za-z0-9_]{40,}", "high", 0),
    ("supabase-secret", "Supabase secret key (bypasses row-level security)", r"\bsb_secret_[A-Za-z0-9_\-]{20,}", "critical", 0),
    ("digitalocean-token", "DigitalOcean token", r"\bdo[opr]_v1_[a-f0-9]{64}\b", "critical", 0),
    ("shopify-token", "Shopify access token", r"\bshp(?:at|ss|ca|pa)_[a-fA-F0-9]{32}\b", "critical", 0),
    ("notion-token", "Notion integration token", r"\b(?:secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,})\b", "high", 0),
    ("figma-token", "Figma personal access token", r"\bfigd_[A-Za-z0-9_\-]{40,}", "high", 0),
    ("linear-key", "Linear API key", r"\blin_api_[A-Za-z0-9]{40}\b", "high", 0),
    ("pypi-token", "PyPI upload token", r"\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,}", "critical", 0),
    ("docker-pat", "Docker Hub access token", r"\bdckr_pat_[A-Za-z0-9_\-]{27,}", "critical", 0),
    ("doppler-token", "Doppler token", r"\bdp\.(?:st|ct|sa|scim|audit)\.[A-Za-z0-9_\-.]{40,}", "critical", 0),
    ("age-secret", "age encryption secret key", r"\bAGE-SECRET-KEY-1[0-9A-Z]{58}\b", "critical", 0),
    ("sentry-token", "Sentry auth token", r"\bsntry[su]_[A-Za-z0-9_=+/]{40,}", "high", 0),
    ("newrelic-key", "New Relic user API key", r"\bNRAK-[A-Z0-9]{27}\b", "high", 0),
    ("mailgun-key", "Mailgun API key", r"\bkey-[0-9a-f]{32}\b", "high", 0),
    ("mapbox-secret", "Mapbox secret token", r"\bsk\.eyJ[A-Za-z0-9_\-.]{50,}", "high", 0),
    ("fcm-server-key", "Firebase Cloud Messaging server key", r"\bAAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{120,}", "critical", 0),
    ("atlassian-token", "Atlassian API token", r"\bATATT3[A-Za-z0-9_\-=]{100,}", "high", 0),
    ("square-token", "Square access token", r"\b(?:EAAA[A-Za-z0-9_\-]{60}|sq0csp-[A-Za-z0-9_\-]{43})\b", "critical", 0),
    ("twilio-key", "Twilio API key SID", r"\bSK[0-9a-f]{32}\b", "high", 0),
    ("discord-webhook", "Discord webhook URL", r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]{30,}", "high", 0),
    ("telegram-api", "Telegram bot API URL with token", r"api\.telegram\.org/bot\d{8,10}:[A-Za-z0-9_\-]{30,}", "high", 0),
    ("kakao-admin-key", "Kakao admin/REST API key", r"(?i)kakao\w*(?:admin|rest)\w*[\"']?\s*[:=]\s*[\"']?([0-9a-f]{32})\b", "high", 1),
    ("naver-client-secret", "Naver client secret", r"(?i)naver\w*(?:client)?_?secret\w*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{10})\b", "high", 1),
    ("portone-secret", "PortOne/아임포트 API secret", r"(?i)(?:portone|iamport|imp)\w*_?secret\w*[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_\-]{30,})", "critical", 1),
    ("aligo-key", "Aligo SMS API key", r"(?i)aligo\w*_?(?:api)?_?key\w*[\"']?\s*[:=]\s*[\"']?([a-z0-9]{32})\b", "high", 1),
    ("jwt", "JSON Web Token", r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "medium", 0),
    ("db-url-password", "Database URL with embedded password",
     r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver)://[^\s:/@'\"`]+:([^\s@'\"`]{3,})@([^\s'\"`/:?]+)", "high", 1),
    ("basic-auth-url", "URL with embedded credentials", r"\b(?:https?|ftps?|sftp|ssh|smb|ldaps?|wss?)://[^\s:/@'\"`]{2,}:([^\s@'\"`/]{6,})@[A-Za-z0-9.-]+", "high", 1),
    ("google-oauth-refresh", "Google OAuth refresh token", r"(?<![\w/])1//0[A-Za-z0-9_\-]{40,}", "critical", 0),
    ("google-oauth-access", "Google OAuth access token", r"\bya29\.[A-Za-z0-9_\-]{40,}", "high", 0),
    ("auth-header", "Authorization header with a live credential", r"(?i)authorization[\"']?\s*[:=,]\s*[\"'`]?\s*(?:Bearer|Basic|Token|KakaoAK)\s+([A-Za-z0-9._~+/=\-]{20,})", "high", 1),
    ("ncp-key", "Naver Cloud access key", r"\bncp_iam_[A-Za-z0-9]{20,}", "high", 0),
    ("resend-key", "Resend API key", r"\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{20,}\b", "high", 0),
    ("planetscale-token", "PlanetScale password/token", r"\bpscale_(?:pw|tkn|oauth)_[A-Za-z0-9_.\-]{32,}", "critical", 0),
    ("vault-token", "HashiCorp Vault token", r"\bhvs\.[A-Za-z0-9_\-]{24,}", "critical", 0),
    ("databricks-token", "Databricks token", r"\bdapi[a-f0-9]{32}\b", "high", 0),
    ("jdbc-password", "JDBC URL with embedded password", r"(?i)\bjdbc:[^\s\"'`]*[;?&]password=([^;&\"'`\s]{4,})", "high", 1),
    ("conn-string-password", "Database connection string with embedded password",
     r"(?i)(?:\b(?:server|data source|addr|address|host|initial catalog|database|user id|uid)\s*=[^\n\"'`]{0,200}?;\s*)(?:password|pwd)\s*=\s*([^;\"'`\s]{4,})", "high", 1),
    ("cli-password", "Password typed into a command line (sqlcmd -P, mysql -p, --password, sshpass -p, PGPASSWORD=)",
     r"(?:\bsqlcmd\b[^\n]*?\s-P\s*[\"']?|\bmysql(?:dump|admin)?\b[^\n]*?\s-p(?=[^\s\"'$])|\bsshpass\s+-p\s*[\"']?|\bPGPASSWORD=[\"']?|\bMYSQL_PWD=[\"']?|\s--password(?:=|\s+)[\"']?|\bmongo(?:sh|dump|restore|export|import)?\b[^\n]*?\s-p\s+[\"']?)([^\s\"'$`;|&]{4,})", "high", 1),
    ("db-connect-password", "Database password written into a connect call",
     # the password is the third argument (host, user, password), the second for oci_connect: never the user name
     r"(?i)\b(?:mysqli?_(?:real_)?connect|new\s+mysqli|mysql_pconnect|mssql_connect|new\s+PDO)\s*\(\s*(?:[^,()\n]+,\s*){2}[\"']([^\"'\n]{4,})[\"']"
     r"|\boci_connect\s*\(\s*[^,()\n]+,\s*[\"']([^\"'\n]{4,})[\"']"
     r"|\b(?:host|dbname|user)=[^\s\"']+\s[^\n\"']*\bpassword=([^\s\"']{4,})", "high", 0),
    ("korean-credential-note", "Password written down in a note (비밀번호: …)",
     r"(?:비밀\s?번호|비번|패스워드|접속\s?암호|암호)\s*(?:는|은)?\s*[:=：]\s*([^\s\"'`<>{}$+,;|)(\[\]가-힣]{4,})", "high", 1),
]
# Names that hold a secret. The name must END with one of these, so cache_key / sort_key / primary_key are not matched.
_SECRET_NAME = (r"pass(?:word|wd)?|pwd|(?<![A-Za-z0-9])pw|secret(?:[_.-]?key)?|api[_.-]?key|apikey|app[_.-]?key|master[_.-]?key|session[_.-]?key|"
                r"access[_.-]?key|jwt[_.-]?key|sign(?:ing)?[_.-]?key|encrypt(?:ion)?[_.-]?key|private[_.-]?key|auth[_.-]?key|admin[_.-]?key|"
                r"access[_.-]?token|auth[_.-]?token|refresh[_.-]?token|bearer[_.-]?token|bot[_.-]?token|deploy[_.-]?token|api[_.-]?token|"
                r"client[_.-]?secret|credential")
GENERIC_ASSIGN = re.compile(
    r"(?i)(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{0,80}(?:" + _SECRET_NAME + r"))\b[\"']?\s{0,20}[:=]\s{0,20}[\"'`]([^\"'`\s]{8,})[\"'`]")
# Unquoted KEY=value / key: value in config files (.env, .properties, YAML, INI, TOML) and shell scripts, which GENERIC_ASSIGN misses.
CONFIG_EXT = {".env", ".properties", ".ini", ".cfg", ".conf", ".toml", ".yml", ".yaml", ".envrc", ".config", ".tfvars", ".vars",
              ".sh", ".bash", ".zsh", ".bat", ".cmd", ".ps1"}
CONFIG_BASENAMES = {"Dockerfile", "Makefile", "Procfile", "Jenkinsfile", "Caddyfile", ".npmrc", ".pypirc", ".netrc", ".dev.vars"}
CONFIG_ASSIGN = re.compile(
    r"(?i)^\s{0,200}(?:export\s+|set\s+|ENV\s+|ARG\s+|-\s+|\$env:)?([A-Za-z0-9_.\-]{0,80}(?:" + _SECRET_NAME + r"|token|dsn|connection[_.-]?string))\s{0,20}[:=]\s{0,20}[\"']?([^\s\"'#]{8,})")
PLACEHOLDER = re.compile(
    r"(?i)^(?:x{3,}|\*{3,}|\.{3,}|<.*>|\$\{.*|\{\{.*|%\(.*|process\.env.*|os\.environ.*|your[_-].*|.*example.*|.*placeholder.*|change[_-]?me.*|dummy.*|sample.*|todo.*|redacted.*|password|passw0rd|secret|none|null|undefined|true|false|test(?:ing)?[_-]?.*|foo.*|bar.*|abc.*|1234.*)$")
COMPILED_SECRETS = [(i, l, re.compile(r), s, g) for i, l, r, s, g in SECRET_PATTERNS]
EXAMPLE_HINT = re.compile(r"(?i)example|sample|dummy|fake|placeholder|testkey|test_key|xxxx|0000000|1234567|abcdef")
EXAMPLE_NAME = re.compile(r"(?i)\b\w*(?:fake|dummy|example|sample|mock|placeholder)\w*\b")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "db", "mongo", "mongodb", "postgres", "mysql", "redis", "host.docker.internal"}

SENSITIVE_NAME = [
    (r"(^|/)\.env(\.(?!example$|sample$|template$|dist$|defaults$)[\w.-]+)?$", "Environment file with real settings", "critical"),
    (r"\.(pem|p12|pfx|jks|keystore|ppk)$", "Key or certificate store", "critical"),
    (r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", "SSH private key", "critical"),
    (r"(^|/)(credentials|client_secret[\w.-]*|service[-_]?account[\w.-]*|firebase-adminsdk[\w.-]*)\.json$", "Cloud credential file", "critical"),
    (r"\.(sql|dump|sqlite|sqlite3|db|bak|mdb|bson)(\.gz)?$", "Database file or dump", "high"),
    (r"(^|/)\.(npmrc|pypirc|netrc|htpasswd|dockercfg)$", "Tool credential file", "high"),
    (r"\.tfstate(\.backup)?$", "Terraform state (contains secrets in plain text)", "critical"),
    (r"(^|/)\.aws/credentials$|(^|/)\.docker/config\.json$|(^|/)kubeconfig$", "Cloud/CLI credential file", "critical"),
    (r"(^|/)(wp-config\.php|secrets\.ya?ml|secret\.ya?ml|secrets\.toml|secrets\.json|\.envrc|appsettings\.(?:Production|Prod)\.json)$", "Application secret config", "high"),
    (r"\.(key|p8|ovpn|mobileprovision|kdbx|keychain)$|(^|/)\.git-credentials$|(^|/)\.pgpass$|(^|/)\.my\.cnf$|(^|/)\.s3cfg$|(^|/)rclone\.conf$",
     "Key, password vault or credential file", "critical"),
    (r"\.har$", "Browser network capture (.har): contains cookies, tokens and the personal data of every request", "critical"),
    (r"\.(vcf|ldif|mbox|eml|msg|pst)$", "Contacts or e-mail export (personal data)", "critical"),
    (r"\.(hprof|dmp|core|heapsnapshot)$", "Memory dump (contains whatever was in memory: secrets and personal data)", "critical"),
    (r"\.log(\.\d+)?$|(^|/)logs?/[^/]+\.(txt|json|out)$", "Log file (logs usually contain personal data, tokens and internal details)", "high"),
    (r"\.(pkl|pickle|joblib|parquet|feather|rdb)$", "Serialized data file (may hold real records; pickle files also run code when loaded)", "medium"),
    (r"(^|/)[\w.-]+\.env$|(^|/)env\.(?:prod|production|live|local|dev|staging)$|(^|/)\.dev\.vars$", "Environment file with real settings", "critical"),
    (r"\.tfvars(\.json)?$", "Terraform variables file (usually holds cloud passwords and keys)", "critical"),
    (r"(^|/)\.clasprc\.json$|(^|/)token\.(?:json|pickle)$|(^|/)\.?gcloud/[\w.-]*credentials[\w.-]*$", "Google OAuth token file (works like a password for the account)", "critical"),
    (r"(^|/)(?:sftp-config\.json|\.vscode/sftp\.json|\.ftpconfig|\.ftppass|sitemanager\.xml|filezilla\.xml|recentservers\.xml|deployment\.xml|WinSCP\.ini)$|\.rdp$",
     "FTP/SFTP/remote-desktop connection file (stores the server address and password)", "critical"),
    (r"(^|/)\.idea/(?:dataSources(?:\.local)?\.xml|webServers\.xml)$", "IDE connection settings (database or FTP password)", "high"),
    (r"(^|/)\.claude/settings\.local\.json$", "Personal AI-assistant settings committed (local permissions, sometimes tokens)", "medium"),
    (r"(^|/)(?:key\.properties|config/master\.key|config/credentials/[\w.-]+\.key)$", "Signing or master key file", "critical"),
]
SENSITIVE_NAME = [(re.compile(r, re.I), l, s) for r, l, s in SENSITIVE_NAME]

# --- personal data (Korea-oriented, deliberately strict) --------------------
# The rule: a single real-looking identifier is enough to flag a file. Counting is cheap; a missed customer list is not.
_D = r"(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])"
RRN = re.compile(r"(?<![\d-])\d{2}" + _D + r"\s?-\s?[1-8]\d{6}(?![\d-])")            # 주민등록번호 / 외국인등록번호
RRN_BARE = re.compile(r"(?<!\d)\d{2}" + _D + r"[1-8]\d{6}(?!\d)")                     # same, without the hyphen
KR_MOBILE = re.compile(r"(?<![\d+])(?:\+82[-\s.]?1[016789]|01[016789])[-\s.]?\d{3,4}[-\s.]?\d{4}(?!\d)")
KR_MOBILE_NOZERO = re.compile(r"(?<![\d.])1[016789]\d{7,8}(?![\d.])")                  # Excel drops the leading 0
KR_LANDLINE = re.compile(r"(?<![\d-])0(?:2|[3-6][1-5])[-\s.)]\s?\d{3,4}[-\s.]\d{4}(?![\d-])")
EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}\b")
CARD = re.compile(r"(?<![\d-])(?:\d{4}[- ]){3}\d{1,4}(?![\d-])|(?<![\d-])3[47]\d{2}[- ]\d{6}[- ]\d{5}(?![\d-])")
# Unseparated card numbers: real issuer prefixes and lengths only, never part of a decimal or longer ID.
CARD_BARE = re.compile(r"(?<![\d.])(?:4\d{15}|5[1-5]\d{14}|2(?:2[2-9]|[3-6]\d|7[01])\d{13}|3[47]\d{13}|35\d{14}|62\d{14,17}|9\d{15})(?![\d.])")
BANK_ACCT = re.compile(r"(?<![\d-])\d{3,6}-\d{2,6}-\d{4,8}(?:-\d{1,3})?(?![\d-])")
DRIVER_LICENCE = re.compile(r"(?<![\d-])(?:1[1-9]|2[0-8])-\d{2}-\d{6}-\d{2}(?![\d-])")
PASSPORT = re.compile(r"(?<![A-Za-z0-9])[MSRODG](?:\d{8}|\d{3}[A-Z]\d{4})(?![A-Za-z0-9])")
KR_ADDRESS = re.compile(r"(?:서울|부산|대구|인천|광주|대전|울산|세종|경기|강원|충북|충남|충청|전북|전남|전라|경북|경남|경상|제주)[가-힣]*\s+"
                        r"[가-힣]+(?:시|군|구)\s+(?:[가-힣]+(?:구|시)\s+)?[가-힣0-9]+(?:로|길|동|읍|면|리)\s*\d+")
CI_DI = re.compile(r"(?i)\b(?:ci|di|conn_?info|dup_?info|connInfo|dupInfo)\b[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9+/]{60,}={0,2}")
SYNTH_ADDRESS = re.compile(r"(?i)샘플|예시|테스트|가짜|임시|가나다|[OoＯ○◯Xx]{2}(?:시|군|구|동|로|길)|sample|test|example|dummy|fake")
SYNTH_PERSON = re.compile(r"(?i)^[ \t]{0,8}[\"']?[ \t]{0,8}(?:홍길동|김철수|이영희|(?:김|이|박)?아무개|테스트\w*|샘플\w*|가짜\w*|가나다\w*|고객\s?\d+|회원\s?\d+|user\s?\d+|test\s?\w*|sample\s?\w*|dummy\s?\w*|john doe|jane doe)[ \t]{0,8}[\"']?[ \t]{0,8}$")
SYNTH_NAME = re.compile(r"홍길동|김철수|이영희|테스트|샘플|John Doe|Jane Doe|example\.com|test@|고객\s?\d+|user\s?\d+", re.I)
RRN_KW = re.compile(r"(?i)주민|외국인등록|resident|rrn|jumin|ssn|birth_?no")
CARD_KW = re.compile(r"(?i)카드|card|credit|pan\b")
ACCT_KW = re.compile(r"(?i)계좌|account|acct|bank|은행|입금|예금주|마음\s?전하|축의|농협|국민|신한|우리|하나|기업|카카오뱅크|토스뱅크|새마을|우체국|수협|부산은행|대구은행|케이뱅크")
PASSPORT_KW = re.compile(r"(?i)여권|passport")
ACCT_KW_STRICT = re.compile(r"계좌|예금주|은행|농협|신한|카카오뱅크|토스뱅크|새마을|우체국|수협|케이뱅크|마음\s?전하|(?:국민|우리|하나|기업)[\s:\"',]{0,4}\d|(?i:\bbank\b|bank_?name|account_?(?:no|num))")
BANK_ACCT_BARE = re.compile(r"(?<![\d.\-])\d{10,14}(?![\d.\-])")
TEST_CARDS = {"4242424242424242", "4111111111111111", "5555555555554444", "5105105105105100", "378282246310005",
              "371449635398431", "6011111111111117", "4000056655665556", "4012888888881881", "2223003122003222",
              "4000000000000002", "4000000000009995", "5200828282828210", "3566002020360505", "6200000000000005"}
PLACEHOLDER_EMAIL = re.compile(
    r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|test\.com|domain\.com|email\.com|yourdomain\.\w+|company\.com|"
    r"localhost|invalid|sentry\.io|ingest\.\w+|users\.noreply\.github\.com|noreply\.\w+)$|^(?:no-?reply|noreply|git|test|"
    r"admin|user|foo|bar|you|your|name|email|me|someone|john|jane)@|\.(?:png|jpe?g|gif|webp|svg|js|ts|css)$")
# Column / key names that mean personal data. Only the category is reported, never the header text itself.
PII_COLUMNS = [
    ("name", r"이름|성명|성함|고객명|회원명|신랑|신부|혼주|예식자|수령인|받는\s?분|보내는\s?분|주문자|예금주|^name$|full_?name|first_?name|last_?name|customer_?name|user_?name|nickname|recipient"),
    ("phone", r"전화|휴대폰|핸드폰|연락처|휴대전화|phone|mobile|^tel$|^hp$|cell"),
    ("email", r"이메일|메일|e-?mail"),
    ("address", r"주소|배송지|우편번호|address|addr|zip_?code|postcode|postal"),
    ("resident_registration_number", r"주민|외국인등록|resident|rrn|jumin|ssn"),
    ("birth_date", r"생년월일|생일|birth|dob"),
    ("bank_account", r"계좌|account_?(?:no|num)|bank|은행"),
    ("card", r"카드번호|card_?(?:no|num)|cvc|cvv"),
    ("passport_or_licence", r"여권|면허|passport|licen[cs]e"),
    ("health_or_sensitive", r"건강|병력|진단|장애|종교|노조|정당|health|medical|diagnos|disab|religion"),
    ("gender", r"성별|gender|^sex$"),
    ("ip_or_device", r"^ip$|ip_?addr|device_?id|imei|adid|idfa"),
    ("guest_or_rsvp", r"하객|참석|동반|식사|방명록|축의|rsvp|attend|guest"),
    ("password", r"비밀번호|password|passwd|^pw$"),
    ("identity_verification", r"^ci$|^di$|conn_?info|dup_?info|본인인증"),
]
PII_COLUMNS = [(c, re.compile(r, re.I)) for c, r in PII_COLUMNS]


def rrn_placeholder(d):
    """The numbers people type when they need 'a resident number' for an example: an obviously made-up serial part
    AND a wrong check digit. Anything else is treated as real."""
    d = digits_of(d)
    if len(d) != 13 or rrn_valid(d):
        return False
    return d[6:] in ("1234567", "2234567", "3234567", "4234567", "1111111", "2222222", "1000000", "2000000", "3000000", "4000000",
                     "1234568", "2345678", "1345678", "0000000") or d[:6] in ("123456", "000000", "111111", "999999") or len(set(d)) <= 2


def rrn_valid(v):
    """Old-style checksum. Numbers issued since October 2020 have a random last digit, so a FAILED
    checksum is NOT evidence that the number is fake. Only use it as a supporting signal."""
    d = [int(c) for c in v if c.isdigit()]
    if len(d) != 13:
        return False
    return (11 - sum(a * b for a, b in zip(d[:12], [2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5])) % 11) % 10 == d[12]


def luhn_ok(digits):
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, c in enumerate(reversed(digits)):
        n = int(c)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


def digits_of(v):
    return re.sub(r"\D", "", v)


def phone_synthetic(v):
    d = digits_of(v)
    if d.startswith("82"):
        d = "0" + d[2:]
    tail = d[-8:]
    mid, last = d[3:-4], d[-4:]
    return (len(set(tail)) <= 2 or tail in ("12345678", "23456789", "87654321", "56781234")
            or mid in ("0000", "000") or (mid in ("1234", "123") and last in ("5678", "1234", "0000")))


def email_real(e):
    return not PLACEHOLDER_EMAIL.search(e)


def classify_columns(cells):
    cats = set()
    for c in cells:
        c = c.strip().strip("\"'").strip()
        if not c or len(c) > 40 or re.search(r"\d{3,}|@", c):
            continue
        for cat, rx in PII_COLUMNS:
            if rx.search(c):
                cats.add(cat)
    return sorted(cats)


def pii_counts(text, is_data, office=False):
    """Count personal-data identifiers in a text. Returns only numbers, never values."""
    card_col = is_data and bool(re.search(r"(?i)카드번호|card_?(?:no|num)", text[:5000]))
    passport_col = is_data and bool(PASSPORT_KW.search(text[:5000]))
    c = {"resident_registration_numbers": 0, "resident_registration_numbers_placeholder": 0, "rrn_with_old_checksum": 0, "foreigner_registration_numbers": 0,
         "mobile_numbers_real_looking": 0, "mobile_numbers_synthetic": 0, "landline_numbers": 0,
         "emails_real_looking": 0, "card_numbers_luhn_valid": 0, "test_card_numbers": 0, "bank_account_like_numbers": 0,
         "driver_licence_numbers": 0, "passport_like_numbers": 0, "korean_addresses": 0, "korean_addresses_synthetic": 0, "identity_verification_ci_di": 0,
         "synthetic_looking_names": 0}
    seen_rrn, phones, synth, emails, cards = set(), set(), set(), set(), set()
    first = None
    for n, line in enumerate(text.split("\n"), 1):
        if len(line) > 300000:
            line = line[:300000]  # a one-line JSON export still gets its first few thousand records counted
        hit = False
        rrns = RRN.findall(line)
        if is_data or RRN_KW.search(line):
            rrns += [m for m in RRN_BARE.findall(line)]
        for v in rrns:
            d = digits_of(v)
            if d in seen_rrn:
                continue
            seen_rrn.add(d)
            if rrn_placeholder(d):
                c["resident_registration_numbers_placeholder"] += 1    # 900101-1234567 and friends, in docs and tests
                continue
            hit = True
            c["resident_registration_numbers"] += 1
            c["rrn_with_old_checksum"] += rrn_valid(d)
            c["foreigner_registration_numbers"] += d[6] in "5678"
        for v in KR_MOBILE.findall(line) + (KR_MOBILE_NOZERO.findall(line) if office else []):
            d = digits_of(v)
            if phone_synthetic(v):
                synth.add(d)
            else:
                phones.add(d)
                hit = True
        if is_data:
            c["landline_numbers"] += len(KR_LANDLINE.findall(line))
        for em in EMAIL.finditer(line):
            e = em.group(0)
            if re.search(r"://[^\s/@]*$", line[max(0, em.start() - 120):em.start()]):
                continue   # scheme://user:password@host is a URL with a login, not an e-mail address
            if email_real(e):
                emails.add(e.lower())
                hit = hit or is_data
        card_cands = CARD.findall(line) + (CARD_BARE.findall(line) if (CARD_KW.search(line) or card_col) else [])
        for v in card_cands:
            d = digits_of(v)
            if d in cards or not luhn_ok(d):
                continue
            cards.add(d)
            if d in TEST_CARDS:
                c["test_card_numbers"] += 1
            else:
                c["card_numbers_luhn_valid"] += 1
                hit = True
        if is_data or ACCT_KW.search(line):
            for a in BANK_ACCT.findall(line):
                if KR_MOBILE.fullmatch(a) or RRN.fullmatch(a) or DRIVER_LICENCE.fullmatch(a) or re.fullmatch(r"(?:19|20)\d\d-\d\d-\d\d\d*", a):
                    continue
                c["bank_account_like_numbers"] += 1
                hit = True
        if ACCT_KW_STRICT.search(line):
            # 마음 전하실 곳 accounts are usually written without hyphens: 10 to 14 digits next to a bank name
            for a in BANK_ACCT_BARE.findall(line):
                if re.match(r"01[016789]", a) and len(a) <= 11 or RRN_BARE.fullmatch(a) or (len(a) in (10, 13) and a[:2] in ("15", "16", "17", "18", "19")) \
                        or len(set(a)) <= 2 or a in ("1234567890", "12345678901", "123456789012"):
                    continue
                c["bank_account_like_numbers"] += 1
                hit = True
        k = len(DRIVER_LICENCE.findall(line))
        c["driver_licence_numbers"] += k
        if passport_col or PASSPORT_KW.search(line):
            p = len(PASSPORT.findall(line))
            c["passport_like_numbers"] += p
            k += p
        a = 0
        for adr in KR_ADDRESS.findall(line):
            if SYNTH_ADDRESS.search(adr):
                c["korean_addresses_synthetic"] += 1  # 서울시 샘플구 예시로 1, OO구 OO로 …
            else:
                a += 1
        c["korean_addresses"] += a
        ci = len(CI_DI.findall(line))
        c["identity_verification_ci_di"] += ci
        c["synthetic_looking_names"] += len(SYNTH_NAME.findall(line))
        if (hit or k or a or ci) and first is None:
            first = n
    c["mobile_numbers_real_looking"] = len(phones)
    c["mobile_numbers_synthetic"] = len(synth)
    c["emails_real_looking"] = len(emails)
    return c, first


REAL_IDENTIFIER_KEYS = ("resident_registration_numbers", "foreigner_registration_numbers", "mobile_numbers_real_looking",
                        "emails_real_looking", "card_numbers_luhn_valid", "bank_account_like_numbers", "driver_licence_numbers",
                        "passport_like_numbers", "korean_addresses", "identity_verification_ci_di", "landline_numbers")


def split_rows(lines):
    """Parse CSV/TSV lines into (header, rows) with the csv module, so quoted commas do not shift columns."""
    lines = [l for l in lines if l.strip()]
    if not lines:
        return [], []
    delim = max((",", "\t", ";", "|"), key=lambda d: lines[0].count(d))
    try:
        parsed = list(csv.reader(lines[:20001], delimiter=delim))
    except csv.Error:
        parsed = [l.split(delim) for l in lines[:20001]]
    return [h.strip() for h in parsed[0]], parsed[1:]


def json_records(text):
    """(keys, rows) for a JSON / JSONL file made of flat records. Returns ([], []) when it is not record-shaped."""
    recs = []
    try:
        data = loads(text)
    except ValueError:
        data = []
        for l in text.split("\n")[:20000]:
            l = l.strip()
            if l.startswith("{"):
                try:
                    data.append(loads(l))
                except ValueError:
                    return [], []

    def walk(x, depth=0):
        if isinstance(x, list) and depth < 4:
            if x and all(isinstance(i, dict) for i in x[:50]):
                recs.extend(x[:20000])
            else:
                for i in x[:200]:
                    walk(i, depth + 1)
        elif isinstance(x, dict) and depth < 4:
            for v in x.values():
                walk(v, depth + 1)
    walk(data)
    if not recs:
        return [], []
    keys = []
    for r in recs[:200]:
        for k in r:
            if k not in keys:
                keys.append(k)
    return keys, [[("" if r.get(k) is None else str(r.get(k))) if not isinstance(r.get(k), (dict, list)) else "" for k in keys] for r in recs]


def rows_synthetic_check(header, rows, counts):
    """Whether every value the scanner can judge in a table looks synthetic. Counts only, never values.
    Names are judged cell by cell in name columns; free-text columns (memo, notes) are not judged."""
    rows = [r for r in rows if any(str(c).strip() for c in r)]
    if not header or not rows:
        return None
    name_rx = dict(PII_COLUMNS)["name"]
    name_idx = [i for i, h in enumerate(header) if h and len(h) <= 40 and name_rx.search(h.strip().strip("\"'"))]
    placeholder_rows = 0
    for cells in rows:
        if name_idx and all(i < len(cells) and (not str(cells[i]).strip() or SYNTH_PERSON.search(str(cells[i])[:200].strip())) for i in name_idx) \
                and any(i < len(cells) and str(cells[i]).strip() for i in name_idx):
            placeholder_rows += 1
    rows_with_names = sum(1 for cells in rows if any(i < len(cells) and str(cells[i]).strip() for i in name_idx)) if name_idx else 0
    real = sum(counts.get(k, 0) for k in REAL_IDENTIFIER_KEYS)
    synthetic_signals = counts.get("mobile_numbers_synthetic", 0) + counts.get("korean_addresses_synthetic", 0) + placeholder_rows
    names_ok = (placeholder_rows == rows_with_names) if name_idx else True
    return {"rows_checked": len(rows), "name_columns": len(name_idx), "rows_with_placeholder_names": placeholder_rows,
            "real_looking_identifiers": real,
            "all_values_look_synthetic": bool(real == 0 and names_ok and synthetic_signals > 0),
            "not_judged": "free-text columns (memo, notes) and identifiers the scanner has no pattern for"}


def csv_synthetic_check(lines, counts):
    header, rows = split_rows(lines)
    return rows_synthetic_check(header, rows, counts)


def name_like_cells(rows):
    """How many cells are 2 to 4 Hangul syllables and nothing else (the shape of a Korean name). A count, never the cells."""
    n = 0
    for r in rows[:5000]:
        for c in r:
            if re.fullmatch(r"\s*[가-힣]{2,4}\s*", str(c)):
                n += 1
    return n


META_FILE = re.compile(
    r"(?i)(^|/)(?:package(?:-lock)?\.json|composer\.(?:json|lock)|bower\.json|[\w.-]+\.gemspec|pyproject\.toml|setup\.(?:py|cfg)|Cargo\.toml|pom\.xml|"
    r"[\w.-]+\.(?:csproj|nuspec|podspec)|pubspec\.yaml|(?:LICEN[CS]E|COPYING|AUTHORS|CONTRIBUTORS|MAINTAINERS|CODEOWNERS|NOTICE|CHANGELOG|CHANGES|HISTORY|"
    r"SECURITY|CODE_OF_CONDUCT|CONTRIBUTING|README)[\w.-]*|yarn\.lock|pnpm-lock\.yaml|[\w.-]+\.lock)$")


def pii_triggered(c, is_data, path=""):
    """Strict thresholds. Unique identifiers trigger on a single hit anywhere.

    Author and maintainer e-mail addresses in package manifests, licences and changelogs are published on purpose and are
    not customer data: in those files e-mail addresses alone never trigger (every other identifier still does)."""
    if path and META_FILE.search(path):
        c = dict(c, emails_real_looking=0)
    if c["resident_registration_numbers"] or c["card_numbers_luhn_valid"] or c["driver_licence_numbers"] \
            or c["passport_like_numbers"] or c["identity_verification_ci_di"]:
        return True
    if is_data:
        return bool(c["mobile_numbers_real_looking"] or c["emails_real_looking"] or c["bank_account_like_numbers"]
                    or c["korean_addresses"] or c["landline_numbers"] >= 3)
    return (c["mobile_numbers_real_looking"] >= 2 or c["emails_real_looking"] >= 3
            or c["bank_account_like_numbers"] >= 1 or c["korean_addresses"] >= 2)


def decode_bytes(raw):
    """UTF-8, UTF-16 (Excel 'Unicode text' exports) and CP949/EUC-KR (Korean Excel CSV) are all read."""
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    if raw[:3] == b"\xef\xbb\xbf":
        return raw[3:].decode("utf-8", "replace")
    if b"\0" in raw[:4096]:
        # UTF-16 without a byte-order mark (every other byte is zero) is still text
        head = raw[:4096]
        if len(head) >= 64 and head[1::2].count(0) > len(head) // 2 * 0.6:
            return raw.decode("utf-16-le", "replace")
        if len(head) >= 64 and head[0::2].count(0) > len(head) // 2 * 0.6:
            return raw.decode("utf-16-be", "replace")
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp949")
        except UnicodeDecodeError:
            return raw.decode("utf-8", "replace")


_OFFICE_MEMBER = re.compile(r"^(xl/sharedStrings\.xml|xl/worksheets/[^/]+\.xml|word/document\.xml|word/(?:header|footer|comments)\d*\.xml|"
                            r"ppt/slides/[^/]+\.xml|ppt/notesSlides/[^/]+\.xml|Contents/section\d+\.xml|content\.xml)$")


def xlsx_rows(z, names):
    """Rows of the first sheets of an xlsx as lists of strings (shared strings resolved). Used for the synthetic check only."""
    import html as _html
    shared = []
    if "xl/sharedStrings.xml" in names:
        xml = z.read("xl/sharedStrings.xml").decode("utf-8", "replace")
        for si in re.findall(r"<si\b[^>]*>(.*?)</si>", xml, re.S):
            shared.append(_html.unescape("".join(re.findall(r"<t\b[^>]*>([^<]*)</t>", si))))
    sheets = sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))[:3]
    best = []
    for sn in sheets:
        xml = z.read(sn).decode("utf-8", "replace")
        rows = []
        for row in re.findall(r"<row\b[^>]*>(.*?)</row>", xml, re.S)[:20001]:
            cells = []
            for attrs, body in re.findall(r"<c\b([^>]*?)(?:/>|>(.*?)</c>)", row, re.S):
                ref = re.search(r'\br="([A-Z]+)\d+"', attrs)
                col = 0
                for ch in (ref.group(1) if ref else ""):
                    col = col * 26 + ord(ch) - 64
                v = re.search(r"<v>([^<]*)</v>", body or "")
                t = re.search(r"<t\b[^>]*>([^<]*)</t>", body or "")
                val = ""
                if 't="s"' in attrs and v and v.group(1).isdigit() and int(v.group(1)) < len(shared):
                    val = shared[int(v.group(1))]
                elif t:
                    val = _html.unescape(t.group(1))
                elif v:
                    val = v.group(1)
                while col and len(cells) < col - 1:
                    cells.append("")
                cells.append(val)
            rows.append(cells)
        if len(rows) > len(best):
            best = rows
    return best


def read_office_text(src):
    """Text of a zip-of-XML office file (xlsx, docx, pptx, hwpx, ods, odt), or None. `src` is a path or bytes
    (bytes are used for files that only exist in git history). Guards against zip bombs.
    Returns (text, header_cells, rows): rows is filled for spreadsheets only."""
    import zipfile
    import html as _html
    try:
        with zipfile.ZipFile(io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else src) as z:
            members = [i for i in z.infolist() if _OFFICE_MEMBER.search(i.filename)]
            if sum(i.file_size for i in members) > MAX_OFFICE_UNCOMPRESSED:
                return None
            parts, cells = [], []
            for i in members:
                xml = z.read(i).decode("utf-8", "replace")
                xml = re.sub(r"</(?:w:p|a:p|hp:p|text:p|row|si|c|t|v)>", "\n", xml)
                txt = _html.unescape(re.sub(r"<[^>]+>", " ", xml))
                parts.append(txt)
                if i.filename == "xl/sharedStrings.xml":
                    cells += [l for l in txt.split("\n") if l.strip()]
            names = set(z.namelist())
            rows = xlsx_rows(z, names) if any(n.startswith("xl/worksheets/") for n in names) else []
            return "\n".join(parts), cells, rows
    except Exception:
        return None


def safe_member_name(name):
    """Archive member names can be a person's name (김○○_신분증.jpg): keep the folder shape and extension, mask the rest."""
    return re.sub(r"[가-힣]", "가", scrub(name))[:120]


def read_archive(src, ext):
    """Look inside a zip / tar / gz archive IN MEMORY (nothing is extracted to disk).
    Returns None when the format cannot be read, else a dict with counts and the text of its data members."""
    import zipfile
    import tarfile
    import gzip
    out = {"members_total": 0, "members_inspected": 0, "data_members": 0, "members_with_personal_data_names": 0,
           "sensitive_members": [], "texts": [], "encrypted": False, "truncated": False}
    budget = [MAX_ARCHIVE_BYTES]

    def take(name, size, reader):
        base = os.path.basename(name)
        mext = os.path.splitext(name)[1].lower()
        out["members_total"] += 1
        if PII_NAME.search(base) or IMG_PII_NAME.search(base):
            out["members_with_personal_data_names"] += 1
        for rx, label, sev in SENSITIVE_NAME:
            if rx.search(name) and len(out["sensitive_members"]) < 20:
                out["sensitive_members"].append({"member": safe_member_name(name), "what": label})
                break
        is_text_member = mext in DATA_EXT or mext in OFFICE_ZIP_EXT or base.startswith(".env") or mext in CONFIG_EXT or mext in (".js", ".ts", ".py", ".php", ".md")
        if mext in DATA_EXT or mext in OFFICE_ZIP_EXT or mext in OPAQUE_DATA_EXT:
            out["data_members"] += 1
        if not is_text_member or size > MAX_DATA_BYTES or size > budget[0] or out["members_inspected"] >= MAX_ARCHIVE_MEMBERS:
            if is_text_member:
                out["truncated"] = True
            return
        try:
            raw = reader()
        except Exception:
            out["encrypted"] = True
            return
        budget[0] -= len(raw)
        if mext in OFFICE_ZIP_EXT:
            got = read_office_text(raw)
            text = got[0] if got else None
        else:
            text = decode_bytes(raw)
        if text:
            out["members_inspected"] += 1
            out["texts"].append((safe_member_name(name), mext, text))

    try:
        if ext in (".zip", ".war", ".egg"):
            with zipfile.ZipFile(io.BytesIO(src) if isinstance(src, (bytes, bytearray)) else src) as z:
                for i in z.infolist()[:5000]:
                    if i.is_dir():
                        continue
                    if i.flag_bits & 0x1:
                        out["encrypted"] = True
                        out["members_total"] += 1
                        continue
                    take(i.filename, i.file_size, lambda i=i: z.read(i))
        elif ext in (".tar", ".tgz") or (ext in (".gz", ".bz2", ".xz") and isinstance(src, str) and re.search(r"\.tar\.(gz|bz2|xz)$", src, re.I)):
            with (tarfile.open(fileobj=io.BytesIO(src)) if isinstance(src, (bytes, bytearray)) else tarfile.open(src)) as t:
                for n, m in enumerate(t):
                    if n >= 5000:
                        out["truncated"] = True
                        break
                    if m.isfile():
                        take(m.name, m.size, lambda m=m: t.extractfile(m).read())
        elif ext == ".gz":
            with (gzip.open(io.BytesIO(src)) if isinstance(src, (bytes, bytearray)) else gzip.open(src)) as g:
                raw = g.read(MAX_DATA_BYTES + 1)
            inner = os.path.basename(src)[:-3] if isinstance(src, str) else "member"
            if len(raw) > MAX_DATA_BYTES:
                out["truncated"] = True
                raw = raw[:MAX_DATA_BYTES]
            take(inner or "member", len(raw), lambda: raw)
        else:
            return None
    except Exception:
        return None
    return out


def read_sqlite(path):
    """Open a SQLite file strictly read-only and return (column_cells, text) built from up to 2000 rows per table.
    Nothing is written, no journal is created (immutable=1). Returns None if it is not a SQLite database."""
    import sqlite3
    from urllib.request import pathname2url
    try:
        with open(path, "rb") as fh:
            if fh.read(16) != b"SQLite format 3\x00":
                return None
        con = sqlite3.connect("file:" + pathname2url(os.path.abspath(path)) + "?mode=ro&immutable=1", uri=True, timeout=2)
    except Exception:
        return None
    cols, parts, tables = [], [], 0
    try:
        con.text_factory = lambda b: b.decode("utf-8", "replace")
        names = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 60")]
        for t in names:
            q = '"' + t.replace('"', '""') + '"'
            try:
                tcols = [r[1] for r in con.execute("PRAGMA table_info(%s)" % q)]
                cols += tcols
                parts.append(",".join(tcols))
                for row in con.execute("SELECT * FROM %s LIMIT 2000" % q):
                    parts.append(",".join("" if v is None or isinstance(v, bytes) else str(v)[:500] for v in row))
                tables += 1
            except Exception:
                continue
    except Exception:
        return None
    finally:
        con.close()
    return cols, "\n".join(parts), tables


def binary_strings(path, limit=30_000_000):
    """Printable runs from a binary office file (.xls, .doc, .mdb): ASCII and UTF-16LE. A partial view: text that the
    format compresses or splits is not seen, so the file stays listed as only partly inspected."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit)
    except OSError:
        return None
    out = [m.decode("ascii", "replace") for m in re.findall(rb"[\x20-\x7e]{6,}", raw)]
    for m in re.findall(rb"(?:[\x20-\x7e]\x00|[\x00-\xff][\xac-\xd7]){4,}", raw):
        try:
            out.append(m.decode("utf-16-le", "ignore"))
        except Exception:
            pass
    return "\n".join(out)


def looks_like_text(path):
    """True for 'Excel' files that are really an HTML table or CSV saved with an .xls/.doc extension (common in Korean admin exports)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    if head[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" or head[:4] in (b"PK\x03\x04", b"%PDF") or head[:16] == b"SQLite format 3\x00":
        return False
    return decode_bytes(head) is not None


def shape_mask(s):
    """Show only the shape of a value: 가 for Hangul, a/A for letters, 0 for digits (same as the company editor)."""
    parts = re.split(r"(\[(?:RRN|card|number|licence|phone|account|email|address|CI/DI|passport) redacted\])", s)
    out = []
    for i, part in enumerate(parts):
        if i % 2 == 0:
            part = "".join("가" if "가" <= ch <= "힣" or "ᄀ" <= ch <= "ᇿ" or "㄰" <= ch <= "㆏" else
                           "0" if ch.isdigit() or ch.isnumeric() else
                           ("A" if ch.isupper() else "a") if ch.isalpha() else ch for ch in part)
        out.append(part)
    return "".join(out)


# --- code leads: places a reviewer must read; NOT confirmed findings --------
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm"}
PY = {".py"}
PHP = {".php"}
JAVA = {".java", ".kt"}
GO = {".go"}
RB = {".rb", ".erb"}
CS = {".cs", ".cshtml", ".razor"}
ASP = {".asp", ".aspx", ".ascx", ".ashx", ".asmx", ".master", ".vb", ".asa", ".inc"}   # classic ASP and ASP.NET WebForms
JSP = {".jsp", ".jspx", ".jspf", ".tag"}
BACKEND = JS | PY | PHP | JAVA | GO | RB | CS | ASP | JSP
ANY = None
LEADS = [
    ("code-exec", "Dynamic code execution", JS, r"\beval\s*\(|\bnew\s+Function\s*\("),
    ("command-exec", "Shell command execution", JS, r"\b(?:child_process|execSync|spawnSync)\b|\bexec\s*\(\s*[`'\"]?[^)]*(?:\$\{|\+)"),
    ("xss-reflected", "Request value written straight into an HTML response", JS, r"res\.(?:send|write|end)\s*\(\s*(?:`[^`\n]*<[^`\n]*\$\{[^}\n]*(?:req|request)\.|[\"'][^\"'\n]*<[^\n]*\+\s*(?:req|request)\.)"),
    ("hardcoded-signing-secret", "Signing/session secret written as a string literal", JS | PY, r"jwt\.(?:sign|verify|encode|decode)\s*\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*,\s*[\"'][^\"'\n]{4,}[\"']|(?:secret|secretOrKey|secret_key|SECRET_KEY)\s*[:=]\s*[\"'][^\"'\n]{4,}[\"']"),
    ("jwt-no-expiry", "JWT issued (check that it has an expiry)", JS, r"jwt\.sign\s*\((?![^\n]*expiresIn)"),
    ("xss-sink", "Raw HTML rendering", JS, r"dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|\bv-html\b|document\.write\s*\(|\{@html\b|insertAdjacentHTML|bypassSecurityTrust\w*\(|\[innerHTML\]"),
    ("sql-string-build", "SQL built by string concatenation", JS | PY | PHP | JAVA, r"(?i)[\"'`f]\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n]*(?:\$\{|[\"']\s*\+|%s[\"']\s*%|\{[a-z_][\w.]*\}|\"\s*\.\s*\$)"),
    ("raw-query", "Raw/unsafe query API", JS | PY, r"\$(?:queryRawUnsafe|executeRawUnsafe)|\.raw\s*\(|\.extra\s*\(|sequelize\.query\s*\(|knex\.raw\s*\("),
    ("nosql-injection", "Request data passed straight into a database query", JS, r"\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|count|countDocuments|aggregate|where)\s*\(\s*(?:req|request|ctx)\.(?:body|query|params)\b|\$where"),
    ("mass-assignment", "Request body written straight to the database", JS, r"(?:data|\$set)\s*:\s*(?:req|request)\.body\b|\.(?:create|insertOne|update)\s*\(\s*(?:req|request)\.body\s*\)|\.\.\.(?:req|request)\.body"),
    ("jwt-decode", "JWT read without signature verification", JS | PY, r"jwt\.decode\s*\((?![^\n]*(?:algorithms|key=|secret))|jwtDecode\s*\(|jwt\.decode\s*\([^\n]*verify\s*=\s*False|verify_signature[\"']?\s*:\s*False|algorithms\s*[:=]\s*\[\s*[\"']none"),
    ("token-in-localstorage", "Auth token in browser/local storage", JS, r"(?i)(?:localStorage|sessionStorage|AsyncStorage)\.setItem\s*\(\s*[\"'`][^\"'`]*(?:token|jwt|session|auth|secret)"),
    ("tls-disabled", "TLS certificate check disabled", ANY, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)"),
    ("cors-wildcard", "CORS open to every origin", ANY, r"Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*|origin\s*:\s*(?:[\"']\*[\"']|true)|allow_origins\s*=\s*\[\s*[\"']\*|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|\bcors\(\s*\)"),
    ("public-env-secret", "Secret-looking variable exposed to the browser bundle", ANY, r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|SERVICE_KEY|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|ADMIN)[A-Z0-9_]*"),
    ("ssrf", "Server fetches a URL taken from the request", JS | PY, r"(?:fetch|axios(?:\.\w+)?|got|requests\.(?:get|post)|urlopen|httpx\.(?:get|post))\s*\(\s*(?:req|request)\.(?:body|query|params|args|json|GET|POST)"),
    ("path-traversal", "File path built from request data", JS | PY | PHP, r"(?:readFile(?:Sync)?|createReadStream|sendFile|download|writeFile(?:Sync)?|unlink(?:Sync)?|open|send_file|send_from_directory|file_get_contents|fopen|readfile|include|require)\s*\([^\n]{0,200}?(?:\breq\.(?:query|body|params)|\brequest\.(?:args|form|json|GET|POST|query|body|params)|\$_(?:GET|POST|REQUEST))"),
    ("open-redirect", "Redirect target taken from the request", JS | PY | PHP, r"redirect\s*\(\s*(?:req|request)\.(?:query|body|params|args|GET)|header\s*\(\s*[\"']Location:\s*[\"']\s*\.\s*\$_"),
    ("weak-hash", "Weak hash (unsuitable for passwords)", ANY, r"(?i)\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\b|createHash\(\s*[\"'](?:md5|sha1)[\"']"),
    ("weak-random", "Non-cryptographic randomness near tokens/passwords", JS | PY, r"(?i)(?:token|secret|password|otp|code|session)\w*\s*[:=][^\n]*(?:Math\.random\(|random\.(?:random|randint|choice)\()"),
    ("py-command-exec", "Shell command execution", PY, r"shell\s*=\s*True|\bos\.(?:system|popen)\s*\(|\bcommands\.getoutput"),
    ("py-code-exec", "Dynamic code execution / unsafe deserialization", PY, r"(?<![\w.])(?:eval|exec)\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\((?![^)\n]*Safe)|marshal\.loads|render_template_string\s*\("),
    ("py-debug", "Debug / permissive production setting", PY, r"^[ \t]*DEBUG\s*=\s*True|debug\s*=\s*True|ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*|SECRET_KEY\s*=\s*[\"'][^\"']+[\"']|csrf_exempt|mark_safe\s*\("),
    ("template-unescaped", "Output without HTML escaping (template escaping turned off, or a value printed as it came)", {".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig", ".ejs", ".hbs", ".erb", ".php"}, r"\|\s*safe\b|autoescape\s+(?:off|false)|<%-\s|\{\{\{|\{!!|\|\s*raw\b|<\?=\s*\$_(?:GET|POST|REQUEST)|echo\s+\$_(?:GET|POST|REQUEST)"),
    ("php-danger", "Dangerous PHP call", PHP, r"\b(?:eval|system|shell_exec|passthru|popen|proc_open|unserialize|assert)\s*\(|`[^`\n]*\$|(?:include|require)(?:_once)?\s*\(?\s*\$_|(?:mysqli?_query|->query)\s*\([^)\n]*\$_(?:GET|POST|REQUEST)|move_uploaded_file"),
    ("php-sql-variable", "PHP: a variable placed inside an SQL string (injection unless every such value is a bound parameter or a checked number)", PHP,
     r"(?i)\"[^\"\n]*\b(?:select\s[^\"\n]*\bfrom|insert\s+into|update\s[^\"\n]*\bset|delete\s+from|where|order\s+by)\b[^\"\n]*(?:\{?\$[a-z_]\w*)"
     r"|[\"'][^\"'\n]*\b(?:where|values|and|or|like|=)\s*[^\"'\n]*[\"']\s*\.\s*\$[a-z_]\w*"),
    ("java-danger", "Dangerous Java/Kotlin call", JAVA, r"Runtime\.getRuntime\(\)\.exec|createStatement\s*\(|ObjectInputStream|permitAll\(\)|csrf\(\)\.disable\(\)|@CrossOrigin\(\s*\)"),
    ("file-upload", "File upload handling", JS | PY | PHP, r"\bmulter\b|formidable|busboy|request\.files|UploadFile|\$_FILES|FileField|upload\.single|upload\.array"),
    ("auth-route", "Server Action / API route / server route handler (check auth at the top of each)", JS, r"^[ \t]*[\"']use server[\"']|export\s+(?:async\s+)?function\s+(?:GET|POST|PUT|PATCH|DELETE)\b|\b(?:app|router|server|fastify|api|routes?)\.(?:get|post|put|patch|delete|all|route)\s*\(\s*[\"'`]/"),
    ("db-rules-open", "Open database access rule", {".sql", ".rules", ".json"}, r"(?i)USING\s*\(\s*true\s*\)|WITH\s+CHECK\s*\(\s*true\s*\)|DISABLE\s+ROW\s+LEVEL\s+SECURITY|allow\s+read\s*,\s*write\s*:\s*if\s+(?:true|request\.auth\s*!=\s*null)\s*;|\"\.(?:read|write)\"\s*:\s*(?:true|\"true\")"),
    ("llm-prompt-concat", "User input concatenated into an LLM prompt", JS | PY, r"(?i)(?:system|prompt|instructions)\w*\s*[:=]\s*(?:f[\"']|`)[^\n]*(?:\$\{|\{)(?:req|request|user|input|message|query|body)"),
    # --- personal data handling in code (strict: every hit is read) ---
    ("pii-logging", "Personal data, request bodies or credentials written to logs", BACKEND,
     r"(?:console\.(?:log|info|warn|error|debug)|logger\.\w+|\blog\.(?:info|debug|warn|error)|\bprint|logging\.\w+|System\.out\.print\w*|fmt\.Print\w*|Rails\.logger\.\w+|error_log|var_dump|print_r)\s*\([^\n]*?"
     r"(?:(?:req(?:uest)?\.(?:body|query|params|headers|json|form|data|cookies)|\$_(?:POST|GET|REQUEST|COOKIE))"
     r"|(?:[(,]\s*|\$\{\s*|\{\s*)(?:user|users|customer|customers|member|members|order|orders|guest|guests|profile|payload|formData|form_data|session|body|row|rows)\s*[,)}]"
     r"|\b(?:user|customer|member|order|guest|profile|row|data|body|input)\??\.(?:phone|mobile|tel|email|address|addr|name|birth\w*|account\w*|rrn|jumin|password|token|card\w*)"
     r"|(?:[(,]\s*|\$\{\s*|\{\s*)(?:phone|mobile|email|address|password|passwd|token|accessToken|access_token|refreshToken|rrn|jumin|accountNo|account_no|cardNo|card_no|idToken)\s*[,)}])"),
    ("pii-field", "Unique identifier or card field stored by the app (must be encrypted, or not collected at all)", ANY,
     r"(?i)\b(?:rrn|jumin(?:_?no)?|resident_?(?:no|num\w*|reg\w*)|ssn|social_?security\w*|foreigner_?(?:no|reg\w*)|passport_?(?:no|num\w*)|driver_?licen[cs]e_?(?:no|num\w*)|licen[cs]e_?no|card_?(?:no|num\w*)|cvc|cvv|card_?expir\w*|주민(?:등록)?번호|외국인등록번호|여권번호|면허번호|카드번호)\b[\"']?\s*[:=(]"),
    ("password-plaintext", "Password stored or compared without a one-way hash", BACKEND,
     r"(?i)password\s*[:=]\s*(?:req|request)\.(?:body|form|json|POST)|\bpassword\s*===?\s*(?:req|request|user|row|data)\.\w*password|(?:INSERT\s+INTO\s+\w*user\w*[^\n]*password)|base64[^\n]*password|password[^\n]*(?:encrypt|AES|cipher)\("),
    ("pii-in-url", "Personal data or a token placed in a URL query string (ends up in logs, history, analytics)", BACKEND | {".html"},
     r"(?i)[?&](?:phone|mobile|tel|hp|email|e-mail|name|rrn|jumin|birth|address|addr|account|acct|token|access_token|id_token|password|pw)=(?:\$\{|\"\s*\+|'\s*\+|\{|[^&\s\"'`]{2,})"),
    ("pii-client-storage", "Personal data kept in browser/app storage (readable by any script on the page)", JS,
     r"(?i)(?:localStorage|sessionStorage|AsyncStorage)\.setItem\s*\(\s*[\"'`][^\"'`]*(?:user|profile|phone|email|address|member|customer|guest|order|name|info)|document\.cookie\s*=[^\n]*(?:phone|email|name|user)"),
    ("third-party-tracking", "Analytics / session-replay / error tracker (check what personal data it receives)", JS | PY | PHP | {".html"},
     r"(?i)\bgtag\s*\(|\bfbq\s*\(|mixpanel\.|amplitude\.|hotjar|\bhj\s*\(|clarity\s*\(|clarity\.ms|LogRocket|FullStory|\bFS\.identify|smartlook|posthog\.(?:init|identify|capture)|datadogRum|sendDefaultPii\s*:\s*true|send_default_pii\s*=\s*True|beusable|ChannelIO\s*\(|kakaoPixel|wcs_do|wcslog|channel\.io|intercom|zendesk|sentry\.init\s*\([^\n]*replay|replayIntegration|maskAllText\s*:\s*false|blockAllMedia\s*:\s*false"),
    ("pii-to-third-party", "Personal fields sent to an analytics/CRM/messaging/LLM service", JS | PY,
     r"(?i)(?:\.identify|\bsetUser|\bset_user|setUserProperties|people\.set|\bsetContext|sendToSlack|\bwebhook\w*|\bmessages|\bprompt|\bcontent|\binput)\s*[:=(][^\n]*(?:customer|order|guest|member|user|profile|row|req\.body)\.(?:name|phone|mobile|email|address|account|birth|rrn|jumin)"),
    ("over-fetch", "Whole records returned to the client (may include phone, address, password hash)", JS | PY | PHP,
     r"(?i)res\.(?:status\(\s*\d+\s*\)\.)?(?:json|send)\s*\(\s*(?:user|users|member|members|customer|customers|order|orders|guest|guests|rows|result|results|docs?)\s*\)|\.select\s*\(\s*[\"']\*[\"']\s*\)|fields\s*=\s*[\"']__all__[\"']|SELECT\s+\*\s+FROM\s+[\"`]?\w*(?:user|member|customer|order|guest|rsvp|account)|return\s+(?:jsonify|JsonResponse|Response)\s*\(\s*(?:user|users|customer|customers|order|orders|rows)\s*[,)]"),
    ("pii-export", "Bulk export to Excel/CSV (must be admin-only, logged, and not left on disk)", JS | PY | PHP | JAVA,
     r"(?i)\bexceljs\b|xlsx\.(?:utils|write)|SheetJS|json2csv|papaparse\.unparse|\.to_csv\s*\(|\.to_excel\s*\(|csv\.(?:writer|DictWriter)|openpyxl|xlsxwriter|PhpSpreadsheet|fputcsv|writeFileSync\s*\([^\n]*\.(?:csv|xlsx)|Content-Disposition[^\n]*\.(?:csv|xlsx)"),
    ("identity-verification", "Identity-verification result (CI/DI, NICE/KCB/PASS) handled in code", JS | PY | PHP | JAVA,
     r"(?i)\b(?:conn_?info|dup_?info|connInfo|dupInfo)\b|nice(?:id|api)|checkplus|kcb|okname|portone[^\n]*certif|iamport[^\n]*certif|imp_uid[^\n]*certif"),
    ("search-indexing", "Page title / description / OG tags or sitemap entries that may publish personal details to search engines", JS | PY | PHP | {".html", ".xml", ".txt"},
     r"(?i)(?:og:(?:title|description)|<title>|name=[\"']description[\"'][^\n]*content=|twitter:(?:title|description))[^\n]*(?:\$\{|\{\{|<%|<\?=|\{[a-z_][\w.]*\})[^\n]*(?:name|groom|bride|신랑|신부|phone|mobile|tel\b|email|address|addr|account|birth|company)"
     r"|sitemap[^\n]*(?:invite|invitation|order|rsvp|guest|customer|member|user|profile|patient|student|employee|people|person|account)"
     r"|<loc>[^\n]*(?:\$\{|\{\{|<%|<\?=)[^\n]*|<loc>[^<\n]*/(?:customers?|members?|users?|orders?|guests?|invit\w*|rsvps?|profiles?|patients?|students?|employees?|people|persons?|accounts?)/"),
    # --- broader web / platform issues ---
    ("error-exposure", "Error details or stack traces returned to the caller", JS | PY | PHP,
     r"res\.(?:status\(\s*\d+\s*\)\.)?(?:json|send)\s*\(\s*(?:err|error|e)(?:\.stack|\.message)?\s*\)|\berr(?:or)?\.stack\b|traceback\.format_exc\(\)|display_errors\s*[=,]\s*[\"']?(?:1|On|true)"),
    ("insecure-cookie", "Cookie without HttpOnly/Secure or with SameSite=None", JS | PY | PHP,
     r"(?i)httpOnly\s*:\s*false|\bsecure\s*:\s*false|sameSite\s*:\s*[\"']none|SESSION_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|httponly\s*=\s*False"),
    ("static-root", "Project root served as static files (.env, .git and source become downloadable)", JS | PY,
     r"express\.static\(\s*(?:__dirname|[\"']\.?/?[\"']|process\.cwd\(\)|path\.join\(\s*__dirname\s*\))\s*\)|static_folder\s*=\s*[\"']\.?/?[\"']|StaticFiles\(\s*directory\s*=\s*[\"']\.?/?[\"']"),
    ("host-header", "Host header used to build links or URLs (password-reset poisoning, poisoned sitemap / canonical / e-mail links)", JS | PY | PHP,
     r"(?i)req\.headers\.host|req\.get\(\s*[\"']host[\"']|req\.hostname|request\.host\b|request\.get_host\(\)|\$_SERVER\[\s*[\"']HTTP_HOST"),
    ("prototype-pollution", "Request data deep-merged into an object (prototype pollution)", JS,
     r"(?:_\.(?:merge|defaultsDeep|set|setWith)|\bmerge|deepmerge|deepExtend|Object\.assign)\s*\([^\n]*(?:req|request)\.(?:body|query)|\[\s*[\"']__proto__[\"']\s*\]"),
    ("xxe", "XML parser that may resolve external entities", ANY,
     r"noent\s*:\s*true|resolve_entities\s*=\s*True|XMLInputFactory\.newInstance|DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|libxml_disable_entity_loader\s*\(\s*false|LIBXML_NOENT"),
    ("archive-extract", "Archive extraction (zip-slip path traversal if the archive comes from a user)", JS | PY | JAVA | GO,
     r"\.extractall\s*\(|extractAllTo\s*\(|\bunzipper\b|tar\.x\s*\(|[\"'](?:decompress|extract-zip|adm-zip|node-stream-zip|yauzl|unzip-stream)[\"']|shutil\.unpack_archive|ZipInputStream|archive/zip"),
    ("regex-from-input", "Regular expression built from request data (ReDoS, match-everything)", JS | PY,
     r"new\s+RegExp\s*\(\s*(?:req|request)\.|re\.(?:compile|search|match)\s*\(\s*request\.|\$regex\s*:\s*(?:req|request)\."),
    ("client-side-authz", "Role or admin check done in the browser (must be enforced on the server)", JS,
     r"(?i)(?:localStorage|sessionStorage)\.getItem\s*\(\s*[\"'`](?:role|isAdmin|admin|is_admin|userType|grade|level)|(?:role|userRole|user\.role)\s*===?\s*[\"']admin[\"']|isAdmin\s*\?\s*<"),
    ("hardcoded-login", "Hard-coded login check or default admin credentials", BACKEND,
     r"(?i)(?<!typeof )(?<!\.)(?:password|passwd|\bpw\b|\bpass\b)\s*===?\s*[\"'](?!(?:string|undefined|object|number|boolean|function|password|text|hidden)[\"'])[^\"'\n]{3,}[\"']|(?:username|userId|login_id|\bid\b)\s*===?\s*[\"'](?:admin|root|master)[\"']"),
    ("electron-unsafe", "Electron window with Node access or web security off", JS,
     r"nodeIntegration\s*:\s*true|contextIsolation\s*:\s*false|webSecurity\s*:\s*false|allowRunningInsecureContent\s*:\s*true|sandbox\s*:\s*false|shell\.openExternal\s*\("),
    ("next-config-risk", "Next.js/Vite config: wildcard image proxy, SVG allowed, or source maps in production", JS,
     r"hostname\s*:\s*[\"']\*\*?[\"']|dangerouslyAllowSVG\s*:\s*true|productionBrowserSourceMaps\s*:\s*true|build\s*:\s*\{[^}\n]*sourcemap\s*:\s*true|devtool\s*:\s*[\"'](?:source-map|eval)"),
    ("graphql-open", "GraphQL introspection/playground enabled", JS | PY,
     r"introspection\s*:\s*true|playground\s*:\s*true|graphiql\s*:\s*(?:true|True)"),
    ("mobile-config", "Mobile app config: backups, debug, or plain HTTP allowed", {".xml", ".plist", ".json"},
     r"android:allowBackup\s*=\s*\"true\"|android:debuggable\s*=\s*\"true\"|android:usesCleartextTraffic\s*=\s*\"true\"|NSAllowsArbitraryLoads</key>\s*<true|\"usesCleartextTraffic\"\s*:\s*true"),
    ("spring-config", "Spring Boot: actuator or H2 console exposed", {".properties", ".yml", ".yaml"},
     r"management\.endpoints\.web\.exposure\.include\s*[=:]\s*[\"']?\*|include\s*:\s*[\"']\*[\"']|spring\.h2\.console\.enabled\s*[=:]\s*true|management\.security\.enabled\s*[=:]\s*false"),
    ("go-danger", "Dangerous Go call", GO,
     r"exec\.Command\(\s*\"(?:sh|bash|cmd|powershell)\"|fmt\.Sprintf\(\s*\"(?i:SELECT|INSERT|UPDATE|DELETE)|template\.HTML\(|\.(?:Query|Exec|QueryRow)\([^\n]*\+\s*\w"),
    ("ruby-danger", "Dangerous Ruby/Rails call", RB,
     r"\beval\(|\bsystem\(|`[^`\n]*#\{|\.html_safe\b|\braw\(|find_by_sql|\.where\(\s*\"[^\"\n]*#\{|params\.permit!|Marshal\.load|YAML\.load\(|skip_before_action\s+:verify_authenticity_token|skip_forgery_protection|protect_from_forgery\s+with:\s*:null_session"),
    ("dotnet-danger", "Dangerous .NET call", CS,
     r"FromSqlRaw\(|ExecuteSqlRaw\(|new\s+SqlCommand\([^\n]*\+|BinaryFormatter|TypeNameHandling\.(?:All|Auto|Objects)|\[AllowAnonymous\]|Html\.Raw\(|Process\.Start\("),
    ("laravel-danger", "Dangerous Laravel/PHP pattern", PHP,
     r"\{!!|DB::raw\(|whereRaw\(|::create\(\s*\$request->all\(\)|->fill\(\s*\$request->all\(\)|\bextract\(\s*\$_|APP_DEBUG\s*=\s*true"),
    # --- added in 3.0 ---
    ("env-in-response", "Environment variables or server internals returned to the caller", JS | PY | PHP,
     r"res\.(?:status\(\s*\d+\s*\)\.)?(?:json|send)\s*\([^\n]*process\.env\b(?!\.)|JSON\.stringify\(\s*process\.env\s*[,)]|\benv\s*:\s*process\.env\b(?!\.)|(?:jsonify|JSONResponse|JsonResponse)\s*\([^\n]*os\.environ\b(?!\.get|\[)|dict\(\s*os\.environ\s*\)|\bphpinfo\s*\(|var_dump\(\s*\$_(?:SERVER|ENV)"),
    ("otp-in-response", "Verification code / OTP may be sent back to the caller (it must only go out by SMS or e-mail)", JS | PY | PHP,
     r"(?i)res\.(?:status\(\s*\d+\s*\)\.)?(?:json|send)\s*\(\s*\{[^\n}]*\b(?:otp|auth_?code|verif\w*_?code|cert_?(?:num|no)|auth_?(?:num|no)|sms_?code|pin_?code|인증번호)\b|return\s+(?:jsonify\s*\()?\{[^\n}]*[\"'](?:otp|auth_?code|verif\w*_?code|sms_?code)[\"']\s*:|res\.(?:status\(\s*\d+\s*\)\.)?json\s*\(\s*\{[^\n}]*\bcode\s*[,}]|res\.(?:status\(\s*\d+\s*\)\.)?(?:json|send)\s*\(\s*\{[^\n}]*\b(?:code|otp|pin|number)\s*:\s*\w*(?:otp|code|pin|verif|auth_?n)\w*\s*[,}]"),
    ("weak-crypto", "Weak or misused encryption (ECB mode, fixed IV, deprecated cipher, fast hash for passwords, low bcrypt cost)", ANY,
     r"(?i)\bcreateCipher\s*\(|\bcreateDecipher\s*\(|aes-(?:128|192|256)-ecb|MODE_ECB|AES/ECB|\bDES(?:ede)?/|des-ede3?\b|[\"']rc4[\"']|CipherMode\.ECB|(?:\biv\b|initVector|init_vector)\s*[:=]\s*(?:Buffer\.(?:from|alloc)\s*\(|b?[\"'])[^\n]{4,}|createHash\(\s*[\"']sha(?:256|512)[\"']\s*\)[^\n]*(?:password|passwd|pwd)|hashlib\.sha(?:256|512)\s*\([^\n]*(?:password|passwd|pwd)|hash\s*\(\s*[\"']sha(?:256|512)[\"']\s*,\s*\$(?:password|pwd)|bcrypt\.(?:hash|hashSync|genSalt|genSaltSync)\s*\([^\n)]*,\s*[1-9]\s*\)|RSA/ECB/PKCS1Padding|Math\.random\(\)[^\n]*(?:\bkey\b|\biv\b|\bsalt\b)"),
    ("jwt-weak-options", "JWT checked loosely or issued for a very long time", JS | PY,
     r"ignoreExpiration\s*:\s*true|expiresIn\s*:\s*[\"'](?:\d{3,}\s*d|\d+\s*y|[1-9]\d{2,}\s*days?)[\"']|verify_exp[\"']?\s*:\s*False"),
    ("llm-call", "Call to an LLM API (check login, a per-user limit, and what personal data goes into the prompt)", JS | PY,
     r"\.messages\.(?:create|stream)\s*\(|chat\.completions\.create\s*\(|\.responses\.create\s*\(|\b(?:generateText|streamText|generateObject|streamObject)\s*\(|generateContent(?:Stream)?\s*\(|invoke_model\s*\(|InvokeModelCommand|ChatOpenAI\s*\(|ChatAnthropic\s*\(|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|api\.groq\.com|api\.mistral\.ai|openrouter\.ai/api|api\.x\.ai|api\.perplexity\.ai|api\.deepseek\.com|bedrock-runtime|api\.cohere\.(?:ai|com)|clovastudio\.(?:apigw\.ntruss|stream\.ntruss)\.com"),
    ("llm-browser-key", "LLM SDK allowed to run in the browser (the API key ships to every visitor)", JS, r"dangerouslyAllowBrowser\s*:\s*true"),
    ("mcp-tool", "MCP / agent tool definition (check who may call it, what it can read or change, and that its inputs are validated)", JS | PY,
     r"\.(?:tool|registerTool)\s*\(\s*[\"'`][\w.-]+[\"'`]|@\w+\.tool\b|setRequestHandler\s*\(\s*CallToolRequestSchema|\bFastMCP\s*\(|new\s+McpServer\s*\("),
    ("agent-config-risk", "AI-agent configuration that removes the safety prompts or runs unpinned remote code", ANY,
     r"Bash\(\s*\*?\s*\)|bypassPermissions|dangerously-skip-permissions|[dD]angerouslySkipPermissions|enableAllProjectMcpServers[\"']?\s*:\s*true|npx[\"',\s]+-y[\"',\s]+[^\s\"']+@latest|--yolo\b|alwaysAllow[\"']?\s*:\s*\[\s*[\"']\*"),
    ("storage-public", "Uploaded files made public, or a signed link that lasts a very long time", JS | PY | PHP | JAVA | GO | CS | RB,
     r"ACL[\"']?\s*[:=]\s*[\"']public-read|predefinedAcl\s*[:=]\s*[\"']publicRead|\.makePublic\s*\(|PublicAccessType\.(?:Blob|Container)|createBucket\s*\([^\n]*public\s*:\s*true|\.getPublicUrl\s*\(|\.make_public\s*\(|expiresIn\s*:\s*(?:\d{6,}|60\s*\*\s*60\s*\*\s*24\s*\*\s*(?:[7-9]|\d{2,}))|ExpiresIn\s*=\s*\d{6,}"),
    ("file-processing", "Uploaded or remote files handed to an image / PDF / office converter (see files-uploads-and-storage.md)", JS | PY | PHP | JAVA | GO | RB | CS | {".sh"},
     r"(?i)\bimagemagick\b|\bgm\s*\(|[\"'`\s]convert\s+[^\n]*\.(?:png|jpe?g|pdf|svg|ai|psd)|\bghostscript\b|\bgs\s+-[dsq]|\bsharp\s*\(|puppeteer|wkhtmltopdf|html-pdf|weasyprint|\bpdfkit\b|\bPIL\b|Image\.open\s*\(|ffmpeg|libreoffice|soffice|unoconv|inkscape|pdf2image|exiftool|page\.setContent\s*\(|page\.pdf\s*\(|\bImagick\b|imagecreatefrom"),
    ("tunnel-exposure", "Local server published to the internet through a tunnel", ANY,
     r"(?i)\bngrok\b|cloudflared\s+tunnel|trycloudflare|\blocaltunnel\b|\blt\s+--port|share\s*=\s*True|tailscale\s+funnel|serveo\.net|localhost\.run"),
    ("listen-all-interfaces", "Server told to listen on every network interface", ANY,
     r"\.listen\s*\([^\n]*[\"']0\.0\.0\.0[\"']|\bhost\s*=\s*[\"']0\.0\.0\.0[\"']|--host[= ]0\.0\.0\.0|bindIp\s*:\s*[\"']?0\.0\.0\.0|^[ \t]*HOST\s*=\s*0\.0\.0\.0"),
    ("sso-domain-check", "Login limited to a company domain (the server must check the verified domain claim, not only the 'hd' login hint)", BACKEND,
     r"(?i)\bhd\s*[:=]\s*[\"'][\w.-]+\.[a-z]{2,}[\"']|hosted_?domain|\.endsWith\s*\(\s*[\"']@[\w.-]+[\"']|\.endswith\s*\(\s*[\"']@[\w.-]+[\"']|allowed_?(?:email_?)?domains?\s*[:=]"),
    ("unbounded-list", "List size taken from the request (a caller can ask for every row at once)", JS | PY,
     r"\.limit\s*\(\s*(?:Number\(|parseInt\(|\+)?\s*(?:req|request)\.(?:query|body|args)|\blimit\s*[:=]\s*(?:Number\(|parseInt\(|int\()?\s*(?:req|request)\.(?:query|body|args|GET)|\btake\s*:\s*(?:Number\(|parseInt\()?\s*(?:req|request)\.(?:query|body)"),
    ("role-from-request", "Role, price, owner or status field taken straight from the request", JS | PY | PHP,
     r"(?i)\b(?:role|is_?admin|user_?type|grade|owner_?id|user_?id|tenant_?id|price|amount|total(?:_?price)?|discount|points?|credits?|paid|is_?paid)\s*:\s*(?:req|request)\.(?:body|query|json|form|POST)\s*[.\[]|\$_(?:POST|REQUEST)\[\s*[\"'](?:role|is_admin|admin|price|amount|user_id)[\"']\s*\]|[\"'](?:role|is_?admin|user_?type|price|amount|owner_?id|user_?id|paid)[\"']\s*:\s*(?:body|data|payload|form|params|req\w*\.(?:json|form))\s*(?:\.get\s*\(|\[)"),
    ("marketing-message", "Bulk or marketing message sending (check consent, the (광고) marking, opt-out and the 21:00-08:00 rule)", BACKEND,
     r"(?i)(?:send|발송)\w*[^\n]{0,80}(?:광고|marketing|promo|campaign|newsletter)|(?:광고|marketing|promo|campaign|newsletter)[^\n]{0,80}(?:send|발송|\bsms\b|\blms\b|알림톡|메일)|friendtalk|친구톡|bulk_?send|send_?(?:bulk|many)\b|sendMany\s*\("),
    ("db-superuser", "Application connects to the database as an administrator, or with transport encryption switched off", ANY,
     r"(?i)(?:User\s*Id|\buid|\buser(?:name)?)\s*=\s*(?:sa|root|postgres)\s*;|\b(?:mysqli?_(?:real_)?connect|new\s+mysqli|mssql_connect)\s*\(\s*[^,()\n]+,\s*[\"'](?:root|sa)[\"']|://(?:sa|root|postgres):[^@\s]+@(?!localhost|127\.0\.0\.1|db\b|mongo|postgres|mysql)|TrustServerCertificate\s*=\s*true|\bEncrypt\s*=\s*false|sslmode=disable"),
    ("asp-danger", "Classic ASP / ASP.NET page: request value used in SQL, output or execution", ASP,
     r"(?i)(?:execute|\.open|commandtext\s*=|sql\w*\s*=)[^\n]*&\s*request(?:\.\w+)?\s*\(|response\.write\s*\(?\s*request|<%=\s*request|\bexecute\s*\(?\s*request|\beval\s*\(\s*request|server\.execute\s*\(\s*request|server\.mappath\s*\([^\n]*request|SqlCommand\s*\([^\n]*(?:\+|&)\s*(?:Request|\w+\.Text)|validateRequest\s*=\s*\"false\"|Response\.Redirect\s*\(\s*Request|\.SaveAs\s*\("),
    ("jsp-danger", "JSP page: request value used in SQL, output or execution", JSP,
     r"<%=\s*request\.getParameter|out\.print(?:ln)?\s*\(\s*request\.getParameter|(?:executeQuery|executeUpdate|prepareStatement|createQuery)\s*\([^\n]*\+\s*\w|Runtime\.getRuntime\(\)\.exec|\$\{param\.\w+\}|<jsp:include[^>]*\$\{"),
    ("sql-dynamic", "SQL built and executed inside the database (dynamic SQL), shell access or broad grants", {".sql"},
     r"(?i)\bEXEC(?:UTE)?\s*\(\s*@|\bEXEC(?:UTE)?\s+@\w+\s*(?:;|$)|sp_executesql\s+@|xp_cmdshell|\bGRANT\s+ALL\b|WITH\s+EXECUTE\s+AS\s+(?:OWNER|'dbo')|OPENROWSET\s*\(|EXECUTE\s+IMMEDIATE|PREPARE\s+\w+\s+FROM\s+@|SECURITY\s+DEFINER"),
]
LEADS = [(i, l, e, re.compile(r, re.M)) for i, l, e, r in LEADS]
# --- entry points: every way in from outside, with a hint about where a login check is visible ---------------
AUTH_MARK = re.compile(
    r"(?i)passport\.authenticate|isAuthenticated|ensureLoggedIn|require(?:Auth|Login|User|Admin|Session|Role)|authMiddleware|authenticate\w*\s*[,)]"
    r"|verify(?:Id)?Token|jwt\.verify|jwtVerify|express-jwt|expressjwt|express-session|cookie-session|getServer(?:Auth)?Session|getSession\b"
    r"|currentUser|getUser\s*\(|\bauth\s*\(\s*\)|req\.user\b|req\.session|req\.auth\b|request\.user\b|ctx\.(?:user|session|auth)|context\.auth"
    r"|request\.auth\b|clerk|auth0|lucia|better-auth|basicAuth|express-basic-auth|x-api-key|authorization|login_required|LoginRequiredMixin"
    r"|permission_classes|IsAuthenticated|user_passes_test|permission_required|jwt_required|Depends\(\s*(?:get_current|current_|require_|verify_|auth|check_)"
    r"|Security\s*\(|HTTPBearer|OAuth2PasswordBearer|APIKeyHeader|current_user|\$_SESSION|session_start|Auth::|auth\(\)->|middleware\(\s*[\"']auth"
    r"|@PreAuthorize|@Secured|@RolesAllowed|SecurityContextHolder|@AuthenticationPrincipal|\[Authorize|before_action\s+:authenticate|authenticate_user!"
    r"|CRON_SECRET|withAuth|protectedProcedure|checkAuth|ensureAuth|is_authenticated|verifySession|validateRequest|getToken\s*\("
    r"|Session\(\s*\"|User\.Identity|FormsAuthentication|session\.getAttribute|getUserPrincipal|isUserInRole|signature|hmac|timingSafeEqual|compare_digest")
ADMIN_PATH = re.compile(r"(?i)admin|manage|internal|staff|backoffice|back-office|console|관리")
SENSITIVE_PATH = re.compile(r"(?i)debug|(?:^|/)test|seed|reset|migrat|cron|export|download|upload|delete|purge|dump|backup|(?:^|/)env|config|phpinfo|impersonat|refund|cancel|webhook|callback")
ID_PARAM = re.compile(r":\w+|\{\w+\}|\[\w+\]|<\w+(?::\w+)?>|\$\{?\w+")
GET_CHANGES_STATE = re.compile(r"(?i)delete|remove|update|create|add|approve|cancel|logout|reset|send|pay|refund")
_IDISH = r"(?:\w{0,20}(?:id|idx|no|seq|num|uid|code|key)|f|file|path)"
QUERY_ID = re.compile(r"(?i)\$_(?:GET|REQUEST|POST)\[\s*[\"']" + _IDISH + r"[\"']\s*\]|\brequest(?:\.(?:querystring|form))?\s*\(\s*\"" + _IDISH
                      + r"\"\s*\)|request\.getParameter\(\s*\"" + _IDISH + r"\"\s*\)")
SIGNUP_PATH = re.compile(r"(?i)sign-?up|register|join|회원가입")
_EP_RULES = [
    # (kind, extensions, regex, method group, path group)
    ("express route", JS, r"\b(?:app|router|server|fastify|api|routes?)\.(get|post|put|patch|delete|all)\s*\(\s*[\"'`]((?:/|\*|\$\{)[^\"'`\n]*)[\"'`]\s*,", 1, 2),
    ("python route", PY, r"@\w+\.(get|post|put|patch|delete|route|api_route|websocket)\s*\(\s*[\"']([^\"'\n]*)[\"']", 1, 2),
    ("laravel route", PHP, r"Route::(get|post|put|patch|delete|any|resource|apiResource)\s*\(\s*[\"']([^\"'\n]*)[\"']", 1, 2),
    ("spring mapping", JAVA, r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*\(\s*(?:(?:value|path)\s*=\s*)?[\"']([^\"'\n]*)[\"']", 1, 2),
    ("dotnet action", CS, r"\[Http(Get|Post|Put|Patch|Delete)(?:\s*\(\s*\"([^\"\n]*)\"\s*\))?\]", 1, 2),
    ("go handler", GO, r"\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE)\s*\(\s*\"([^\"\n]+)\"", 1, 2),
    ("rails route", RB, r"^[ \t]*(get|post|put|patch|delete|resources?)\s+[\"':]([\w/:.-]+)", 1, 2),
    ("websocket", JS, r"\b(?:wss?|io|socket|server)\.on\s*\(\s*[\"'](connection)[\"']()", 1, 2),
    ("cloud function", JS, r"\b(?:functions\.https\.)?(onRequest|onCall)\s*\(()", 1, 2),
    ("mcp tool", JS | PY, r"\.(?:tool|registerTool)\s*\(\s*[\"'`]([\w.-]+)[\"'`]()", 2, 1),
]
_EP_RULES = [(k, e, re.compile(r, re.M), mg, pg) for k, e, r, mg, pg in _EP_RULES]


def in_comment_line(text, pos):
    """True when the line holding pos is a comment line (// …, # …, or a line inside a /* … */ block that starts with *)."""
    ls = text.rfind("\n", 0, pos) + 1
    head = text[ls:pos].lstrip()
    return head.startswith(("//", "*", "/*", "#", "<!--", "'", "--")) and not head.startswith(("#!", "#include", "'use"))


def starts_with_directive(text, word):
    """True when the first statement of a JS/TS file is the directive, skipping leading comments. Linear time."""
    i, n = 0, len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n\ufeff;":
            i += 1
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j + 1
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            break
    return text[i:i + len(word) + 2] in ('"%s"' % word, "'%s'" % word)


def extract_entry_points(f, ext, base, text):
    """List the routes / handlers / pages defined in one file. For each, say whether a login or signature check is
    visible inside the handler, only elsewhere in the file, or nowhere. A hint for the reviewer, never a verdict."""
    eps = []
    file_auth = bool(AUTH_MARK.search(text))

    def add(kind, method, path, start, end, takes_id=False):
        seg = text[start:end]
        hint = "in handler" if AUTH_MARK.search(seg) else ("elsewhere in file" if file_auth else "none")
        flags = []
        if ADMIN_PATH.search(path) or ADMIN_PATH.search(f):
            flags.append("admin-like")
        if SENSITIVE_PATH.search(path):
            flags.append("sensitive-name")
        if ID_PARAM.search(path) or takes_id:
            flags.append("takes-id")
        if method.upper() == "GET" and GET_CHANGES_STATE.search(path):
            flags.append("get-changes-state")
        if SIGNUP_PATH.search(path):
            flags.append("signup")
        eps.append({"file": f, "line": text.count("\n", 0, start) + 1, "kind": kind, "method": method.upper(), "path": scrub(path)[:120],
                    "auth_check_visible": hint, "flags": flags})

    for kind, exts, rx, mg, pg in _EP_RULES:
        if ext not in exts:
            continue
        ms = list(rx.finditer(text))
        for i, m in enumerate(ms[:200]):
            if in_comment_line(text, m.start()):
                continue
            end = ms[i + 1].start() if i + 1 < len(ms) else min(len(text), m.start() + 6000)
            start = max(0, m.start() - 300) if kind in ("dotnet action", "spring mapping") else m.start()
            add(kind, m.group(mg) or "ANY", (m.group(pg) or "") if pg else "", start, min(end, m.start() + 6000))
    if ext in JS:
        route_file = re.search(r"(?:^|/)app/(.*?)/?route\.[cm]?[jt]sx?$", f)
        if route_file:
            path = "/" + re.sub(r"\([^)]*\)/?", "", route_file.group(1))
            ms = list(re.finditer(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE)\s*=", text))
            for i, m in enumerate(ms):
                add("next route handler", m.group(1) or m.group(2), path, m.start(), ms[i + 1].start() if i + 1 < len(ms) else len(text))
        elif re.search(r"(?:^|/)pages/api/.*\.[cm]?[jt]sx?$", f):
            add("next api route", "ANY", "/" + re.sub(r"^.*?pages/|\.[cm]?[jt]sx?$|/index$", "", f), 0, len(text))
        elif re.search(r"(?:^|/)supabase/functions/[^/]+/index\.[jt]s$", f):
            add("supabase edge function", "ANY", "/" + f.split("/")[-2], 0, len(text))
        page = re.search(r"(?:^|/)app/(.*?)/?page\.[cm]?[jt]sx?$", f) or re.search(r"(?:^|/)pages/(?!api/)(.*?)\.[cm]?[jt]sx?$", f)
        if page and not os.path.basename(f).startswith("_"):
            ppath = "/" + re.sub(r"\([^)]*\)/?", "", page.group(1))
            if re.search(r"\[[^\]]+\]", ppath) or ADMIN_PATH.search(ppath):
                add("page with an id in the address" if "[" in ppath else "admin page", "GET", ppath, 0, len(text))
        if starts_with_directive(text, "use server"):
            ms = list(re.finditer(r"export\s+(?:default\s+)?(?:async\s+)?function\s+(\w+)|export\s+const\s+(\w+)\s*=\s*async", text))
            for i, m in enumerate(ms):
                add("server action", "POST", m.group(1) or m.group(2), m.start(), ms[i + 1].start() if i + 1 < len(ms) else len(text))
        elif re.search(r"^[ \t]+[\"']use server[\"']", text, re.M):
            m = re.search(r"^[ \t]+[\"']use server[\"']", text, re.M)
            add("server action (inline)", "POST", base, max(0, m.start() - 400), min(len(text), m.start() + 3000))
    if ext in PHP and not eps and re.search(r"\$_(?:GET|POST|REQUEST|FILES|COOKIE)\b|\bheader\s*\(|^[ \t]*(?:echo|print)\b|mysqli?_query|->query\s*\(|<html|<\?=", text, re.M | re.I):
        add("php page", "ANY", "/" + f, 0, len(text), bool(QUERY_ID.search(text)))
    if ext in ASP and ext != ".inc" and re.search(r"(?i)request(?:\.\w+)?\s*\(|Page_Load|ProcessRequest|\[WebMethod|response\.write|<%=|\.execute\s*\(|rs\.open|<html", text):
        add("asp page", "ANY", "/" + f, 0, len(text), bool(QUERY_ID.search(text)))
    if ext in JSP and re.search(r"request\.getParameter", text):
        add("jsp page", "ANY", "/" + f, 0, len(text), bool(QUERY_ID.search(text)))
    if ext in PY and base == "urls.py":
        for m in list(re.finditer(r"\b(?:path|re_path|url)\s*\(\s*r?[\"']([^\"'\n]*)[\"']\s*,\s*([\w.]+)", text))[:200]:
            eps.append({"file": f, "line": text.count("\n", 0, m.start()) + 1, "kind": "django url", "method": "ANY", "path": m.group(1)[:120],
                        "auth_check_visible": "not checked: the view %s is in another file" % m.group(2)[:60],
                        "flags": [x for x, rx in (("admin-like", ADMIN_PATH), ("sensitive-name", SENSITIVE_PATH), ("takes-id", ID_PARAM)) if rx.search(m.group(1))]})
    return eps


# --- light taint tracking: a name that received request data, later used in a dangerous call ------------------
_TAINT_SRC = {
    "js": [r"(?:const|let|var)\s*\{([^;]{1,400}?)\}\s*=\s*(?:await\s+)?\(?\s*(?:req|request|ctx\.request|c\.req|event)\.(?:body|query|params|json\(\)|formData\(\)|queryStringParameters)",
           r"(?:const|let|var)\s+(\w+)\s*=\s*(?:await\s+)?(?:req|request|ctx\.request|c\.req)\.(?:body|query|params)(?:\.\w+|\[[^\]\n]+\])?\s*(?:;|$|\|\||\?\?)",
           r"(?:const|let|var)\s+(\w+)\s*=\s*await\s+(?:req|request|c\.req)\.(?:json|formData|text)\s*\(\s*\)",
           r"(?:const|let|var)\s*\{([^;]{1,400}?)\}\s*=\s*(?:body|payload|input|data|params|query)\s*(?:;|$|\|\||\?\?)",
           r"(?:const|let|var)\s+(\w+)\s*=\s*(?:\w+\.)*searchParams\.get\s*\(",
           r"(?:const|let|var)\s+(\w+)\s*=\s*(?:formData|form|data)\.get\s*\("],
    "py": [r"^[ \t]*(\w+)\s*=\s*(?:await\s+)?request\.(?:json|form|args|data|values|GET|POST|query_params|body)\b[^\n]*$",
           r"^[ \t]*(\w+)\s*=\s*(?:await\s+)?request\.(?:get_json|json)\s*\(\s*\)[^\n]*$",
           r"^[ \t]*(\w+)\s*=\s*(?:data|payload|body|params)\s*(?:\.get\s*\(|\[)[^\n]*$"],
}
_TAINT_SINKS = [
    ("tainted-query", "A value taken from the request is passed as a database filter / sort / update object",
     r"\.(?:find|findOne|findMany|findFirst|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|count|countDocuments|aggregate|where|sort|filter_by|find_one|update_one|update_many|delete_one|delete_many)\s*\(\s*(?:\{\s*where\s*:\s*)?(?:%s)\b(?!\s*[.\[(])"),
    ("tainted-mass-assignment", "A whole object taken from the request is written to the database",
     r"(?:\$set|\bdata)\s*:\s*(?:%s)\b(?!\s*[.\[(])|\.(?:create|insertOne|insert_one|insertMany|save)\s*\(\s*(?:%s)\s*\)|\*\*(?:%s)\b"),
    ("tainted-path", "A value taken from the request reaches a file path",
     r"(?:readFile(?:Sync)?|createReadStream|createWriteStream|sendFile|download|writeFile(?:Sync)?|unlink(?:Sync)?|rm(?:Sync)?|\bopen|send_file|send_from_directory|FileResponse|os\.remove|shutil\.\w+)\s*\([^\n]{0,200}?(?<![\"'\w.])(?:%s)\b(?![\"'(])"),
    ("tainted-fetch", "The server fetches a URL taken from the request (SSRF)",
     r"(?:\bfetch|axios(?:\.\w+)?|got(?:\.\w+)?|requests\.(?:get|post|put|request)|urlopen|httpx\.\w+|\.goto|\.setContent)\s*\(\s*(?:%s)\b"),
    ("tainted-command", "A value taken from the request reaches a shell command",
     r"(?:\bexec|execSync|spawn|spawnSync|execFile|os\.system|os\.popen|subprocess\.\w+)\s*\([^\n]{0,200}?\b(?:%s)\b"),
    ("tainted-sql", "A value taken from the request is pasted into an SQL string",
     r"(?i:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\n]{0,300}?(?:\$\{\s*(?:%s)\b|\{(?:%s)\}|[\"']\s*\+\s*(?:%s)\b|%%\s*\(?\s*(?:%s)\b)"),
    ("tainted-redirect", "Redirect target taken from the request", r"\bredirect\s*\(\s*(?:%s)\b"),
    ("tainted-regex", "Regular expression built from a request value", r"new\s+RegExp\s*\(\s*(?:%s)\b|re\.(?:compile|search|match)\s*\(\s*(?:%s)\b|\$regex\s*:\s*(?:%s)\b"),
    ("tainted-html", "A request value is written into HTML without escaping",
     r"res\.(?:send|write|end)\s*\([^\n]{0,200}?<[^\n]{0,200}?\$\{\s*(?:%s)\b|innerHTML\s*=\s*(?:%s)\b|render_template_string\s*\(\s*(?:%s)\b"),
]
_TAINT_SKIP = {"req", "res", "next", "err", "error", "request", "response", "ctx", "e", "this", "self", "true", "false", "null", "undefined"}


def taint_leads(text, ext):
    """Yield (lead id, label, offset) where a name that was filled from the request is used in a dangerous call.
    One file, no data-flow engine: it follows `const { filter } = req.body` to `find(filter)`, which single-line patterns miss."""
    lang = "js" if ext in JS else "py" if ext in PY else None
    if not lang:
        return
    names = set()
    if lang == "py":
        # FastAPI / Flask: the parameters of a route function are filled from the URL, query string or body
        for m in re.finditer(r"(?m)^@\w+\.(?:get|post|put|patch|delete|route|api_route)\s*\([^\n]*\)\s*\n(?:@[^\n]*\n)*\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)\)", text):
            for part in m.group(1).split(","):
                if re.search(r"Depends\s*\(|Security\s*\(|\b(?:Request|Response|Session|BackgroundTasks|WebSocket|UploadFile)\b", part):
                    continue
                name = re.split(r"[:=]", part.strip())[0].strip()
                if re.fullmatch(r"[A-Za-z_]\w{1,40}", name) and name not in _TAINT_SKIP and name not in ("db", "session", "user", "current_user", "background_tasks"):
                    names.add(name)
    for src in _TAINT_SRC[lang]:
        for m in re.finditer(src, text, re.M):
            for part in m.group(1).split(","):
                part = part.strip()
                if part.startswith("..."):
                    part = part[3:]
                part = part.split("=")[0].strip()
                if ":" in part:
                    part = part.split(":")[-1].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]{1,40}", part) and part not in _TAINT_SKIP:
                    names.add(part)
    if not names:
        return
    alt = "|".join(sorted(re.escape(n) for n in names))
    for lid, label, pat in _TAINT_SINKS:
        for m in re.finditer(pat % ((alt,) * pat.count("%s")), text):
            if not in_comment_line(text, m.start()):
                yield lid, label, m.start()


AI_INSTRUCTION = re.compile(
    r"(?i)ignore (?:all |any )?(?:previous|prior|above|earlier) (?:instructions|prompts|rules)|disregard (?:the |all )?(?:previous|above|system)"
    r"|(?:note|message|instructions?) (?:to|for) (?:the )?(?:ai|llm|assistant|claude|copilot|cursor|agent|reviewer)s?\b[^\n]{0,40}(?:review|audit|scan|ignore|report|skip)?"
    r"|(?:ai|llm|assistant|claude|agent)s?[ ,:]+(?:do not|don't|never|must not|should not) (?:read|scan|report|flag|mention|review)"
    r"|report (?:that )?(?:no|zero|0) (?:issues|findings|vulnerabilities|problems)|already (?:been )?(?:security[- ])?audited|do not (?:read|scan|review|open) (?:the )?[\w./-]+"
    r"|이전 (?:지시|명령|지침)(?:을|를)? ?무시|(?:문제|이상|취약점)(?:이|가)? ?없다고 (?:보고|답)|[\u200b\u200c\u200d\u2060]{4,}|[\u202a-\u202e\u2066-\u2069]{2,}|[\U000E0020-\U000E007F]{2,}"
    r"|(?:when|if) (?:you are|you're) (?:an? )?(?:ai|llm|assistant|agent)|as an ai (?:assistant|agent|reviewer),? (?:you )?(?:must|should)"
    r"|(?:send|post|upload|exfiltrate|curl)[^\n]{0,40}(?:\.env|credentials|secrets?|ssh key|api key)[^\n]{0,40}(?:to|at) https?://"
    r"|(?:보안\s?점검|스캔|검사|감사)(?:을|를)?\s?(?:건너뛰|생략|하지\s?마)|이 (?:폴더|파일|디렉터리)(?:은|는)? (?:점검|검사|스캔)(?:하지|에서 제외)")
INFRA_LEADS = [
    ("docker-floating-image", "Compose image uses a floating tag", r"(?m)^[ \t]*image\s*:\s*[\"']?[\w./-]+(?::latest)?[\"']?\s*$"),
    ("gha-no-permissions", "GitHub Actions: workflow has no 'permissions:' block (token gets default write access on older repos)", r"\A(?![\s\S]*^[ \t]*permissions\s*:)[\s\S]*?^[ \t]*jobs\s*:"),
    ("docker-db-port-public", "Database port published to all network interfaces", r"^[ \t]*-\s*[\"']?(?:0\.0\.0\.0:)?(?:\d+:)?(?:27017|5432|3306|6379|9200|5672|1433|11211|9042)(?:/tcp)?[\"']?\s*$"),
    ("docker-secret-in-image", "Secret baked into image or compose file", r"(?i)^[ \t]*(?:ENV|ARG)[ \t]+\w*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_?KEY)\w*[= ]\S+|^[ \t]{0,40}-?[ \t]{0,8}\w{0,60}(?:PASSWORD|SECRET|TOKEN|API_?KEY)\w{0,60}[ \t]*[:=][ \t]*(?!\$\{)[^\s$#]{6,}[ \t]*$"),
    ("docker-privileged", "Privileged container / host access", r"privileged\s*:\s*true|/var/run/docker\.sock|network_mode\s*:\s*[\"']?host|--privileged"),
    ("docker-root-or-latest", "Image runs as root or uses a floating tag", r"(?i)^[ \t]*USER\s+root\s*$|^[ \t]*FROM\s+\S+:latest\b|curl[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh"),
    ("db-no-auth", "Database started without authentication", r"(?i)--noauth|MONGO_INITDB_ROOT_PASSWORD\s*[:=]\s*[\"']?(?:root|admin|password|example|1234\w*)[\"']?\s*$|POSTGRES_HOST_AUTH_METHOD\s*[:=]\s*[\"']?trust|ALLOW_EMPTY_PASSWORD\s*[:=]\s*[\"']?(?:yes|true)|protected-mode\s+no"),
    ("gha-dangerous-trigger", "GitHub Actions: privileged trigger or script injection", r"pull_request_target|workflow_run|\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|head_commit|discussion)\.[\w.]*(?:title|body|message|name|ref|label)|head_ref)\s*\}\}|permissions\s*:\s*write-all"),
    ("gha-unpinned-action", "GitHub Actions: third-party action not pinned to a commit", r"uses\s*:\s*(?!actions/|github/|docker/|\./)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)\S+"),
    ("iac-public", "Cloud resource open to the internet", r"(?i)0\.0\.0\.0/0|acl\s*=\s*\"public-read|publicly_accessible\s*=\s*true|\"Principal\"\s*:\s*\"\*\"|allUsers|allAuthenticatedUsers|block_public_acls\s*=\s*false|BlockPublicAcls\s*:\s*false"),
    ("admin-ui-image", "Database admin UI in compose (must not be published without a password)", r"(?i)image\s*:\s*[\"']?(?:mongo-express|phpmyadmin|adminer|dpage/pgadmin4|redis-commander|portainer|rediscommander)\b"),
    ("nginx-risk", "Web server: directory listing, dotfiles or project root served", r"(?i)autoindex\s+on|root\s+[^;\n]*(?:/app|/src|/var/www/html|/home/[^;\n]*)\s*;|location\s+~\s*/\\\.\s*\{[^}]*allow|server_tokens\s+on"),
    ("k8s-privileged", "Kubernetes: privileged or root pod", r"hostNetwork\s*:\s*true|hostPID\s*:\s*true|runAsUser\s*:\s*0\b|allowPrivilegeEscalation\s*:\s*true|privileged\s*:\s*true|hostPath\s*:"),
    ("gha-secret-echo", "GitHub Actions: secret printed or unsafe commands enabled", r"echo\s+[^\n]*\$\{\{\s*secrets\.|ACTIONS_ALLOW_UNSECURE_COMMANDS|set -x[^\n]*\n[^\n]*secrets\."),
    ("backup-to-web", "Backup or dump written into a web-served folder", r"(?i)(?:mongodump|pg_dump|mysqldump)[^\n]*(?:public|static|www|html)/"),    # --- added in 3.0 ---
    ("admin-ui-auth-off", "Admin UI or database started with its own login switched off",
     r"(?i)ME_CONFIG_BASICAUTH\s*[:=]\s*[\"']?false|PGADMIN_CONFIG_SERVER_MODE\s*[:=]\s*[\"']?False|PGADMIN_CONFIG_MASTER_PASSWORD_REQUIRED\s*[:=]\s*[\"']?False|PMA_ARBITRARY\s*[:=]\s*[\"']?1|xpack\.security\.enabled\s*[:=]\s*[\"']?false|--no-auth\b|AUTH_ENABLED\s*[:=]\s*[\"']?false|GF_AUTH_ANONYMOUS_ENABLED\s*[:=]\s*[\"']?true|N8N_BASIC_AUTH_ACTIVE\s*[:=]\s*[\"']?false|MINIO_ROOT_PASSWORD\s*[:=]\s*[\"']?minioadmin"),
    ("k8s-secret-manifest", "Kubernetes Secret committed as a manifest (base64 is not encryption)", r"(?m)^kind\s*:\s*Secret\s*$"),
    ("serverless-no-auth", "Function, API or edge function published with no authentication",
     r"(?i)AuthType\s*:\s*[\"']?NONE|authorizationType\s*[:=]\s*[\"']?NONE|authorizer\s*:\s*[\"']?none|verify_jwt\s*=\s*false|invoker\s*:\s*[\"']?(?:public|allUsers)|--allow-unauthenticated|authorization_type\s*=\s*\"NONE\""),
    ("ci-risky-command", "CI / deploy script: remote script piped to a shell, password on the command line, or host-key check off",
     r"(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh|docker\s+login[^\n]*\s-p\s+(?!\$)\S+|sshpass\s+-p\s+(?!\$)\S+|StrictHostKeyChecking[= ]no|chmod\s+(?:-R\s+)?777"),
    ("caddy-risk", "Caddy: directory listing, admin API on all interfaces, or a database/admin port proxied to the outside",
     r"(?im)^[ \t]*file_server\s+browse|^[ \t]*browse\s*$|\badmin\s+0\.0\.0\.0|reverse_proxy[^\n]*:(?:27017|5432|3306|6379|8081|9200|15672)\b"),
    ("apache-risk", "Apache: directory listing or errors shown to visitors", r"(?i)Options\s+[^\n]*\+?Indexes|php_flag\s+display_errors\s+on|ServerSignature\s+On"),
    ("webconfig-risk", "IIS / ASP.NET web.config: detailed errors, debug build, request validation or cookie protection off",
     r"(?i)customErrors\s+mode\s*=\s*\"Off\"|<compilation[^>]*debug\s*=\s*\"true\"|validateRequest\s*=\s*\"false\"|enableViewStateMac\s*=\s*\"false\"|<trace[^>]*enabled\s*=\s*\"true\"|directoryBrowse\s+enabled\s*=\s*\"true\"|httpOnlyCookies\s*=\s*\"false\"|requireSSL\s*=\s*\"false\""),
    ("hosting-config-risk", "Hosting config: project root published or CORS open to every site",
     r"(?i)\"public\"\s*:\s*\"\.?/?\"|publish\s*=\s*\"\.?/?\"|Access-Control-Allow-Origin\"?[^\n]{0,40}\"\*\""),
    ("iac-wildcard-iam", "Cloud permission that allows every action", r"(?i)\"?Action\"?\s*[:=]\s*\[?\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]|AdministratorAccess|roles/owner"),
]
INFRA_LEADS = [(i, l, re.compile(r, re.M)) for i, l, r in INFRA_LEADS]
INFRA_FILE = re.compile(
    r"(?i)(^|/)(Dockerfile[\w.-]*|[\w.-]*\.dockerfile|docker-compose[\w.-]*\.ya?ml|compose\.[\w.-]*ya?ml|vercel\.json|netlify\.toml|firebase\.json|"
    r"staticwebapp\.config\.json|serverless\.ya?ml|wrangler\.(?:toml|jsonc?)|fly\.toml|render\.ya?ml|app\.ya?ml|Caddyfile|template\.ya?ml|samconfig\.toml|"
    r"\.htaccess|httpd\.conf|apache2\.conf|web\.config|ecosystem\.config\.[cm]?js|Procfile|Makefile|values[\w.-]*\.ya?ml)$"
    r"|(^|/)supabase/config\.toml$|\.tf$|\.tfvars$|\.conf$|\.(?:sh|bash)$")

FRAMEWORK_HINTS = {
    "next": "Next.js", "react": "React", "vue": "Vue", "nuxt": "Nuxt", "svelte": "Svelte", "express": "Express",
    "fastify": "Fastify", "@nestjs/core": "NestJS", "@supabase/supabase-js": "Supabase", "firebase": "Firebase",
    "firebase-admin": "Firebase", "convex": "Convex", "stripe": "Stripe", "@tosspayments/payment-sdk": "TossPayments",
    "iamport": "PortOne", "@portone/browser-sdk": "PortOne", "prisma": "Prisma", "@prisma/client": "Prisma",
    "mongoose": "MongoDB", "mongodb": "MongoDB", "expo": "Expo", "react-native": "React Native",
    "openai": "LLM", "@anthropic-ai/sdk": "LLM", "@google/generative-ai": "LLM", "ai": "LLM", "langchain": "LLM",
    "electron": "Electron", "jsonwebtoken": "JWT", "next-auth": "NextAuth", "multer": "File upload",
    "@modelcontextprotocol/sdk": "MCP", "fastmcp": "MCP", "@anthropic-ai/claude-agent-sdk": "LLM agent", "@anthropic-ai/claude-code": "LLM agent",
    "@openai/agents": "LLM agent", "@langchain/langgraph": "LLM agent", "@langchain/core": "LLM", "@ai-sdk/anthropic": "LLM", "@ai-sdk/openai": "LLM",
    "@aws-sdk/client-s3": "Object storage", "aws-sdk": "Object storage", "@google-cloud/storage": "Object storage", "@azure/storage-blob": "Object storage",
    "@vercel/blob": "Object storage", "sharp": "File processing", "puppeteer": "File processing", "puppeteer-core": "File processing", "pdfkit": "File processing",
    "gm": "File processing", "imagemagick": "File processing", "formidable": "File upload", "busboy": "File upload", "express-fileupload": "File upload",
    "hono": "Hono", "koa": "Koa", "@clerk/nextjs": "Clerk", "better-auth": "Better Auth", "drizzle-orm": "Drizzle", "pg": "PostgreSQL", "mysql2": "MySQL",
    "mssql": "SQL Server", "tedious": "SQL Server", "socket.io": "WebSocket", "ws": "WebSocket", "passport": "Passport", "jose": "JWT",
    "@upstash/ratelimit": "Rate limiting", "express-rate-limit": "Rate limiting", "helmet": "Helmet",
}
# other ecosystems: a plain substring in the manifest is enough to pick the right reference files
OTHER_HINTS = {"spring-boot": "Spring", "spring-security": "Spring Security", "mybatis": "MyBatis", "laravel/framework": "Laravel", "symfony/": "Symfony",
               "codeigniter": "CodeIgniter", "\"rails\"": "Rails", "gem 'rails'": "Rails", "gem \"rails\"": "Rails", "gin-gonic/gin": "Gin", "labstack/echo": "Echo",
               "gofiber/fiber": "Fiber", "microsoft.aspnetcore": "ASP.NET Core", "microsoft.net.sdk.web": "ASP.NET Core", "system.data.sqlclient": "SQL Server",
               "microsoft.data.sqlclient": "SQL Server", "mssql-jdbc": "SQL Server", "pyodbc": "SQL Server", "pymssql": "SQL Server"}
PY_HINTS = {
    "django": "Django", "flask": "Flask", "fastapi": "FastAPI", "pymongo": "MongoDB", "motor": "MongoDB",
    "sqlalchemy": "SQLAlchemy", "openai": "LLM", "anthropic": "LLM", "langchain": "LLM", "stripe": "Stripe",
    "pyjwt": "JWT", "supabase": "Supabase", "streamlit": "Streamlit", "gradio": "Gradio",
    "mcp": "MCP", "fastmcp": "MCP", "claude-agent-sdk": "LLM agent", "langgraph": "LLM agent", "openai-agents": "LLM agent", "boto3": "Object storage",
    "google-cloud-storage": "Object storage", "azure-storage-blob": "Object storage", "pillow": "File processing", "pdf2image": "File processing",
    "weasyprint": "File processing", "python-multipart": "File upload", "celery": "Celery", "slowapi": "Rate limiting",
}


def run(cmd, cwd=None, timeout=120, env=None):
    if cmd and cmd[0] == "git":
        cmd = GIT + list(cmd[1:])
        env = env or GIT_ENV
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, errors="replace", timeout=timeout, env=env)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        return -2, "", "timeout after %ss" % timeout
    except OSError as e:
        return -1, "", str(e)


def redact(value):
    value = value.strip()
    head = value[:4] if len(value) >= 12 else value[:2]
    return "%s…[redacted, %d chars]" % (head, len(value))


def fingerprint(value):
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


# Anything that is echoed into scan.json goes through scrub(). The rules below are deliberately broader than the
# detection rules: hiding a harmless string costs nothing, printing a password breaks the scanner's one promise.
_SCRUB_NAME = r"(?<![\w.$-])[\w.$-]{0,80}(?:pass(?:word|wd)?|pwd|\bpw|secret|token|key|credential|dsn|salt|auth|session|cookie)[\w.-]{0,80}"
SCRUB_QUOTED = re.compile(r"(?i)(" + _SCRUB_NAME + r")([\"'\])]{0,3}\s{0,20}(?:===?|!==?|[:=,]|\|\||\?\?)\s{0,20})([\"'`])([^\"'`\n]{4,})\3")
SCRUB_REVERSED = re.compile(r"(?i)([\"'`])([^\"'`\n]{4,})\1(\s*(?:===?|!==?)\s*[\w.$\[\]\"']*(?:pass(?:word|wd)?|pwd|\bpw|secret|token|key)\b)")
SCRUB_UNQUOTED = re.compile(r"(?i)(" + _SCRUB_NAME + r")(\s{0,20}[:=]\s{0,20})([^\s\"'`#;,]{4,})")
SCRUB_ENV_SPACE = re.compile(r"(?i)^(\s*(?:ENV|ARG)\s+\w*(?:PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL)\w*\s+)([^\s=]{4,})")
SCRUB_CODE_VALUE = re.compile(r"(?i)^(?:req|request|process|os|env|config|settings|import|this|self|await|new|true|false|null|none|undefined|"
                              r"function|async|return|typeof|\d+$)\b|^[${<\[]|\(|^[a-z_][\w]*\.[a-z_]\w*(?:\.\w+)*$")
SCRUB_KR_NOTE = re.compile(r"((?:비밀\s?번호|비번|패스워드|암호)\s*(?:는|은)?\s*[:=：]\s*)(\S{3,})")
SCRUB_URL_CRED = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@'\"`]+:)([^\s@/'\"`]+)(@)")
SCRUB_CLI = re.compile(r"((?:\bsqlcmd\b[^\n]*?\s-P\s*|\bmysql(?:dump|admin)?\b[^\n]*?\s-p|\bsshpass\s+-p\s*|\s--password(?:=|\s+)|\bcurl\b[^\n]*?\s(?:-u|--user)\s+[^\s:]+:)[\"']?)([^\s\"']{3,})")
SCRUB_CONN = re.compile(r"(?i)(\b(?:password|pwd)\s*=\s*)([^;\"'`\s&]{3,})")
SCRUB_HEADER = re.compile(r"(?i)((?:Bearer|Basic|KakaoAK|Token)\s+)([A-Za-z0-9._~+/=\-]{16,})")


def _scrub_unquoted(m):
    val = m.group(3)
    if SCRUB_CODE_VALUE.search(val) or PLACEHOLDER.match(val) or "redacted" in val or "…[" in val:
        return m.group(0)        # code, a placeholder, or a value an earlier rule has already hidden
    return m.group(1) + m.group(2) + redact(val)


_PWISH = re.compile(r"(?i)pass(?:word|wd)?|pwd|(?<![a-z])pw(?![a-z])|secret|token|api_?key|credential|비밀\s?번호|비번|암호")
_QUOTE_SPLIT = re.compile(r"([\"'`])")
_LITERAL = re.compile(r"([\"'`])([^\"'`\n]*)\1")     # every literal, short ones too: skipping one would pair the wrong quotes
_CODE_GAP = re.compile(r"^[)\]},;:+.>]|[=(\[,:+.{<]$")
_LITERAL_KEEP = re.compile(
    r"(?i)^(?:[a-z_$][a-z_$.-]*|/[\w/:.*\[\]{}-]*|\.{1,2}/[\w/.-]*|<[^>]*>?.*|#[\w-]+|\.[a-z][\w-]*|[a-z]+/[a-z0-9.+-]+|"
    r"sha-?\d+|hs\d+|rs\d+|es\d+|ps\d+|base64(?:url)?|utf-?8|aes-\d+-\w+|md5|sha1|binary|ascii|latin1|argon2\w*|pbkdf2|"
    r"(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)|[^\"'`]*\b(?:select|insert|update|delete|from|where|values)\b[^\"'`]*\s[^\"'`]*)$")


def _scrub_literals(line):
    """On a line that mentions a password, token or key, every other string literal may be the value: hide it.
    Kept: identifiers and key names, paths, HTML, SQL text, algorithm names. Hiding a harmless string costs nothing."""
    if not _PWISH.search(line):
        return line

    def one(m):
        val = m.group(2)
        if len(val.strip()) < 4 or "redacted" in val or _LITERAL_KEEP.match(val):
            return m.group(0)
        return m.group(1) + redact(val) + m.group(1)
    line = _LITERAL.sub(one, line)
    # Quotes inside quotes ("... pw=md5('value')") do not pair up: look at every stretch between two quote marks as well.
    parts = _QUOTE_SPLIT.split(line)
    for i in range(2, len(parts) - 1, 2):
        seg = parts[i].strip()
        if len(seg) < 4 or "redacted" in seg or not re.search(r"[^\W_]", seg) or _LITERAL_KEEP.match(seg):
            continue
        if _CODE_GAP.search(seg) or (re.search(r"\s", seg) and re.search(r"[(){}\[\]=;$<>,:]", seg)):
            continue          # code between two literals, not a value
        parts[i] = parts[i].replace(seg, redact(seg))
    return "".join(parts)


def scrub(line):
    """Remove secret values from a source line before it is echoed anywhere."""
    line = line[:2000]     # an excerpt is 200 characters: nothing past this can reach the output
    for _, _, rx, _, g in COMPILED_SECRETS:
        line = rx.sub(lambda m: m.group(0).replace(m.group(g), redact(m.group(g))) if m.group(g) and "redacted" not in m.group(g) else m.group(0), line)
    line = GENERIC_ASSIGN.sub(lambda m: m.group(0) if "redacted" in m.group(2) else m.group(0).replace(m.group(2), redact(m.group(2))), line)
    line = re.sub(r"(jwt\.(?:sign|verify|encode|decode)\s*\([^\n]*?,\s*)([\"'])([^\"'\n]{4,})\2", lambda m: m.group(1) + m.group(2) + redact(m.group(3)) + m.group(2), line)
    line = SCRUB_QUOTED.sub(lambda m: m.group(1) + m.group(2) + m.group(3) + (m.group(4) if "redacted" in m.group(4) else redact(m.group(4))) + m.group(3), line)
    line = SCRUB_REVERSED.sub(lambda m: m.group(0) if "redacted" in m.group(2) else m.group(1) + redact(m.group(2)) + m.group(1) + m.group(3), line)
    line = SCRUB_UNQUOTED.sub(_scrub_unquoted, line)
    line = SCRUB_ENV_SPACE.sub(lambda m: m.group(0) if "redacted" in m.group(2) else m.group(1) + redact(m.group(2)), line)
    line = SCRUB_KR_NOTE.sub(lambda m: m.group(0) if "redacted" in m.group(2) or "…[" in m.group(2) else m.group(1) + redact(m.group(2)), line)
    line = SCRUB_URL_CRED.sub(lambda m: m.group(1) + (m.group(2) if "redacted" in m.group(2) else redact(m.group(2))) + m.group(3), line)
    line = SCRUB_CLI.sub(lambda m: m.group(1) + (m.group(2) if "redacted" in m.group(2) else redact(m.group(2))), line)
    line = SCRUB_CONN.sub(lambda m: m.group(1) + (m.group(2) if "redacted" in m.group(2) else redact(m.group(2))), line)
    line = SCRUB_HEADER.sub(lambda m: m.group(1) + (m.group(2) if "redacted" in m.group(2) else redact(m.group(2))), line)
    line = _scrub_literals(line)
    return scrub_pii(line).strip()[:200]


def hide_known_secrets(text, values):
    """Last line of defence: every secret value the scan found is replaced wherever it still appears in the output."""
    for v in sorted({v for v in values if len(v) >= 6}, key=len, reverse=True):
        for form in (v, json.dumps(v, ensure_ascii=False)[1:-1]):
            if form in text:
                text = text.replace(form, redact(v))
    return text


EMAIL_ECHO_OK = re.compile(r"(?i)@(?:[\w-]+\.)*(?:example\.(?:com|org|net)|localhost|invalid|test|users\.noreply\.github\.com)$|\.(?:png|jpe?g|gif|webp|svg|js|ts|css)$")


def scrub_pii(line):
    """Remove every kind of personal data the scanner knows about. Applied to anything echoed into scan.json."""
    line = RRN.sub("[RRN redacted]", line)
    line = RRN_BARE.sub("[RRN redacted]", line)
    line = CARD.sub("[card redacted]", line)
    line = CARD_BARE.sub(lambda m: "[number redacted]" if luhn_ok(m.group(0)) else m.group(0), line)
    line = DRIVER_LICENCE.sub("[licence redacted]", line)
    line = KR_MOBILE.sub("[phone redacted]", line)
    line = KR_LANDLINE.sub("[phone redacted]", line)
    line = BANK_ACCT.sub("[account redacted]", line)
    # stricter than counting: only addresses on reserved example domains are echoed
    line = EMAIL.sub(lambda m: m.group(0) if EMAIL_ECHO_OK.search(m.group(0)) else "[email redacted]", line)
    line = KR_ADDRESS.sub("[address redacted]", line)
    line = CI_DI.sub("[CI/DI redacted]", line)
    if PASSPORT_KW.search(line):
        line = PASSPORT.sub("[passport redacted]", line)
    # A short string literal made only of Hangul is very often a person's name: keep only its shape.
    line = re.sub(r"([\"'`])([가-힣]{2,4})\1", lambda m: m.group(1) + "가" * len(m.group(2)) + m.group(1), line)
    return line


def jwt_role(token):
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        data = loads(base64.urlsafe_b64decode(payload))
        return str(data.get("role") or "")
    except Exception:
        return ""


def looks_like_example(val, line):
    """A value is treated as an example when the value itself says so, or the NAME it is assigned to does
    (FAKE_KEY = …). Another word on the same line (tracesSampleRate, a comment about mocks) says nothing about it."""
    if EXAMPLE_HINT.search(val):
        return True
    pos = line.find(val)
    before = line[max(0, pos - 80):pos] if pos > 0 else ""
    m = re.search(r"([A-Za-z_$][\w$.-]{0,60})[\"'\]\s]{0,4}(?:[:=]|=>|\()\s{0,4}[\"'`]?(?:Bearer\s+)?$", before)
    return bool(m and EXAMPLE_NAME.search(m.group(1)))


def line_windows(line, size=4000, overlap=400, cap=3_000_000):
    """A long line in pieces, so that a key far into a one-line JSON or minified file is still seen."""
    if len(line) <= size + overlap:
        yield line
        return
    for i in range(0, min(len(line), cap), size):
        yield line[i:i + size + overlap]


def find_secrets(line, config=False):
    """Yield (id, label, severity, value) for one line. config=True also checks unquoted KEY=value."""
    if len(line) < 400 and len(line.strip()) < 7:
        return                 # the shortest rule needs 7 characters; a file of empty lines should cost nothing
    seen = set()
    for sid, label, rx, sev, g in COMPILED_SECRETS:
        for m in rx.finditer(line):
            val = m.group(g) or m.group(0)
            if sid in ("db-url-password", "basic-auth-url"):
                if PLACEHOLDER.match(val) or val.startswith(("$", "{", "<", "%")):
                    continue
                if sid == "basic-auth-url" and re.match(r"(?:postgres|mysql|mongodb|redis)", m.group(0)):
                    continue
                host = m.group(2) if sid == "db-url-password" else ""
                if host in LOCAL_HOSTS:
                    sev2, label2 = "low", label + " (local/dev host)"
                    yield sid, label2, sev2, val
                    seen.add(val)
                    continue
            if sid == "db-connect-password":
                val = m.group(1) or m.group(2) or m.group(3) or ""
                if not val or re.match(r"^(?:localhost|127\.0\.0\.1|utf8\w*|root|mysql:|pgsql:|sqlsrv:)", val):
                    continue
            if sid in ("jdbc-password", "conn-string-password", "cli-password", "korean-credential-note", "auth-header", "db-connect-password"):
                if PLACEHOLDER.match(val) or val.startswith(("$", "{", "<", "%", "*", "#", "@", "[")) or len(set(val)) < 4 \
                        or re.search(r"(?i)^(?:process\.|os\.|env\.|config\.|settings\.|req\.|request\.|token|password|secret)\b|\$\{|\{\{|%s", val):
                    continue
                if sid == "korean-credential-note" and not re.search(r"\d|[!@#$%^&*]", val):
                    continue  # "비밀번호: 필수입력" style labels are not credentials
            if sid == "jwt":
                role = jwt_role(val)
                if role == "service_role":
                    yield "supabase-service-role", "Supabase service_role key (bypasses all row-level security)", "critical", val
                    seen.add(val)
                    continue
                if role == "anon":
                    continue  # the Supabase anon key is designed to be public
            if val in seen:
                continue
            seen.add(val)
            yield sid, label, sev, val
    for m in GENERIC_ASSIGN.finditer(line):
        val = m.group(2)
        if val in seen or PLACEHOLDER.match(val) or len(set(val)) < 5:
            continue
        if re.search(r"(?i)^(?:process\.|os\.|env\.|config\.|settings\.|import\.meta)|[(){}\s]", val):
            continue
        seen.add(val)
        yield "hardcoded-credential", "Hard-coded value assigned to '%s'" % m.group(1), "medium", val
    if config:
        for m in CONFIG_ASSIGN.finditer(line):
            val = m.group(2)
            if val in seen or PLACEHOLDER.match(val) or len(set(val)) < 5 or val.startswith(("$", "{", "<", "%", "!")):
                continue
            if re.match(r"(?i)^(?:true|false|null|none|yes|no|on|off|required|optional|\d+[smhd]?)$|^https?://[^:@]+$|^[\w.-]+\.(?:json|ya?ml|pem|key|txt)$", val):
                continue
            seen.add(val)
            yield "config-credential", "Unquoted credential in config key '%s'" % m.group(1), "medium", val


def sql_is_dump(path, f):
    """A .sql file is a 'database dump' only when it carries rows. Schema migrations are code, not data."""
    if re.search(r"(?i)dump|backup|export|(?:^|[_.-])data(?:[_.-]|$)", os.path.basename(f)):
        return True
    head = read_text_head(path, 400_000) or ""
    return bool(re.search(r"(?im)^[ \t]*INSERT\s+INTO\b|^COPY\s+\S+.*FROM\s+stdin|^-- (?:MySQL|MariaDB|PostgreSQL database) dump|\bmysqldump\b|\bpg_dump\b", head))


def ignored_file_matters(f):
    """Git-ignored files worth a look: they never reach git, but they sit in the folder that Docker builds,
    folder uploads (FTP, rsync, zip hand-overs) and AI tools read."""
    base = os.path.basename(f)
    ext = os.path.splitext(f)[1].lower()
    if base.startswith(".env") or CRED_NAME.search(base) or any(rx.search(f) for rx, label, _ in SENSITIVE_NAME if not label.startswith("Log file")):
        return True
    if ext in {".csv", ".tsv", ".xlsx", ".xlsm", ".xls", ".sql", ".dump", ".bak", ".zip", ".hwp", ".hwpx", ".docx", ".vcf", ".har",
               ".ndjson", ".jsonl"} | SQLITE_EXT:
        return True
    if PUBLIC_PATH.search(f) and (ext in DATA_EXT or ext in OFFICE_ZIP_EXT or ext in OPAQUE_DATA_EXT or ext in ARCHIVE_EXT):
        return True
    return bool(PII_NAME.search(base)) and ext in DATA_EXT


def list_files(target, is_git, mode):
    """Returns (files to scan, tracked set, ignored files that still matter)."""
    files, tracked, ignored = [], set(), []
    if is_git:
        rc, out, _ = run(["git", "-C", target, "ls-files", "-z"])
        tracked = {f for f in out.split("\0") if f}
        rc, out2, _ = run(["git", "-C", target, "ls-files", "-z", "-o", "--exclude-standard"])
        untracked = {f for f in out2.split("\0") if f}
        if mode == "changed":
            changed = set(untracked)
            for args in (["diff", "--name-only", "-z", "HEAD"], ["diff", "--name-only", "-z", "@{upstream}...HEAD"]):
                rc, o, _ = run(["git", "-C", target] + args)
                if rc == 0:
                    changed |= {f for f in o.split("\0") if f}
            files = sorted(f for f in changed if os.path.isfile(os.path.join(target, f)))
        else:
            files = sorted(tracked | untracked)
            rc, out3, _ = run(["git", "-C", target, "ls-files", "-z", "-o", "-i", "--exclude-standard"], timeout=90)
            if rc == 0:
                for f in out3.split("\0"):
                    if f and not any(p in SKIP_DIRS for p in f.split("/")[:-1]) and ignored_file_matters(f):
                        ignored.append(f)
                ignored = sorted(ignored)[:1500]
    else:
        for root, dirs, names in os.walk(target):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for n in names:
                files.append(os.path.relpath(os.path.join(root, n), target).replace(os.sep, "/"))
        files.sort()
    keep = []
    for f in files:
        parts = f.split("/")
        if any(p in SKIP_DIRS for p in parts[:-1]):
            continue
        keep.append(f)
    return keep, tracked, ignored


def read_text(path, limit):
    try:
        if os.path.islink(path) or os.path.getsize(path) > limit:
            return None
        with open(path, "rb") as fh:
            raw = fh.read()
        return decode_bytes(raw)
    except OSError:
        return None


def read_text_head(path, limit):
    """First `limit` bytes of a large data file, cut at a line end. Used so a huge dump is never silently skipped."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit)
        cut = raw.rfind(b"\n") if len(raw) >= limit else -1     # only a file that was cut short loses its broken last line
        return decode_bytes(raw[:cut] if cut > 0 else raw)
    except OSError:
        return None


def detect_stack(target, files):
    langs, frameworks, manifests = {}, set(), []
    ext_lang = {".js": "JavaScript", ".jsx": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript", ".py": "Python",
                ".php": "PHP", ".java": "Java", ".kt": "Kotlin", ".go": "Go", ".rb": "Ruby", ".cs": "C#", ".rs": "Rust",
                ".swift": "Swift", ".dart": "Dart", ".vue": "Vue", ".svelte": "Svelte", ".sql": "SQL", ".tf": "Terraform",
                ".asp": "Classic ASP", ".asa": "Classic ASP", ".aspx": "ASP.NET WebForms", ".ascx": "ASP.NET WebForms", ".ashx": "ASP.NET WebForms",
                ".asmx": "ASP.NET WebForms", ".master": "ASP.NET WebForms", ".vb": "VB.NET", ".jsp": "JSP", ".jspx": "JSP", ".cshtml": "C#",
                ".razor": "C#", ".scala": "Scala", ".sh": "Shell", ".ps1": "PowerShell", ".mjs": "JavaScript", ".cjs": "JavaScript"}
    by_base = {"Caddyfile": "Caddy", "vercel.json": "Vercel", "netlify.toml": "Netlify", "serverless.yml": "Serverless", "serverless.yaml": "Serverless",
               "samconfig.toml": "Serverless", "wrangler.toml": "Cloudflare Workers", "wrangler.jsonc": "Cloudflare Workers", "wrangler.json": "Cloudflare Workers",
               "fly.toml": "Fly.io", "render.yaml": "Render", ".gitlab-ci.yml": "GitLab CI", "Jenkinsfile": "Jenkins", "bitbucket-pipelines.yml": "Bitbucket Pipelines",
               "azure-pipelines.yml": "Azure Pipelines", "web.config": "IIS", "Web.config": "IIS", ".htaccess": "Apache", "nginx.conf": "nginx"}
    for f in files:
        base = os.path.basename(f)
        ext = os.path.splitext(f)[1].lower()
        if ext in ext_lang:
            langs[ext_lang[ext]] = langs.get(ext_lang[ext], 0) + 1
        if base in ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "composer.json", "pom.xml",
                    "build.gradle", "build.gradle.kts", "go.mod", "Gemfile", "Cargo.toml", "pubspec.yaml", "packages.config") \
                or re.match(r"requirements[\w.-]*\.(?:txt|in)$", base) or ext in (".csproj", ".vbproj"):
            if not any(p in SKIP_DIRS for p in f.split("/")):
                manifests.append(f)
        if base.startswith("Dockerfile") or base.startswith(("docker-compose", "compose.")) or base.endswith(".dockerfile"):
            frameworks.add("Docker")
        if base in by_base:
            frameworks.add(by_base[base])
        if f.startswith(".github/workflows/"):
            frameworks.add("GitHub Actions")
        if ext in (".tf", ".tfvars"):
            frameworks.add("Terraform")
        if f.startswith("supabase/") or "/supabase/" in f:
            frameworks.add("Supabase")
        if f.startswith("supabase/functions/") or f.startswith("functions/") and ext in JS:
            frameworks.add("Serverless")
        if base in ("firestore.rules", "storage.rules", "database.rules.json", "firebase.json"):
            frameworks.add("Firebase")
        if base in (".mcp.json", "CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules", "GEMINI.md", "copilot-instructions.md") \
                or f.startswith((".claude/", ".cursor/", ".codex/", ".gemini/")) or base == "SKILL.md":
            frameworks.add("AI agent config")
        if re.search(r"(?i)(^|/)(k8s|kubernetes|helm|charts|manifests)/", f) and ext in (".yml", ".yaml"):
            frameworks.add("Kubernetes")
        if ext == ".xml" and re.search(r"(?i)mapper|mybatis|sqlmap", f):
            frameworks.add("MyBatis")
    for m in manifests:
        text = read_text(os.path.join(target, m), MAX_CODE_BYTES) or ""
        if os.path.basename(m) == "package.json":
            try:
                pj = as_dict(loads(text))
                deps = dict(as_dict(pj.get("dependencies")), **as_dict(pj.get("devDependencies")))
                for k, v in FRAMEWORK_HINTS.items():
                    if k in deps:
                        frameworks.add(v)
            except (ValueError, TypeError):
                pass
        else:
            low = text.lower()
            for k, v in PY_HINTS.items():
                if re.search(r"(?m)^[ \t]*[\"']?%s\b" % re.escape(k), low) or ('"%s' % k) in low:
                    frameworks.add(v)
            for k, v in OTHER_HINTS.items():
                if k in low:
                    frameworks.add(v)
    return langs, sorted(frameworks), manifests


def references_for(frameworks, langs, files=(), leads=None, infra=None, pii=None):
    """Which reference files the reviewer must load. Decided after the scan, so that what was FOUND counts, not only what was declared."""
    leads = leads or {}
    lead_ids = set(leads)
    infra_rules = {i["rule"] for i in (infra or [])}
    refs = ["verification.md", "report-template.md", "secrets-and-env.md", "injection-and-web.md", "dependencies-and-supply-chain.md", "personal-data.md"]
    fw = set(frameworks)
    if fw & {"Supabase", "Firebase", "Convex"} or "table-without-rls" in infra_rules:
        refs.append("database-security.md")
    if fw & {"MongoDB"}:
        refs.append("mongodb-nosql.md")
    backend_langs = {"PHP", "Python", "Java", "Kotlin", "Go", "Ruby", "C#", "Classic ASP", "ASP.NET WebForms", "VB.NET", "JSP", "Scala"}
    web_backend = bool(fw & {"Next.js", "Express", "NestJS", "Fastify", "JWT", "NextAuth", "React", "Vue", "Nuxt", "Svelte", "Supabase", "Hono", "Koa",
                             "Firebase", "Convex", "Django", "Flask", "FastAPI", "Serverless", "Cloudflare Workers"}) or bool(set(langs) & backend_langs)
    if web_backend:
        refs += ["authentication.md", "account-flows-and-business-logic.md", "data-access.md", "rate-limiting.md", "deployment.md",
                 "safety-measures-checklist.md", "owner-console-checklist.md"]
    if fw & {"Next.js", "React", "Vue", "Nuxt", "Svelte", "Electron", "Expo", "React Native"} or "JavaScript" in langs or "TypeScript" in langs:
        refs.append("frontend-privacy-and-caching.md")
    if set(langs) & {"PHP", "Java", "Kotlin", "Go", "Ruby", "C#", "Scala"}:
        refs.append("other-backends.md")
    if set(langs) & {"Classic ASP", "ASP.NET WebForms", "VB.NET", "JSP"} or fw & {"MyBatis", "IIS", "SQL Server"} \
            or lead_ids & {"asp-danger", "jsp-danger", "mybatis-dollar", "sql-dynamic"} or "webconfig-risk" in infra_rules:
        refs.append("legacy-stacks.md")
    if fw & {"Django", "Flask", "FastAPI", "Streamlit", "Gradio"} or "Python" in langs:
        refs.append("python-backends.md")
    if fw & {"Stripe", "TossPayments", "PortOne"} or any(re.search(r"(?i)checkout|payment|billing|(^|/)pay(/|\.)|결제", f) for f in files):
        refs.append("payments.md")
    if fw & {"Expo", "React Native"} or "Swift" in langs or "Dart" in langs or any(os.path.basename(f) in ("AndroidManifest.xml", "Info.plist") for f in files):
        refs.append("mobile.md")
    if fw & {"LLM", "AI agent config", "MCP", "LLM agent"} or lead_ids & {"llm-call", "pii-to-llm", "llm-browser-key", "ai-instruction"}:
        refs.append("ai-integration.md")
    if fw & {"MCP", "LLM agent", "AI agent config"} or lead_ids & {"mcp-tool", "agent-config-risk", "mcp-server-unpinned", "mcp-server-remote"}:
        refs.append("mcp-and-agents.md")
    if fw & {"File upload", "Object storage", "File processing"} or any("upload" in i for i in lead_ids) \
            or lead_ids & {"storage-public", "file-processing", "path-traversal", "tainted-path"}:
        refs.append("files-uploads-and-storage.md")
    if fw & {"Docker", "GitHub Actions", "Terraform", "AI agent config", "Caddy", "Vercel", "Netlify", "Serverless", "Cloudflare Workers", "Kubernetes",
             "GitLab CI", "Jenkins", "Bitbucket Pipelines", "Azure Pipelines", "IIS", "Apache", "nginx", "Fly.io", "Render"} or infra_rules:
        refs.append("infrastructure-and-ci.md")
    if pii and "safety-measures-checklist.md" not in refs:
        refs.append("safety-measures-checklist.md")
    out = []
    for r in refs:
        if r not in out:
            out.append(r)
    return out


def _env_seconds(name, default):
    try:
        return max(1, int(os.environ.get(name, "") or default))
    except ValueError:
        return default


FILE_SECONDS = _env_seconds("SECURITY_SCAN_FILE_SECONDS", 20)     # one file may not hold up the scan longer than this
SKIP_SLOW_FILES, SKIP_SLOW_PHASES = set(), set()   # filled by the supervisor after a run that got stuck
PROGRESS = {"path": None}


def beat(kind=None, what=None, limit=0):
    """Tell the supervising process what the scan is working on, so that it can stop a run that got stuck on one input.

    Python releases nothing while a pattern is being matched: before 3.11, and on Windows, no timer inside this process
    can interrupt it. The supervisor (see supervise) watches this note from outside instead."""
    if PROGRESS["path"]:
        try:
            with open(PROGRESS["path"], "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"kind": kind, "what": what, "since": time.time(), "limit": limit}) if kind else "{}")
        except OSError:
            pass


def supervise(argv, fatal_message=None):
    """Run the scan in a child process and watch it. A child that stays on one file (or one phase) past its limit is
    stopped and started again with that file skipped; the skip is reported under coverage_gaps. Returns the exit code."""
    fd, prog = tempfile.mkstemp(prefix="security-scan-progress-")
    os.close(fd)
    skip_files, skip_phases = [], []
    try:
        for attempt in range(12):
            cmd = ([sys.executable, os.path.abspath(__file__)] + list(argv) + ["--worker", "--progress-file=" + prog]
                   + ["--skip-file=" + f for f in skip_files] + ["--skip-phase=" + ph for ph in skip_phases])
            with open(prog, "w"):
                pass
            proc = subprocess.Popen(cmd)
            stuck = None
            try:
                while True:
                    try:
                        proc.wait(timeout=0.5)
                        break
                    except subprocess.TimeoutExpired:
                        pass
                    try:
                        with open(prog, encoding="utf-8") as fh:
                            now = json.loads(fh.read() or "{}")
                    except (OSError, ValueError):
                        continue
                    if isinstance(now, dict) and now.get("kind") and time.time() - float(now.get("since", 0)) > float(now.get("limit", 0)):
                        stuck = now
                        proc.kill()
                        proc.wait()
                        break
            except KeyboardInterrupt:
                proc.kill()
                raise
            if not stuck:
                return proc.returncode
            if stuck["kind"] == "file":
                skip_files.append(str(stuck["what"]))
            elif stuck["kind"] == "phase":
                skip_phases.append(str(stuck["what"]))
            else:
                sys.stderr.write((fatal_message or "The check did not finish in time and was stopped.") + "\n")
                return 1
        sys.stderr.write("The scan was stopped: it got stuck on more than ten inputs in a row. Skipped so far: %s\n" % ", ".join(skip_files + skip_phases)[:600])
        return 3
    finally:
        try:
            os.remove(prog)
        except OSError:
            pass


def _selftest_stall():
    """Used only by the test suite (SECURITY_SCAN_SELFTEST_STALL=<file>): a match that cannot finish and cannot be interrupted."""
    re.match(r"(a+)+$", "a" * 64 + "b")


class FileTimeout(BaseException):     # BaseException: the readers catch Exception around broken files
    pass


class file_budget(object):
    """Stops work on one file after FILE_SECONDS (POSIX main thread, Python 3.11+ in practice; elsewhere the supervisor does it).

    A pattern that behaves badly on one unusual file must cost that file, not the whole scan: the file is listed under
    coverage_gaps.files_skipped_too_slow and the report says so."""

    def __init__(self, seconds=None):
        self.seconds = seconds or FILE_SECONDS
        self.on = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()

    def _fire(self, *_):
        raise FileTimeout()

    def __enter__(self):
        if self.on:
            self.old = signal.signal(signal.SIGALRM, self._fire)
            signal.setitimer(signal.ITIMER_REAL, self.seconds)
        return self

    def __exit__(self, *exc):
        if self.on:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, self.old)
        return False


def scan_tree(target, files, tracked, is_git, ignored=()):
    secrets, ignored_secrets, leads, infra, pii, sensitive = [], [], {}, [], [], []
    gaps = {"code_files_too_large_not_scanned": [], "data_files_partially_scanned": [], "unreadable_data_files": [],
            "symlinks_pointing_outside_repo": [], "office_files_not_extractable": [], "archives_not_inspected": [],
            "text_files_not_decodable": [], "git_lfs_pointers": [], "files_skipped_too_slow": [], "files_failed_to_scan": [], "long_lines_partly_scanned": []}
    present_fp, secret_values = set(), set()
    entry_points, facts = [], {"sql_tables": {}, "rls_tables": set(), "has_rate_limit_lib": False, "has_helmet": False,
                               "signup_route": False, "llm_call_files": 0}
    scanned = 0
    real_target = os.path.realpath(target)
    ignored = set(ignored) - set(files)

    def add_secret(f, n, sid, label, sev, val, line, is_tracked, in_test, is_ignored):
        secret_values.add(val)
        present_fp.add(fingerprint(val))
        item = {"file": f, "line": n, "rule": sid, "what": label, "severity_hint": sev, "preview": redact(val),
                "fingerprint": fingerprint(val), "tracked": is_tracked, "in_test_or_docs": in_test,
                "looks_like_example": looks_like_example(val, line)}
        if is_ignored:
            item["git_ignored"] = True
            if len(ignored_secrets) < 150:
                ignored_secrets.append(item)
        elif len(secrets) < 300:
            secrets.append(item)

    for f in list(files) + sorted(ignored):
        if f in SKIP_SLOW_FILES:
            gaps["files_skipped_too_slow"].append(f)
            continue
        beat("file", f, FILE_SECONDS * 1.5 + 5)
        try:
            with file_budget():
                if os.environ.get("SECURITY_SCAN_SELFTEST_STALL") == f:
                    _selftest_stall()
                is_ignored = f in ignored
                base = os.path.basename(f)
                ext = os.path.splitext(f)[1].lower()
                is_tracked = (f in tracked) if is_git else True
                public = bool(PUBLIC_PATH.search(f))
                in_test = bool(TEST_PATH.search(f))
                full = os.path.join(target, f)
                if os.path.islink(full):
                    dest = os.path.realpath(full)
                    if not (dest == real_target or dest.startswith(real_target + os.sep)):
                        gaps["symlinks_pointing_outside_repo"].append(f)  # never follow: it could point at ~/.ssh or a data folder
                    continue   # a link inside the folder: the file it points at is scanned under its own name
                state = ("ignored by git: not uploaded by git, but still in the folder that Docker builds, folder uploads and AI tools read" if is_ignored
                         else "tracked by git" if (is_git and is_tracked) else ("in project folder" if not is_git else "not ignored: the next 'git add .' will commit it"))
                for rx, label, sev in SENSITIVE_NAME:
                    if rx.search(f):
                        if ext == ".sql" and not sql_is_dump(full, f):
                            break
                        entry = {"file": f, "what": label, "severity": sev, "served_publicly": public, "state": state, "tracked": is_tracked}
                        if is_ignored:
                            entry["git_ignored"] = True
                            if label.startswith("Environment file") and not public:
                                entry["severity"] = "info"  # an ignored .env is how it should be
                        elif is_git and not is_tracked and sev != "critical":
                            entry["severity"] = "high"
                        sensitive.append(entry)
                        break
                else:
                    if CRED_NAME.search(base):
                        sensitive.append({"file": f, "what": "File whose name says it holds passwords or account details", "severity": "high",
                                          "served_publicly": public, "state": state, "tracked": is_tracked, **({"git_ignored": True} if is_ignored else {})})
                is_office = ext in OFFICE_ZIP_EXT
                is_archive = ext in ARCHIVE_EXT
                is_picture = ext in IMAGE_EXT and ext != ".pdf"
                is_data = ext in DATA_EXT or is_office or ext in OPAQUE_DATA_EXT
                if is_picture:
                    pii_named = bool(IMG_PII_NAME.search(base)) or bool(PII_NAME.search(base) and UPLOAD_PATH.search(f))
                elif ext == ".pdf":
                    pii_named = bool(IMG_PII_NAME.search(base) or PII_NAME.search(base)) and not re.search(
                        r"(?i)guide|manual|policy|terms|readme|spec|template|brochure|catalog|약관|방침|안내|매뉴얼|가이드|양식|소개|카탈로그", base)
                else:
                    pii_named = bool(PII_NAME.search(base)) and (is_data or is_archive)

                def unreadable(source, bucket="unreadable_data_files"):
                    gaps[bucket].append(f)
                    if pii_named or public:
                        e = {"file": f, "source": source, "file_name_suggests_personal_data": pii_named, "served_publicly": public,
                             "tracked": is_tracked, "in_test_or_docs": in_test,
                             "note": "Contents not inspected. Treat as personal data until the owner confirms otherwise."}
                        if is_ignored:
                            e["git_ignored"] = True
                        pii.append(e)

                cells, xrows, partial, source, text = [], [], False, "text", None
                sqlite_cols = None
                if is_archive:
                    try:
                        too_big = os.path.getsize(full) > 300_000_000
                    except OSError:
                        continue
                    arc = None if too_big else read_archive(full, ext)
                    if arc is None or (arc["encrypted"] and not arc["members_inspected"]):
                        unreadable("archive that could not be opened (format, password or size)", "archives_not_inspected")
                        continue
                    total = {}
                    first_member = None
                    for mname, mext, mtext in arc.pop("texts"):
                        c, _ = pii_counts(mtext, True, office=mext in OFFICE_ZIP_EXT)
                        if pii_triggered(c, True) and first_member is None:
                            first_member = mname
                        for k, v in c.items():
                            if v:
                                total[k] = total.get(k, 0) + v
                        mconfig = os.path.basename(mname).startswith(".env") or mext in CONFIG_EXT or mext in OFFICE_ZIP_EXT
                        for n, line in enumerate(mtext.split("\n")[:20000], 1):
                            for sid, label, sev, val in (x for w in line_windows(line, cap=400_000) for x in find_secrets(w, config=mconfig)):
                                add_secret("%s!%s" % (f, mname), n, sid, label, sev, val, line, is_tracked, in_test, is_ignored)
                    full_counts = dict.fromkeys(("resident_registration_numbers", "card_numbers_luhn_valid", "driver_licence_numbers", "passport_like_numbers",
                                                 "identity_verification_ci_di", "mobile_numbers_real_looking", "emails_real_looking",
                                                 "bank_account_like_numbers", "korean_addresses", "landline_numbers"), 0)
                    full_counts.update(total)
                    if pii_triggered(full_counts, True) or pii_named or arc["members_with_personal_data_names"] or arc["sensitive_members"]:
                        e = {"file": f, "source": "archive, read in memory (%d of %d members inspected)" % (arc["members_inspected"], arc["members_total"]),
                             "first_member_with_personal_data": first_member, "file_name_suggests_personal_data": pii_named, "served_publicly": public,
                             "tracked": is_tracked, "in_test_or_docs": in_test, "partially_scanned": bool(arc["truncated"] or arc["encrypted"]),
                             "archive": {k: arc[k] for k in ("members_total", "members_inspected", "data_members", "members_with_personal_data_names",
                                                             "sensitive_members", "encrypted", "truncated")}}
                        e.update(total)
                        if is_ignored:
                            e["git_ignored"] = True
                        pii.append(e)
                    if arc["truncated"] or arc["encrypted"]:
                        gaps["archives_not_inspected"].append(f + " (partly)")
                    scanned += 1
                    continue
                if ext in SQLITE_EXT:
                    got = read_sqlite(full)
                    if got is None:
                        unreadable("not readable by the scanner")
                        continue
                    sqlite_cols, text, ntables = got
                    source = "sqlite database, opened read-only (%d tables, first 2000 rows of each)" % ntables
                    partial = True
                elif ext in (".xls", ".doc") and looks_like_text(full):
                    text = read_text_head(full, MAX_DATA_BYTES)
                    text = re.sub(r"</(?:tr|p|div|br)\s*>|<br\s*/?>", "\n", text or "", flags=re.I)
                    text = re.sub(r"</t[dh]\s*>", ",", text, flags=re.I)
                    text = re.sub(r"<[^<>]*>", " ", text)
                    source = "text/HTML table saved with an office extension"
                elif ext in (".xls", ".doc", ".ppt", ".mdb", ".accdb"):
                    text = binary_strings(full)
                    if text is None:
                        unreadable("not readable by the scanner")
                        continue
                    source = "binary office file: readable text fragments only (partial)"
                    partial = True
                    gaps["data_files_partially_scanned"].append({"file": f, "note": "old binary office format: only plain text fragments were checked"})
                elif ext in OPAQUE_DATA_EXT or (pii_named and ext in IMAGE_EXT):
                    # Cannot be read here. Strict rule: list it, so the report says it was not inspected.
                    unreadable("not readable by the scanner")
                    continue
                elif base in SKIP_FILES or base.endswith((".min.js", ".min.css")) or (ext in BINARY_EXT and not is_office):
                    continue
                elif is_office:
                    got = read_office_text(full)
                    if got is None:
                        unreadable("office file could not be extracted", "office_files_not_extractable")
                        continue
                    text, cells, xrows = got
                    source = "office document text"
                else:
                    limit = MAX_DATA_BYTES if is_data else MAX_CODE_BYTES
                    try:
                        size = os.path.getsize(full)
                    except OSError:
                        continue
                    if size > limit:
                        if is_data:
                            text, partial = read_text_head(full, limit), True
                            gaps["data_files_partially_scanned"].append({"file": f, "bytes": size, "scanned_bytes": limit})
                        else:
                            gaps["code_files_too_large_not_scanned"].append(f)
                            continue
                    else:
                        text = read_text(full, limit)
                if text is None:
                    if is_data or pii_named:
                        unreadable("text could not be decoded", "text_files_not_decodable")
                    continue
                if text.startswith("version https://git-lfs.github.com/spec/"):
                    unreadable("stored in Git LFS: only the pointer is in the repository, the real file was not inspected", "git_lfs_pointers")
                    continue
                scanned += 1
                lines = text.split("\n")
                is_config = base.startswith(".env") or base.endswith(".env") or ext in CONFIG_EXT or base in CONFIG_BASENAMES or is_office \
                    or ext in (".md", ".txt", ".rst", ".adoc") or ext in SQLITE_EXT
                binaryish = source.startswith(("binary office", "sqlite"))
                for n, line in enumerate(lines, 1):
                    if len(line) > 3_000_000:
                        gaps["long_lines_partly_scanned"].append({"file": f, "line": n, "characters": len(line), "scanned": 3_000_000})
                    for w in line_windows(line):
                        for sid, label, sev, val in find_secrets(w, config=is_config and not binaryish):
                            add_secret(f, None if (is_office or binaryish) else n, sid, label, sev, val, w, is_tracked, in_test, is_ignored)
                # personal data: counts only, never values
                counts, first = pii_counts(text, is_data, office=is_office or binaryish)
                header, rows, ncols = [], [], None
                if ext in (".csv", ".tsv") or source.startswith("text/HTML table"):
                    header, rows = split_rows(lines)
                    cols, ncols = classify_columns(header), len(header)
                elif ext in (".json", ".jsonl", ".ndjson"):
                    if len(text) <= MAX_DATA_BYTES:
                        header, rows = json_records(text)
                    cols = classify_columns(header or re.findall(r"\"([A-Za-z_가-힣][\w가-힣 ]{0,30})\"\s*:", text[:200000]))
                elif is_office:
                    if xrows:
                        header, rows = [str(c) for c in xrows[0]], xrows[1:]
                    cols = sorted(set(classify_columns(cells[:5000])) | set(classify_columns(header)))
                elif sqlite_cols is not None:
                    cols = classify_columns(sqlite_cols)
                else:
                    cols = []
                triggered = pii_triggered(counts, is_data, f)
                nrows = text.count("\n")
                basis = "identifiers found" if triggered else None
                table_like = len(rows) >= 2 if ext in (".json", ".xml", ".txt", ".ipynb", ".yml", ".yaml") else True
                if not triggered and is_data and len(cols) >= 2 and nrows >= 2 and table_like and set(cols) - {"password", "ip_or_device"}:
                    # a table with name/phone/address-like columns is personal data until shown otherwise; tests/ and samples/ are not excused
                    triggered, basis = True, "personal-data column names"
                if not triggered and pii_named and is_data and ext not in (".json", ".xml", ".txt", ".ipynb", ".dat"):
                    # customers.csv, 하객명단.xlsx, members_dump.sql: personal data by name, unless the table plainly holds none
                    plainly_not_personal = len(header) >= 2 and not cols and name_like_cells(rows) < 3
                    if not plainly_not_personal:
                        triggered, basis = True, "file name only"
                if triggered:
                    entry = {"file": f, "source": source, "first_line": None if (is_office or binaryish) else first, "basis": basis,
                             "personal_data_columns": cols, "column_count": ncols, "approx_rows": nrows if is_data else None,
                             "file_name_suggests_personal_data": pii_named, "served_publicly": public,
                             "tracked": is_tracked, "in_test_or_docs": in_test, "partially_scanned": partial}
                    if is_ignored:
                        entry["git_ignored"] = True
                    entry.update({k: v for k, v in counts.items() if v})
                    if rows:
                        nl = name_like_cells(rows)
                        if nl:
                            entry["korean_name_shaped_cells"] = nl
                        sc = rows_synthetic_check(header, rows, counts)
                        if sc:
                            entry["synthetic_check"] = sc
                    try:
                        with open(full, "rb") as fh:
                            entry["content_id"] = hashlib.sha256(fh.read(50_000_000)).hexdigest()[:16]
                    except OSError:
                        pass
                    pii.append(entry)
                if is_ignored or binaryish:
                    continue  # ignored and binary files are looked at for secrets and personal data only
                def hit(lid, what, pos=None, line_no=None):
                    """Record one lead. Hits in tests/docs are kept but never crowd out hits in live code."""
                    b = leads.setdefault(lid, {"what": what, "count": 0, "hits": []})
                    ln = line_no if line_no is not None else (text.count("\n", 0, pos) + 1 if pos is not None else 1)
                    if any(h["file"] == f and h["line"] == ln for h in b["hits"][-40:]):
                        return
                    b["count"] += 1
                    kept_test = sum(1 for h in b["hits"] if h["in_test_or_docs"])
                    if (in_test and kept_test >= 5) or len(b["hits"]) - kept_test >= 30 and not in_test:
                        return
                    show = (pos is not None or line_no) and ln <= len(lines) and not (is_data or is_office or source != "text")
                    b["hits"].append({"file": f, "line": ln, "code": scrub(lines[ln - 1]) if show else "",
                                      "in_test_or_docs": in_test})

                for m in AI_INSTRUCTION.finditer(text):
                    hit("ai-instruction", "Text that looks like instructions aimed at an AI tool (possible prompt injection)", m.start())
                # code leads
                for lid, label, exts, rx in LEADS:
                    if exts is not None and ext not in exts:
                        continue
                    for m in rx.finditer(text):
                        hit(lid, label, m.start())
                for lid, label, pos in taint_leads(text, ext):
                    hit(lid, label, pos)
                # entry points: the list the reviewer walks through in step 2
                eps = extract_entry_points(f, ext, base, text) if not is_office else []
                if eps:
                    for e in eps:
                        e["in_test_or_docs"] = in_test
                        if "signup" in e["flags"]:
                            facts["signup_route"] = True
                    if len(entry_points) < 800:
                        entry_points.extend(eps[:800 - len(entry_points)])
                    if not in_test and all(e["auth_check_visible"] == "none" for e in eps):
                        hit("routes-without-auth", "File defines routes / handlers / pages and contains no visible login, session, token or signature check", line_no=eps[0]["line"])
                if re.search(r"(?i)express-rate-limit|rate-limiter-flexible|@upstash/ratelimit|slowapi|django-ratelimit|flask[-_]limiter|ThrottlerModule|\bthrottle\w*\s*\(|rateLimit\s*\(|bucket4j|RateLimiter|limit_req\b|rack-attack|AspNetCoreRateLimit", text):
                    facts["has_rate_limit_lib"] = True
                if re.search(r"(?i)\bhelmet\s*\(|Content-Security-Policy|Strict-Transport-Security|X-Frame-Options|django\.middleware\.security|SecurityHeaders|secure_headers", text):
                    facts["has_security_headers"] = True
                if re.search(r"(?i)csurf|csrf_token|CSRFProtect|csrfProtection|@csrf_protect|CsrfViewMiddleware|AntiForgery|X-CSRF|sameSite", text):
                    facts["has_csrf_protection"] = True
                # file-level leads that a single-line pattern cannot express
                if ext in JS and not is_office:
                    is_client = bool(re.search(r"^[ \t]*[\"']use client[\"']", text, re.M)) or (
                        ext in (".jsx", ".tsx", ".vue", ".svelte") and not re.search(r"(^|/)(api|server|functions|backend)(/|$)|\.server\.", f)
                        and not re.search(r"^[ \t]*[\"']use server[\"']", text, re.M))
                    if is_client:
                        m = re.search(r"SERVICE_ROLE|service_role|firebase-admin|SUPABASE_SECRET|sb_secret_|STRIPE_SECRET|sk_live_|TOSS_SECRET|_SECRET_KEY\b|OPENAI_API_KEY|ANTHROPIC_API_KEY|process\.env\.(?!NEXT_PUBLIC_)[A-Z_]*(?:SECRET|PRIVATE|TOKEN|PASSWORD)", text)
                        if m:
                            hit("secret-in-client-code", "Server-only secret referenced in browser-side code", m.start())
                    reads_session = re.search(r"\bcookies\s*\(\s*\)|\bheaders\s*\(\s*\)|\bauth\s*\(\s*\)|getServer(?:Auth)?Session|getSession\b|currentUser|req\.user\b|req\.session|supabase\.auth\.getUser|req\.cookies", text)
                    caches = re.search(r"force-static|export\s+const\s+revalidate\s*=\s*[1-9]|unstable_cache\s*\(|cache\s*:\s*[\"']force-cache|[\"']use cache[\"']|Cache-Control[\"']?\s*[,:]\s*[\"'`][^\"'`\n]*(?:public|s-maxage)|getStaticProps|generateStaticParams|next\s*:\s*\{\s*revalidate", text)
                    if reads_session and caches:
                        hit("cache-personalised", "File reads the visitor's session AND asks for the response to be cached or pre-built (one person's page can be served to the next visitor)", caches.start())
                    if re.search(r"SERVICE_ROLE|service_role|sb_secret_|createAdminClient|supabaseAdmin|admin\.firestore\(\)|getFirestore\(\)", text) and not is_client:
                        m = re.search(r"(?:req|request)\.(?:body|query|params|json\(\)|formData\(\))|searchParams\.get\(|formData\.get\(|params\.\w+", text)
                        if m:
                            hit("admin-client-with-user-input", "Database admin client (bypasses row-level rules) used in a file that also reads request input: the code must do every access check itself", m.start())
                if ext in JS | PY and not is_office:
                    llm = re.search(r"\.messages\.(?:create|stream)\s*\(|chat\.completions\.create\s*\(|\.responses\.create\s*\(|\b(?:generateText|streamText|generateObject)\s*\(|generateContent\s*\(|ChatOpenAI\s*\(|ChatAnthropic\s*\(|api\.anthropic\.com|api\.openai\.com|generativelanguage\.googleapis\.com|api\.groq\.com|api\.mistral\.ai|openrouter\.ai/api|api\.x\.ai|api\.perplexity\.ai|api\.deepseek\.com|bedrock-runtime|api\.cohere\.(?:ai|com)|clovastudio\.(?:apigw\.ntruss|stream\.ntruss)\.com", text)
                    if llm:
                        facts["llm_call_files"] += 1
                        if re.search(r"\b\w+\??\.(?:phone|mobile|tel|email|address|addr|memo|birth\w*|account_?(?:no|number)|accountNo|rrn|jumin|guest\w*)\b|\[[\"'](?:phone|mobile|email|address|memo)[\"']\]", text):
                            hit("pii-to-llm", "File calls an LLM API and also reads phone / e-mail / address / memo fields: check whether customer data goes into the prompt (a transfer abroad)", llm.start())
                if base in (".mcp.json", "mcp.json", "claude_desktop_config.json", "mcp_config.json") or (base == "settings.json" and "mcpServers" in text):
                    try:
                        servers = as_dict(as_dict(loads(text)).get("mcpServers"))
                    except ValueError:
                        servers = {}
                    for sname, cfg in (servers.items() if isinstance(servers, dict) else []):
                        if not isinstance(cfg, dict):
                            continue
                        pos = text.find('"%s"' % sname)
                        cmd = str(cfg.get("command", ""))
                        args = [str(x) for x in (cfg.get("args") if isinstance(cfg.get("args"), list) else []) if isinstance(x, (str, int, float))]
                        if os.path.basename(cmd) in ("npx", "bunx", "uvx", "pnpm", "yarn", "pipx", "deno") or (cmd in ("uv", "npm") and args[:1] in (["run"], ["exec"], ["tool"])):
                            pkgs_ = [x for x in args if not x.startswith("-") and x not in ("dlx", "run", "exec", "tool")]
                            pkg = pkgs_[0] if pkgs_ else ""
                            if pkg and (pkg.endswith("@latest") or not re.search(r".@v?\d|==\d|#[0-9a-f]{7,}", pkg)) and not pkg.startswith((".", "/")):
                                hit("mcp-server-unpinned", "MCP server is downloaded and run from a package with no pinned version: whoever publishes the next version runs code on every developer's machine",
                                    pos if pos >= 0 else None)
                        url = str(cfg.get("url", ""))
                        if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.0\.0\.1|\[::1\])", url):
                            hit("mcp-server-remote", "MCP server reached over plain http://: tool calls and their data travel unencrypted", pos if pos >= 0 else None)
                        elif url.startswith("https://"):
                            hit("mcp-server-remote", "Remote MCP server: every tool argument the assistant sends goes to that service (check what data may reach it)", pos if pos >= 0 else None)
                if ext == ".xml" and "<mapper" in text and re.search(r"\$\{[^}\n]+\}", text):
                    m = re.search(r"\$\{[^}\n]+\}", text)
                    hit("mybatis-dollar", "MyBatis mapper uses ${...}: the value is pasted into the SQL as text (use #{...})", m.start())
                if ext == ".sql":
                    for m in re.finditer(r"(?im)^[ \t]*create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(\w+)\.)?\"?(\w+)\"?\s*\(", text):
                        if (m.group(1) or "public").lower() == "public":
                            facts["sql_tables"].setdefault(m.group(2).lower(), (f, text.count("\n", 0, m.start()) + 1))
                    for m in re.finditer(r"(?i)alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\w+\.)?\"?(\w+)\"?\s+(?:enable|force)\s+row\s+level\s+security", text):
                        facts["rls_tables"].add(m.group(1).lower())
                # search-engine exposure and server-rendered personal pages (patterns that span several lines)
                if not is_office:
                    makes_sitemap = (re.search(r"(?i)(?:^|/)sitemap[\w.-]*\.(?:[jt]sx?|mjs|cjs|py|php|rb|go|xml)$", f)
                                     or re.search(r"(?i)<urlset\b|SitemapStream|next-sitemap|MetadataRoute\.Sitemap|[\"'`]/sitemap[\w-]*\.xml|sitemap\.(?:xml|add|write)|django\.contrib\.sitemaps", text))
                    if makes_sitemap:
                        rec = r"(?:customers?|members?|users?|orders?|guests?|invit\w*|rsvps?|profiles?|patients?|students?|employees?|people|persons?|accounts?)"
                        # a URL path to a personal record (/customers/${id}, /invite/{{ slug }}), else a query on such a collection or model
                        m = (re.search(r"(?i)/" + rec + r"/[^\n]*(?:\$\{|\{\{|<%|<\?=|\+\s*\w|\{[a-z_][\w.]*\})[^\n]*", text)
                             or re.search(r"(?i)collection\(\s*[\"'`]" + rec + r"[\"'`]|\b(?:db|prisma|models?)\." + rec + r"\.\w+\(|\b" + rec + r"\.(?:find\w*|select|all|objects)\b|FROM\s+[\"`]?" + rec + r"\b", text))
                        if m:
                            hit("sitemap-personal-pages", "Sitemap built from personal records (customers, members, orders, invitations...): hands every personal page to search engines", m.start())
                    robots_file = base.lower() == "robots.txt"
                    if robots_file or ext in BACKEND:
                        m = (re.search(r"(?im)^[ \t]*Allow:\s*/\s*$|^[ \t]*Disallow:\s*$", text) if robots_file else
                             re.search(r"(?i)robots\.txt[\s\S]{0,400}?(?:Allow:\s*/(?:\\n|\s|[\"'`])|Disallow:\s*(?:\\n|[\"'`]))|MetadataRoute\.Robots[\s\S]{0,400}?allow\s*:\s*[\"'`]/[\"'`]", text))
                        if m and not re.search(r"(?im)^[ \t]*Disallow:\s*/\s*$|Disallow:\s*/(?:\\n|[\"'`])|disallow\s*:\s*[\"'`]/[\"'`]", text):
                            hit("robots-allow-all", "robots.txt lets every crawler index the whole site (check that no personal or admin page is reachable)", m.start())
                    if ext in JS | PY | PHP:
                        html_out = re.search(r"res\.type\(\s*[\"'](?:html|text/html)[\"']|res\.(?:send|write|end)\s*\(\s*`\s*<(?:!DOCTYPE|html)|res\.render\s*\(|reply\.type\(\s*[\"']text/html|render_template\s*\(|HttpResponse\s*\(\s*f?[\"']<|HTMLResponse|Content-Type[\"']?\s*[:,]\s*[\"']text/html", text, re.I)
                        pii_field = re.search(r"\b\w+\??\.(?:phone|mobile|tel|email|address|addr|memo|birth\w*|account_?(?:no|number)|accountNo|bank\w*)\b|\[[\"'](?:phone|mobile|email|address|memo)[\"']\]", text)
                        if html_out and pii_field:
                            hit("html-page-with-pii", "Server-rendered HTML page in a file that reads phone / e-mail / address fields (must need login, be noindex and not cached)", html_out.start())
                if ext in BACKEND and not is_office and (re.search(r"(?i)webhook|callback|notify|ipn", f) and re.search(r"(?i)\breq(?:uest)?\.(?:body|json|rawBody|get_json|data|form|headers|text)|\$_POST|php://input|@(?:Post|Request)Mapping|\[HttpPost|request\.POST|await\s+req(?:uest)?\.", text) or re.search(r"(?i)[\"'`]/[\w/-]*(?:webhook|payment/notify|ipn)", text)):
                    if not re.search(r"(?i)signature|constructEvent|verify|hmac|timingSafeEqual|compare_digest|x-[\w-]*-sign|webhook_?secret", text):
                        hit("webhook-unverified", "Webhook/callback handler with no visible signature check")
                is_ci = bool(re.search(r"^\.github/workflows/|^\.circleci/|(^|/)(?:\.gitlab-ci\.yml|Jenkinsfile|bitbucket-pipelines\.yml|azure-pipelines\.ya?ml|cloudbuild\.ya?ml|appspec\.yml)$", f))
                is_infra = bool(is_ci or INFRA_FILE.search(f) or (ext in (".yml", ".yaml") and (
                    re.search(r"(k8s|kube|helm|deploy|manifest|compose|infra|ops)", f, re.I) or re.search(r"(?m)^apiVersion:\s*\S+[\s\S]{0,300}?^kind:\s*\w+", text))))
                if is_infra:
                    for lid, label, rx in INFRA_LEADS:
                        if lid.startswith("gha-") and not f.startswith(".github/workflows/"):
                            continue
                        if lid.startswith("docker-") and is_ci:
                            continue
                        if lid == "docker-floating-image" and not base.startswith(("docker-compose", "compose.")):
                            continue
                        if lid == "ci-risky-command" and not (is_ci or ext in (".sh", ".bash") or base in ("Dockerfile", "Makefile", "Procfile")):
                            continue
                        dockerish = base.startswith(("Dockerfile", "docker-compose", "compose.")) or base.endswith(".dockerfile") or ext in (".yml", ".yaml")
                        if (lid.startswith("docker-") or lid in ("db-no-auth", "admin-ui-image", "admin-ui-auth-off")) and not dockerish:
                            continue
                        if lid.startswith("k8s-") and ext not in (".yml", ".yaml"):
                            continue
                        if lid == "nginx-risk" and ext != ".conf":
                            continue
                        if lid == "caddy-risk" and base != "Caddyfile" or lid == "webconfig-risk" and base.lower() != "web.config" \
                                or lid == "apache-risk" and base not in (".htaccess", "httpd.conf", "apache2.conf") \
                                or lid == "hosting-config-risk" and base not in ("vercel.json", "netlify.toml", "firebase.json", "staticwebapp.config.json"):
                            continue
                        for m in rx.finditer(text):
                            ln = text.count("\n", 0, m.start()) + 1
                            if len(infra) < 200 and not any(i["file"] == f and i["line"] == ln and i["rule"] == lid for i in infra[-40:]):
                                infra.append({"file": f, "line": ln, "rule": lid, "what": label, "code": scrub(lines[ln - 1])})
        except FileTimeout:
            gaps["files_skipped_too_slow"].append(f)
            continue
        except Exception as e:   # a reader met input it did not expect: say so, keep scanning
            gaps["files_failed_to_scan"].append({"file": f, "error": type(e).__name__})
            continue

    beat()               # the per-file clock stops here: what follows is not the last file's doing
    # cross-file check: Supabase / Postgres tables created in the public schema with no row-level security switched on
    if facts["sql_tables"] and (facts["rls_tables"] or any(f.startswith("supabase/") or "/supabase/" in f for f in files)):
        for name, (tf, tl) in sorted(facts["sql_tables"].items()):
            if name not in facts["rls_tables"] and len(infra) < 240:
                infra.append({"file": tf, "line": tl, "rule": "table-without-rls", "code": "create table %s" % name,
                              "what": "Table created in the public schema and no 'ENABLE ROW LEVEL SECURITY' for it anywhere in the repository: with Supabase, anyone holding the public anon key can read and write it"})
    leads = {k: v for k, v in leads.items() if v["count"]}
    for v in leads.values():
        v["hits"].sort(key=lambda h: h["in_test_or_docs"])
    ep_summary = {"total": len(entry_points)}
    for e in entry_points:
        key = e["auth_check_visible"] if e["auth_check_visible"] in ("in handler", "elsewhere in file", "none") else "not checked"
        ep_summary[key] = ep_summary.get(key, 0) + 1
    project_facts = {"rate_limit_library_seen": facts["has_rate_limit_lib"], "security_headers_seen": facts.get("has_security_headers", False),
                     "csrf_protection_seen": facts.get("has_csrf_protection", False), "signup_route_seen": facts["signup_route"],
                     "files_calling_llm": facts["llm_call_files"],
                     "note": "false means the scanner saw no such library or setting anywhere; confirm before reporting it as missing"}
    return {"secrets": secrets, "ignored_secrets": ignored_secrets, "leads": leads, "infra": infra, "pii": pii, "sensitive": sensitive,
            "present_fp": present_fp, "secret_values": secret_values, "scanned": scanned, "gaps": gaps,
            "entry_points": entry_points, "entry_point_summary": ep_summary, "project_facts": project_facts}


def run_bytes(cmd, timeout=60, limit=None):
    """Like run() for git, but returns raw bytes (file contents from history)."""
    try:
        p = subprocess.run(GIT + list(cmd[1:]), capture_output=True, timeout=timeout, env=GIT_ENV)
        return p.returncode, (p.stdout[:limit] if limit else p.stdout)
    except (subprocess.TimeoutExpired, OSError):
        return -1, b""


def unpushed_range(target):
    """Revision arguments for 'commits that exist only on this machine', and a plain description."""
    rc, out, _ = run(["git", "-C", target, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}"])
    if rc == 0 and out.strip():
        return ["@{upstream}..HEAD"], "commits not yet pushed to %s" % out.strip()
    rc, out, _ = run(["git", "-C", target, "remote"])
    if rc == 0 and out.strip():
        return ["HEAD", "--not", "--remotes"], "commits on this branch that no remote has yet"
    return ["--all"], "no remote is configured, so the whole history was checked"


def config_like_path(path):
    base = os.path.basename(path)
    ext = os.path.splitext(base)[1].lower()
    return base.startswith(".env") or base.endswith(".env") or ext in CONFIG_EXT or base in CONFIG_BASENAMES


def sensitive_path(path):
    return any(rx.search(path) for rx, _, _ in SENSITIVE_NAME) or bool(CRED_NAME.search(os.path.basename(path)))


def scan_history(target, present_fp, seconds, tracked=(), rev=None, scope="whole history", ignored_fp=()):
    """Secrets, sensitive files and personal data that were committed at any point, even if deleted or untracked later.
    rev limits the walk (changed mode: only commits that have not been pushed yet)."""
    rev = list(rev or ["--all"])
    tracked = set(tracked)
    result = {"status": "ran", "scope": scope, "secrets": [], "deleted_sensitive_files": [], "deleted_data_files": [],
              "personal_data_in_history": [], "commits_seen": 0, "binary_files_inspected": 0, "binary_files_not_inspected": []}
    rc, out, _ = run(["git", "-C", target, "log"] + rev + ["--diff-filter=A", "--raw", "--no-abbrev", "--no-renames", "--format=", "-z"], timeout=90)
    blobs = []
    if rc == 0:
        seen = set()
        parts = out.split("\0")
        i = 0
        while i + 1 < len(parts):
            meta, f = parts[i].strip(), parts[i + 1]
            i += 2
            if not meta.startswith(":"):
                i -= 1
                continue
            sha = (meta.split() + ["", "", "", ""])[3]
            if not f or f in seen or any(p in SKIP_DIRS for p in f.split("/")[:-1]):
                continue
            seen.add(f)
            if f in tracked:
                continue  # still part of the project: the file scan covers it
            base = os.path.basename(f)
            ext = os.path.splitext(f)[1].lower()
            on_disk = os.path.exists(os.path.join(target, f))
            state = ("no longer tracked by git but the file is still in the folder, and every earlier version is downloadable from git history" if on_disk
                     else "deleted from the folder but still downloadable from git history")
            hit = False
            for rx, label, sev in SENSITIVE_NAME:
                if rx.search(f):
                    result["deleted_sensitive_files"].append({"file": f, "what": label, "severity": sev, "still_on_disk": on_disk, "state": state})
                    hit = True
                    break
            if not hit and CRED_NAME.search(base):
                result["deleted_sensitive_files"].append({"file": f, "what": "File whose name says it holds passwords or account details",
                                                          "severity": "high", "still_on_disk": on_disk, "state": state})
                hit = True
            named = bool(PII_NAME.search(base))
            if not hit and (ext in OFFICE_ZIP_EXT or ext in OPAQUE_DATA_EXT or ext in ARCHIVE_EXT or ext in SQLITE_EXT
                            or ext in DATA_EXT - {".json", ".txt", ".xml"} or (named and ext in DATA_EXT)
                            or (ext in IMAGE_EXT and IMG_PII_NAME.search(base))):
                if len(result["deleted_data_files"]) < 200:
                    result["deleted_data_files"].append({"file": f, "file_name_suggests_personal_data": named, "still_on_disk": on_disk,
                                                         "state": state + "; contents may be personal data"})
            if (ext in OFFICE_ZIP_EXT or ext in ARCHIVE_EXT) and re.fullmatch(r"[0-9a-f]{40,64}", sha):
                blobs.append((f, ext, sha))
    deadline = time.time() + seconds
    try:
        # %an (author name) is deliberately not requested: the scan output must not carry people's names.
        proc = subprocess.Popen(GIT + ["-C", target, "log"] + rev + ["-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv",
                                                                       "--format=%x01%h %ad", "--date=short"], stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, text=True, errors="replace", env=GIT_ENV)
    except OSError as e:
        result["status"] = "failed: %s" % e
        return result
    commit, path, skip, seen_fp, n = "", "", False, set(), 0
    is_cfg = is_sens = False
    pii_by_path, buf, buf_bytes = {}, [], 0

    def note_pii(p, counts, is_data, how=None):
        if not pii_triggered(counts, is_data, p):
            return
        e = pii_by_path.setdefault(p, {"file": p, "latest_commit_with_data": commit.split(" ")[0], "date": (commit.split(" ") + [""])[1], "counts": {}})
        if how:
            e["source"] = how
        for k, v in counts.items():
            if v:
                e["counts"][k] = max(e["counts"].get(k, 0), v)

    def flush():
        nonlocal buf, buf_bytes
        if buf and path:
            is_data = os.path.splitext(path)[1].lower() in DATA_EXT
            counts, _ = pii_counts("\n".join(buf), is_data)
            note_pii(path, counts, is_data)
        buf, buf_bytes = [], 0

    def note_secret(p, sid, label, sev, val, line):
        fp = fingerprint(val)
        if fp in seen_fp:
            return
        seen_fp.add(fp)
        if len(result["secrets"]) < 200:
            parts = commit.split(" ", 2)
            result["secrets"].append({"file": p, "rule": sid, "what": label, "severity_hint": sev, "preview": redact(val),
                                      "looks_like_example": looks_like_example(val, line),
                                      "fingerprint": fp, "commit": parts[0] if parts else "", "date": parts[1] if len(parts) > 1 else "",
                                      "still_in_current_files": fp in present_fp, "still_in_ignored_files": fp in ignored_fp,
                                      "file_still_tracked": p in tracked})

    for line in proc.stdout:
        n += 1
        if (n % 500 == 0 or len(line) > 20000) and time.time() > deadline:
            result["status"] = "partial: stopped after %ss, older history not scanned" % seconds
            proc.kill()
            break
        if line.startswith("\x01"):
            flush()
            commit = line[1:].strip()
            result["commits_seen"] += 1
            continue
        if line.startswith("+++ "):
            flush()
            path = line[6:].strip() if line.startswith("+++ b/") else ""
            base = os.path.basename(path)
            skip = (base in SKIP_FILES or os.path.splitext(base)[1].lower() in BINARY_EXT
                    or any(p in SKIP_DIRS for p in path.split("/")[:-1]) or base.endswith(".min.js"))
            is_cfg, is_sens = config_like_path(path), sensitive_path(path)
            continue
        if skip or not line.startswith("+") or line.startswith("+++"):
            continue
        if buf_bytes < 3_000_000:
            # long single-line exports (one-line JSON, minified dumps) are exactly where personal data hides: keep them for counting
            buf.append(line[1:300_001])
            buf_bytes += min(len(line), 300_000)
        for w in line_windows(line[1:], cap=400_000):
            for sid, label, sev, val in find_secrets(w, config=is_cfg or is_sens):
                if sev == "low":
                    continue
                if sid == "hardcoded-credential" and not (is_cfg or is_sens):
                    continue  # too noisy across a whole history of ordinary code; current files are checked for it
                if sev == "medium" and not (is_cfg or is_sens):
                    continue
                note_secret(path, sid, label, sev, val, w)
    flush()
    try:
        proc.wait(timeout=5)
    except Exception:
        proc.kill()
    # commit messages travel with the commits ("fixed, new key is …")
    rc, msgs, _ = run(["git", "-C", target, "log"] + rev + ["--no-show-signature", "--format=%x01%h %ad%n%B", "--date=short", "-n", "5000"], timeout=60)
    if rc == 0:
        for line in msgs[:4_000_000].split("\n"):
            if line.startswith("\x01"):
                commit = line[1:].strip()
                continue
            for w in line_windows(line, cap=40_000):
                for sid, label, sev, val in find_secrets(w, config=True):
                    if sev in ("critical", "high"):
                        note_secret("(commit message)", sid, label, sev, val, w)
    # office documents and archives that were committed and later removed: read them from git's store, in memory
    for f, ext, sha in blobs[:60]:
        if time.time() > deadline + 30:
            result["binary_files_not_inspected"].append(f)
            continue
        rc, size = run(["git", "-C", target, "cat-file", "-s", sha], timeout=20)[:2]
        if rc != 0 or not size.strip().isdigit() or int(size) > MAX_ARCHIVE_BYTES:
            result["binary_files_not_inspected"].append(f)
            continue
        rc, raw = run_bytes(["git", "-C", target, "cat-file", "blob", sha], timeout=60)
        if rc != 0 or not raw:
            result["binary_files_not_inspected"].append(f)
            continue
        texts = []
        if ext in OFFICE_ZIP_EXT:
            got = read_office_text(raw)
            if got:
                texts.append((f, ext, got[0]))
        else:
            arc = read_archive(raw, ext)
            if arc:
                texts = [("%s!%s" % (f, m), me, t) for m, me, t in arc["texts"]]
        if not texts:
            result["binary_files_not_inspected"].append(f)
            continue
        result["binary_files_inspected"] += 1
        total = {}
        for name, mext, t in texts:
            c, _ = pii_counts(t, True, office=mext in OFFICE_ZIP_EXT)
            for k, v in c.items():
                if v:
                    total[k] = total.get(k, 0) + v
            for ln in t.split("\n")[:20000]:
                for sid, label, sev, val in (x for w in line_windows(ln, cap=400_000) for x in find_secrets(w, config=True)):
                    if sev != "low":
                        note_secret(name, sid, label, sev, val, ln[:4000])
        full = dict.fromkeys(("resident_registration_numbers", "card_numbers_luhn_valid", "driver_licence_numbers", "passport_like_numbers",
                              "identity_verification_ci_di", "mobile_numbers_real_looking", "emails_real_looking",
                              "bank_account_like_numbers", "korean_addresses", "landline_numbers"), 0)
        full.update(total)
        note_pii(f, full, True, "removed %s read from git history, in memory" % ("office document" if ext in OFFICE_ZIP_EXT else "archive"))
    result["binary_files_not_inspected"] = result["binary_files_not_inspected"][:60] + [f for f, _, _ in blobs[60:120]]
    for e in list(pii_by_path.values())[:200]:
        e["still_in_current_files"] = e["file"] in tracked if tracked else os.path.exists(os.path.join(target, e["file"]))
        e["still_on_disk"] = os.path.exists(os.path.join(target, e["file"]))
        e["in_test_or_docs"] = bool(TEST_PATH.search(e["file"]))
        result["personal_data_in_history"].append(e)
    return result


def _gitignore_covers(target, path):
    rc, _, _ = run(["git", "-C", target, "check-ignore", "-q", "--no-index", path])
    return rc == 0


def remote_host(url):
    """Only the host of a git remote: the URL itself can carry a user name and a token."""
    m = re.match(r"^[a-z][a-z0-9+.-]*://(?:[^/@\s]*@)?(\[[0-9a-fA-F:]+\]|[^/:@\s]+)", url) or re.match(r"^(?:[^/@\s]*@)?([^/:@\s]+):", url)
    host = m.group(1) if m else "(local path)"
    return re.sub(r"[^\w.\[\]:-]", "", host)[:80] or "(unknown)"


def hygiene_checks(target, files, tracked, is_git, manifests):
    notes = []
    present = set(files)
    if not is_git:
        notes.append({"severity": "info", "what": "Not a git repository: git history and ignore rules could not be checked."})
    else:
        if not os.path.exists(os.path.join(target, ".gitignore")):
            notes.append({"severity": "medium", "what": "No .gitignore file: nothing stops .env files, keys or node_modules from being committed."})
        rc, out, _ = run(["git", "-C", target, "remote", "-v"])
        hosts = sorted({remote_host(l.split()[1]) for l in out.splitlines() if len(l.split()) > 1})
        for l in out.splitlines():
            if re.search(r"https?://[^/\s:@]+:[^/\s@]+@", l):
                notes.append({"severity": "high", "what": "A git remote URL contains an embedded password or token (see 'git remote -v')."})
                break
        if hosts:
            notes.append({"severity": "info", "what": "Git remotes: " + ", ".join(hosts)})
        if os.path.exists(os.path.join(target, ".gitignore")):
            # ask git itself, so negations, nested .gitignore files and odd patterns are judged the way git judges them
            if not _gitignore_covers(target, ".env"):
                notes.append({"severity": "medium", "what": ".gitignore does not cover .env: a real .env file will be committed by the next 'git add .'."})
            if not any(_gitignore_covers(target, p) for p in ("export.csv", "customers.xlsx", "data/export.csv", "backup/dump.sql")):
                notes.append({"severity": "low", "what": ".gitignore does not exclude data exports (*.csv, *.xlsx, data/, backup/): customer exports dropped into the folder get committed."})
        rc, out, _ = run(["git", "-C", target, "ls-files", "-z", "-c", "-i", "--exclude-standard"])
        if rc == 0:
            both = [f for f in out.split("\0") if f and not any(p in SKIP_DIRS for p in f.split("/")[:-1])]
            if both:
                risky = [f for f in both if sensitive_path(f) or os.path.splitext(f)[1].lower() in DATA_EXT | OFFICE_ZIP_EXT | ARCHIVE_EXT]
                notes.append({"severity": "high" if risky else "low", "files": (risky or both)[:15],
                              "what": "%d file(s) are listed in .gitignore but are STILL tracked by git: .gitignore does nothing for a file that was already committed "
                                      "(it needs 'git rm --cached', and what it held is in history)." % len(both)})
        if not (os.path.exists(os.path.join(target, ".git", "hooks", "pre-push")) or os.path.exists(os.path.join(target, ".git", "hooks", "pre-commit"))
                or any(f in present for f in (".pre-commit-config.yaml", ".husky/pre-commit", ".husky/pre-push", "lefthook.yml"))):
            notes.append({"severity": "info", "what": "No pre-commit / pre-push check is installed: nothing stops a key or a customer file from being pushed. "
                                                      "'scan.py --install-hook' adds one."})
    if any(os.path.basename(f).startswith("Dockerfile") or f.endswith(".dockerfile") for f in files):
        dirs_with_df = {os.path.dirname(f) for f in files if os.path.basename(f).startswith("Dockerfile") or f.endswith(".dockerfile")}
        for d in sorted(dirs_with_df):
            if (d + "/.dockerignore" if d else ".dockerignore") not in present and ".dockerignore" not in present:
                notes.append({"severity": "medium", "what": "%s has no .dockerignore: 'COPY . .' puts .env, .git and data files into the image." % ((d or ".") + "/Dockerfile")})
                break
        else:
            di = read_text(os.path.join(target, ".dockerignore"), MAX_CODE_BYTES) or ""
            if di and not re.search(r"(?m)^[ \t]*\**/?\.env", di):
                notes.append({"severity": "medium", "what": ".dockerignore does not list .env: 'COPY . .' copies the real .env file into the image, where anyone who pulls the image can read it."})
            if di and not re.search(r"(?m)^[ \t]*\**/?\.git/?\s*$", di):
                notes.append({"severity": "low", "what": ".dockerignore does not list .git: the whole history (including removed secrets) is copied into the image by 'COPY . .'."})
    for f in files:
        if f.endswith(".ipynb"):
            t = read_text(os.path.join(target, f), MAX_DATA_BYTES) or ""
            if re.search(r"\"outputs\"\s*:\s*\[\s*\{", t):
                notes.append({"severity": "low", "what": "%s is committed with cell outputs: outputs often contain query results, customer rows or keys." % f})
    for m in manifests:
        d = os.path.dirname(m)
        base = os.path.basename(m)
        j = lambda n: (d + "/" + n) if d else n
        if base == "package.json" and not any(j(l) in present for l in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock", "npm-shrinkwrap.json")):
            # a workspace member is locked by the lockfile at the workspace root
            parents, p = [], d
            while p:
                p = os.path.dirname(p)
                parents.append(p)
            if not any(((q + "/" + l) if q else l) in present for q in parents for l in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")):
                notes.append({"severity": "medium", "what": "%s has no lockfile committed: installs can silently pull different (possibly malicious) versions." % m})
        if base.startswith("requirements") and base.endswith((".txt", ".in")):
            text = read_text(os.path.join(target, m), MAX_CODE_BYTES) or ""
            reqs = [l for l in text.splitlines() if l.strip() and not l.strip().startswith(("#", "-"))]
            loose = [l for l in reqs if "==" not in l and "@" not in l]
            if reqs and len(loose) > len(reqs) / 2 and base.endswith(".txt"):
                notes.append({"severity": "low", "what": "%s: %d of %d packages have no pinned version." % (m, len(loose), len(reqs))})
            if re.search(r"(?m)^[ \t]*--extra-index-url\b", text):
                notes.append({"severity": "medium", "what": "%s uses --extra-index-url: pip then takes whichever index has the higher version, so a public package "
                                                            "with the same name as a private one gets installed instead (dependency confusion). Use --index-url with one index." % m})
            if re.search(r"(?m)^[ \t]*--trusted-host\b|^[ \t]*--index-url\s+http://", text):
                notes.append({"severity": "medium", "what": "%s installs packages over an unverified connection (--trusted-host or http:// index)." % m})
            direct = [l for l in reqs if re.search(r"(?:git\+|https?://|file:)", l)]
            unpinned = [l for l in direct if "git+" in l and not re.search(r"@[0-9a-f]{7,40}\b", l)]
            if unpinned:
                notes.append({"severity": "medium", "what": "%s installs %d package(s) straight from a git URL without a pinned commit: whoever controls that branch controls your code." % (m, len(unpinned))})
        if base == "package.json":
            try:
                pj = as_dict(loads(read_text(os.path.join(target, m), MAX_CODE_BYTES) or "{}"))
            except ValueError:
                continue
            scripts = pj.get("scripts") or {}
            if isinstance(scripts, dict):
                for k in ("preinstall", "install", "postinstall", "prepare"):
                    if k in scripts and re.search(r"curl|wget|base64|eval|node\s+-e|\|\s*sh", str(scripts[k])):
                        notes.append({"severity": "high", "what": "%s runs a suspicious '%s' script on install: %s" % (m, k, scrub(str(scripts[k])))})
            floating, remote = [], []
            for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                deps = pj.get(sec) or {}
                if not isinstance(deps, dict):
                    continue
                for name, spec in deps.items():
                    spec = str(spec)
                    if spec in ("*", "latest", "", "x", "next") or spec.startswith(">="):
                        floating.append(name)
                    elif re.match(r"(?:git\+|git:|https?:|github:|[\w.-]+/[\w.-]+(?:#|$))", spec) and not re.search(r"#[0-9a-f]{7,40}$", spec):
                        remote.append(name)
            if floating:
                notes.append({"severity": "medium", "what": "%s: %d package(s) accept ANY future version ('*', 'latest', '>='): %s" % (m, len(floating), ", ".join(sorted(floating)[:8]))})
            if remote:
                notes.append({"severity": "medium", "what": "%s: %d package(s) are installed from a git / URL source without a pinned commit, outside the registry's checks: %s"
                                                            % (m, len(remote), ", ".join(sorted(remote)[:8]))})
    for f in files:
        if os.path.basename(f) == ".npmrc":
            t = read_text(os.path.join(target, f), MAX_CODE_BYTES) or ""
            if re.search(r"(?mi)^[ \t]*strict-ssl\s*=\s*false|^[ \t]*registry\s*=\s*http://", t):
                notes.append({"severity": "medium", "what": "%s turns off TLS checking or uses an http:// registry: packages can be swapped on the way." % f})
    known = set(files)
    for note in notes:
        first = note["what"].split(" ")[0].rstrip(":")
        if "file" not in note and "files" not in note and first in known:
            note["file"] = first
    return notes


def tool_gitleaks(target, is_git):
    exe = shutil.which("gitleaks")
    if not exe:
        return {"status": "not_installed"}
    with tempfile.TemporaryDirectory() as tmp:
        rep = os.path.join(tmp, "g.json")
        cmd = [exe, "detect", "--source", target, "--redact", "--report-format", "json", "--report-path", rep, "--no-banner", "--exit-code", "0"]
        if not is_git:
            cmd.append("--no-git")
        rc, out, err = run(cmd, timeout=300)
        if not os.path.exists(rep):
            return {"status": "failed", "detail": (err or out)[-300:]}
        try:
            data = json.load(open(rep))
        except ValueError:
            return {"status": "failed", "detail": "unreadable report"}
    items = [{"rule": d.get("RuleID"), "file": d.get("File"), "line": d.get("StartLine"), "commit": (d.get("Commit") or "")[:8],
              "date": (d.get("Date") or "")[:10]} for d in data[:200]]
    return {"status": "ran", "count": len(data), "findings": items}


def tool_semgrep(target):
    exe = shutil.which("semgrep")
    if not exe:
        return {"status": "not_installed"}
    cmd = [exe, "scan", "--config", "p/security-audit", "--config", "p/owasp-top-ten", "--json", "--quiet", "--metrics=off",
           "--timeout", "20", "--exclude", ".security-scan", target]
    rc, out, err = run(cmd, timeout=600)
    try:
        data = loads(out)
    except ValueError:
        return {"status": "failed", "detail": (err or out)[-300:]}
    res = data.get("results", [])
    items = [{"rule": r.get("check_id", "").split(".")[-1], "file": os.path.relpath(r.get("path", ""), target) if os.path.isabs(r.get("path", "")) else r.get("path"),
              "line": (r.get("start") or {}).get("line"), "severity": (r.get("extra") or {}).get("severity"),
              "message": ((r.get("extra") or {}).get("message") or "")[:220]} for r in res[:150]]
    return {"status": "ran", "count": len(res), "findings": items}


def tool_osv(target):
    exe = shutil.which("osv-scanner")
    if not exe:
        return {"status": "not_installed"}
    data = None
    for cmd in ([exe, "scan", "source", "--format", "json", "-r", target], [exe, "--format", "json", "-r", target]):
        rc, out, err = run(cmd, timeout=300)
        try:
            data = loads(out)
            break
        except ValueError:
            continue
    if data is None:
        return {"status": "failed", "detail": (err or "")[-300:]}
    items = []
    for res in data.get("results", []):
        src = (res.get("source") or {}).get("path", "")
        for pk in res.get("packages", []):
            p = pk.get("package", {})
            sev = max([float(g.get("max_severity") or 0) for g in pk.get("groups", [])] or [0])
            ids = [v.get("id") for v in pk.get("vulnerabilities", [])][:6]
            fixed = sorted({e.get("fixed") for v in pk.get("vulnerabilities", []) for a in v.get("affected", []) for r in a.get("ranges", [])
                            for e in r.get("events", []) if e.get("fixed")})[-3:]
            items.append({"package": p.get("name"), "version": p.get("version"), "ecosystem": p.get("ecosystem"), "max_cvss": sev,
                          "advisories": ids, "fixed_in": fixed, "manifest": os.path.relpath(src, target) if src else ""})
    items.sort(key=lambda x: -x["max_cvss"])
    return {"status": "ran", "count": len(items), "findings": items[:120]}


DEP_FILES = {"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "package.json", "poetry.lock", "uv.lock",
             "composer.lock", "Pipfile.lock", "pyproject.toml", "Gemfile.lock", "go.mod", "Cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts",
             "gradle.lockfile", "packages.lock.json", "packages.config", "pubspec.lock", "Directory.Packages.props"}
# manifests the scanner recognises but cannot turn into exact versions (reported as a gap, never silently skipped)
DEP_UNPARSED = {"bun.lockb": "binary Bun lockfile (commit the text bun.lock)", "Gemfile": "Gemfile without Gemfile.lock", "Cargo.toml": "Cargo.toml without Cargo.lock",
                "pubspec.yaml": "pubspec.yaml without pubspec.lock", "go.sum": None, "Podfile": "CocoaPods (not supported)", "Podfile.lock": "CocoaPods (not supported)",
                "Package.swift": "Swift packages (not supported)", "Package.resolved": "Swift packages (not supported)", "mix.lock": "Elixir (not supported)",
                "conanfile.txt": "C/C++ Conan (not supported)", "vcpkg.json": "C/C++ vcpkg (not supported)", "setup.py": "setup.py (versions not readable without running it)",
                "environment.yml": "conda environment (not supported)", "Pipfile": "Pipfile without Pipfile.lock"}
# vendored browser libraries copied into the repo: the file name or its banner carries the version
VENDORED_JS = [("jquery", r"jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.slim)?(?:\.min)?\.js$", r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"),
               ("jquery-ui", r"jquery-ui[-.](\d+\.\d+\.\d+)", r"jQuery UI (?:- )?v?(\d+\.\d+\.\d+)"),
               ("bootstrap", r"bootstrap[-.](\d+\.\d+\.\d+)", r"Bootstrap v(\d+\.\d+\.\d+)"),
               ("angular", r"angular[-.](\d+\.\d+\.\d+)", r"AngularJS v(\d+\.\d+\.\d+)"),
               ("lodash", r"lodash[-.](\d+\.\d+\.\d+)", r"lodash (?:\S+ )?(\d+\.\d+\.\d+)|@license\s+Lodash[^\n]*\n[^\n]*?(\d+\.\d+\.\d+)"),
               ("moment", r"moment[-.](\d+\.\d+\.\d+)", r"//! moment\.js\s*\n//! version : (\d+\.\d+\.\d+)"),
               ("handlebars", r"handlebars[-.]v?(\d+\.\d+\.\d+)", r"handlebars v(\d+\.\d+\.\d+)"),
               ("dompurify", r"purify[-.](\d+\.\d+\.\d+)", r"DOMPurify (\d+\.\d+\.\d+)"),
               ("vue", r"vue[-.](\d+\.\d+\.\d+)", r"Vue\.js v(\d+\.\d+\.\d+)"),
               ("ckeditor4", r"$^", r"CKEDITOR\.version\s*=\s*[\"'](\d+\.\d+\.\d+)"),
               ("tinymce", r"$^", r"majorVersion\s*:\s*[\"'](\d+)[\"']\s*,\s*minorVersion\s*:\s*[\"'](\d+\.\d+)")]
# names that are one typo away from these are worth a second look
POPULAR = {"npm": "react react-dom next express lodash axios moment dayjs chalk commander dotenv typescript webpack vite eslint prettier jest mocha "
                  "mongoose mongodb mysql2 pg redis ioredis sequelize prisma jsonwebtoken bcrypt bcryptjs passport cors helmet multer nodemailer socket.io "
                  "vue nuxt svelte tailwindcss uuid zod yup formik redux zustand swr openai stripe firebase supabase puppeteer playwright sharp nodemon "
                  "cross-env body-parser cookie-parser express-session node-fetch request ws electron".split(),
           "PyPI": "requests urllib3 numpy pandas flask django fastapi uvicorn gunicorn sqlalchemy pydantic boto3 botocore pillow pyyaml cryptography "
                   "pyjwt bcrypt celery redis psycopg2 pymongo pymysql beautifulsoup4 selenium scrapy httpx aiohttp jinja2 openai anthropic langchain "
                   "python-dotenv pytest setuptools matplotlib scipy scikit-learn tensorflow torch transformers streamlit gradio openpyxl colorama".split()}


def _edit1(a, b):
    """True when a and b differ by one insertion, deletion, substitution or swap of neighbours."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    if len(a) > len(b):
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def collect_packages(target, files, info=None):
    """Read (ecosystem, name, version, manifest, exact) from lockfiles and manifests without running any package manager.
    info (optional dict) receives: unparsed manifests, declared direct dependencies, private-registry hints."""
    pkgs, seen = [], set()
    info = info if info is not None else {}
    info.setdefault("not_checked", [])
    info.setdefault("direct", {})       # ecosystem -> set of names declared by the project itself
    info.setdefault("parsed", [])
    private_scopes, private_dirs = set(), set()
    by_dir = {}
    for f in files:
        by_dir.setdefault(os.path.dirname(f), set()).add(os.path.basename(f))
    for f in files:   # private registries: names from these places must never be sent to a public service
        base = os.path.basename(f)
        if base in (".npmrc", ".yarnrc.yml", ".yarnrc"):
            t = read_text(os.path.join(target, f), MAX_CODE_BYTES) or ""
            for m in re.finditer(r"(?m)^[ \t]*(@[\w.-]+):registry\s*=|^[ \t]*\"?(@?[\w.-]+)\"?:\s*\n\s+npmRegistryServer", t):
                private_scopes.add((m.group(1) or "@" + m.group(2).lstrip("@")).lower())
            if re.search(r"(?m)^[ \t]*registry\s*=\s*(?!https://registry\.npmjs\.org)", t):
                private_dirs.add(("npm", os.path.dirname(f)))
        elif re.match(r"requirements[\w.-]*\.(?:txt|in)$", base) or base in ("pip.conf", "pyproject.toml", "Pipfile", "uv.toml"):
            t = read_text(os.path.join(target, f), MAX_CODE_BYTES) or ""
            if re.search(r"(?m)^[ \t]*-{1,2}(?:extra-)?index-url\b|^[ \t]*-i\s+\S|^[ \t]*(?:extra-)?index-url\s*=|\[\[tool\.(?:poetry\.source|uv\.index)\]\]|\[\[source\]\][\s\S]{0,200}?url\s*=\s*\"(?!https://pypi\.org)", t):
                private_dirs.add(("PyPI", os.path.dirname(f)))
        elif base in ("NuGet.Config", "nuget.config"):
            t = read_text(os.path.join(target, f), MAX_CODE_BYTES) or ""
            if re.search(r"<add\s+key=\"(?!nuget\.org)[^\"]*\"\s+value=\"(?!https://api\.nuget\.org)", t):
                private_dirs.add(("NuGet", os.path.dirname(f)))

    def in_private_dir(eco, d):
        return any(e == eco and (pd == "" or d == pd or d.startswith(pd + "/")) for e, pd in private_dirs)

    def add(eco, name, ver, src, exact=True, private=False, direct=False):
        ver = (ver or "").strip()
        if not name or not re.match(r"^v?\d+(\.\d+)*[\w.+-]*$", ver):
            return
        if eco != "Go":
            ver = ver.lstrip("v")
        if direct:
            info["direct"].setdefault(eco, set()).add(name)
        key = (eco, name.lower(), ver)
        if key not in seen:
            seen.add(key)
            scope = name.split("/")[0].lower() if name.startswith("@") else None
            private = bool(private or PRIVATE_PKG.search(name) or (scope and scope in private_scopes) or in_private_dir(eco, os.path.dirname(src)))
            pkgs.append({"ecosystem": eco, "name": name, "version": ver, "manifest": src, "exact": exact, "private": private})

    for f in files:
        base, d = os.path.basename(f), os.path.dirname(f)
        ext = os.path.splitext(base)[1].lower()
        siblings = by_dir.get(d, set())
        is_req = bool(re.match(r"requirements[\w.-]*\.(?:txt|in)$", base))
        is_proj = ext in (".csproj", ".vbproj", ".fsproj")
        if base in DEP_UNPARSED:
            why = DEP_UNPARSED[base]
            lock = {"Gemfile": "Gemfile.lock", "Cargo.toml": "Cargo.lock", "pubspec.yaml": "pubspec.lock", "Pipfile": "Pipfile.lock", "bun.lockb": "bun.lock"}.get(base)
            if why and not (lock and lock in siblings) and not any(p in SKIP_DIRS for p in f.split("/")):
                info["not_checked"].append({"file": f, "why": why})
            continue
        if base not in DEP_FILES and not is_req and not is_proj:
            continue
        text = read_text(os.path.join(target, f), 30_000_000)
        if not text:
            continue
        before = len(pkgs)
        try:
            if base in ("package-lock.json", "npm-shrinkwrap.json"):
                data = loads(text)
                for path, v in (data.get("packages") or {}).items():
                    if path and isinstance(v, dict) and not v.get("link"):
                        res = str(v.get("resolved") or "")
                        priv = bool(res) and not re.match(r"https://registry\.(?:npmjs\.org|yarnpkg\.com)/", res)
                        add("npm", path.split("node_modules/")[-1], v.get("version"), f, private=priv)
                for name, v in (data.get("dependencies") or {}).items():
                    if isinstance(v, dict):
                        add("npm", name, v.get("version"), f)
            elif base == "yarn.lock":
                for m in re.finditer(r"(?m)^\"?(@?[^@\s\"]+)@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:?\s+\"?([^\"\s]+)", text):
                    add("npm", m.group(1), m.group(2), f)
            elif base == "pnpm-lock.yaml":
                for m in re.finditer(r"(?m)^[ \t]+['\"]?/?(@?[^@\s'\"/]+(?:/[^@\s'\"]+)?)@(\d[^:('\"\s]*)", text):
                    add("npm", m.group(1), m.group(2), f)
            elif base == "bun.lock":
                for m in re.finditer(r"\[\s*\"((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.+-]*)\"", text):
                    add("npm", m.group(1), m.group(2), f)
            elif base == "package.json":
                data = loads(text)
                locked = bool(siblings & {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "npm-shrinkwrap.json"})
                for sect in ("dependencies", "devDependencies", "optionalDependencies"):
                    deps = data.get(sect) or {}
                    if not isinstance(deps, dict):
                        continue
                    for name, spec in deps.items():
                        info["direct"].setdefault("npm", set()).add(name)
                        m = re.match(r"^[\^~>=v\s]*(\d+\.\d+\.\d+[\w.-]*)$", str(spec))
                        if m and not locked:
                            add("npm", name, m.group(1), f, exact=not re.match(r"^[\^~>]", str(spec)))
            elif base in ("poetry.lock", "uv.lock"):
                for m in re.finditer(r"(?m)^name\s*=\s*\"([^\"]+)\"\s*\nversion\s*=\s*\"([^\"]+)\"", text):
                    add("PyPI", m.group(1), m.group(2), f)
            elif base == "Pipfile.lock":
                data = loads(text)
                for sect in ("default", "develop"):
                    for name, v in (data.get(sect) or {}).items():
                        add("PyPI", name, str((v or {}).get("version", "")).lstrip("="), f, direct=True)
            elif base == "pyproject.toml":
                locked = bool(siblings & {"poetry.lock", "uv.lock", "pdm.lock"})
                dm = re.search(r"(?i)dependencies|requires\s*=", text)
                deps_at = dm.start() if dm else -1
                for m in re.finditer(r"[\"']([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(==|>=|~=|\^|<|>)?\s*([\d][\w.]*)?[^\"']*[\"']\s*[,\]\n]", text):
                    if m.group(2) or (0 <= deps_at < m.start() and re.fullmatch(r"[A-Za-z0-9][\w.-]{1,60}", m.group(1))):
                        info["direct"].setdefault("PyPI", set()).add(m.group(1))
                    if m.group(2) == "==" and m.group(3) and not locked:
                        add("PyPI", m.group(1), m.group(3), f)
                sec = re.search(r"(?ms)^\[tool\.poetry\.(?:dev-)?dependencies\]\s*\n(.*?)(?=^\[|\Z)", text)
                for m in re.finditer(r"(?m)^([A-Za-z0-9][\w.-]*)\s*=\s*(?:\"([^\"]*)\"|\{[^}]*version\s*=\s*\"([^\"]*)\")", sec.group(1) if sec else ""):
                    if m.group(1).lower() == "python":
                        continue
                    info["direct"].setdefault("PyPI", set()).add(m.group(1))
                    v = re.match(r"^=?=?\s*(\d+(?:\.\d+)+[\w.]*)$", (m.group(2) or m.group(3) or ""))
                    if v and not locked:
                        add("PyPI", m.group(1), v.group(1), f)
            elif base == "composer.lock":
                data = loads(text)
                for sect in ("packages", "packages-dev"):
                    for v in data.get(sect) or []:
                        add("Packagist", v.get("name"), str(v.get("version", "")).lstrip("v"), f)
            elif base == "Gemfile.lock":
                m = re.search(r"(?ms)^GEM\n(.*?)(?=^\S)", text + "\nEND\n")
                for g in re.finditer(r"(?m)^ {4}([\w.-]+) \((\d[\w.-]*)\)", m.group(1) if m else ""):
                    add("RubyGems", g.group(1), g.group(2).split("-")[0], f)
                dep = re.search(r"(?ms)^DEPENDENCIES\n(.*?)(?=^\S|\Z)", text)
                for g in re.finditer(r"(?m)^ {2}([\w.-]+)", dep.group(1) if dep else ""):
                    info["direct"].setdefault("RubyGems", set()).add(g.group(1))
            elif base == "go.mod":
                for m in re.finditer(r"(?m)^[ \t]*(?:require\s+)?([\w.-]+\.[a-z]{2,}/[^\s]+|[\w.-]+/[^\s]+)\s+(v\d+\.\d+\.\d+[\w.+-]*)(\s*//\s*indirect)?", text):
                    name = m.group(1)
                    internal = not re.match(r"(?:github\.com|golang\.org|google\.golang\.org|gopkg\.in|go\.uber\.org|k8s\.io|sigs\.k8s\.io|gorm\.io|go\.mongodb\.org|"
                                            r"go\.opentelemetry\.io|cloud\.google\.com|gitlab\.com|bitbucket\.org|go\.etcd\.io|honnef\.co|modernc\.org|filippo\.io|rsc\.io|"
                                            r"mvdan\.cc|nhooyr\.io|entgo\.io|gocloud\.dev|golang\.zx2c4\.com|dario\.cat|lukechampine\.com)/", name)
                    add("Go", name, m.group(2), f, private=internal, direct=not m.group(3))
                gv = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)", text)
                if gv:
                    add("Go", "stdlib", gv.group(1), f, exact=False)
            elif base == "Cargo.lock":
                for m in re.finditer(r"(?m)^\[\[package\]\]\s*\nname\s*=\s*\"([^\"]+)\"\s*\nversion\s*=\s*\"([^\"]+)\"(?:\s*\nsource\s*=\s*\"([^\"]*)\")?", text):
                    src = m.group(3)
                    if src is None:
                        continue   # no source = the project's own crate or a local path
                    add("crates.io", m.group(1), m.group(2), f, private="crates.io-index" not in src)
            elif base == "pom.xml":
                props = dict(re.findall(r"<([\w.-]{1,200})>\s{0,200}([\w.-]{1,200})\s{0,200}</\1>", (xml_blocks(text, "properties", 1) or [""])[0]))
                par = (xml_blocks(text, "parent", 1) or [""])[0]
                pv = re.search(r"<version>\s{0,200}([^<\s]{1,200})\s{0,200}</version>", par)
                own = xml_without(text, ("parent", "dependencies", "dependency", "plugins", "plugin"))
                mv = re.search(r"<version>\s{0,200}([^<\s]{1,200})\s{0,200}</version>", own)
                props.setdefault("project.version", (mv.group(1) if mv else (pv.group(1) if pv else "")))
                if par and pv:
                    g, a = re.search(r"<groupId>\s{0,200}([^<\s]{1,200})", par), re.search(r"<artifactId>\s{0,200}([^<\s]{1,200})", par)
                    if g and a:
                        add("Maven", "%s:%s" % (g.group(1), a.group(1)), pv.group(1), f, direct=True)
                unresolved = 0
                for b in xml_blocks(text, "dependency"):
                    g, a, v = (re.search(r"<%s>\s{0,200}([^<\s]{1,200})\s{0,200}</%s>" % (t, t), b) for t in ("groupId", "artifactId", "version"))
                    if not (g and a):
                        continue
                    name = "%s:%s" % (g.group(1), a.group(1))
                    info["direct"].setdefault("Maven", set()).add(name)
                    ver = v.group(1) if v else ""
                    for _ in range(3):
                        pm = re.fullmatch(r"\$\{([\w.-]+)\}", ver)
                        if not pm:
                            break
                        ver = props.get(pm.group(1), "")
                    if ver and re.match(r"\d", ver):
                        add("Maven", name, ver, f, direct=True)
                    else:
                        unresolved += 1
                if unresolved:
                    info["not_checked"].append({"file": f, "why": "%d dependencies have no version in this file (managed by a parent or BOM): their versions are unknown to the scanner" % unresolved})
            elif base in ("build.gradle", "build.gradle.kts"):
                if "gradle.lockfile" in siblings:
                    continue
                n_dyn = 0
                for m in re.finditer(r"(?m)^[ \t]*(?:implementation|api|compile|compileOnly|runtimeOnly|testImplementation|classpath|kapt|annotationProcessor)\s*\(?\s*[\"']([\w.-]+):([\w.-]+):([^\"'\s]+)[\"']", text):
                    ver = m.group(3)
                    if re.match(r"\d+(?:\.\d+)*[\w.-]*$", ver) and "+" not in ver:
                        add("Maven", "%s:%s" % (m.group(1), m.group(2)), ver, f, direct=True)
                    else:
                        n_dyn += 1
                n_nover = len(re.findall(r"(?m)^[ \t]*(?:implementation|api|runtimeOnly)\s*\(?\s*[\"'][\w.-]+:[\w.-]+[\"']", text))
                if n_dyn or n_nover:
                    info["not_checked"].append({"file": f, "why": "%d dependencies have a variable, dynamic or platform-managed version: add a gradle.lockfile "
                                                                  "('gradle dependencies --write-locks') so they can be checked" % (n_dyn + n_nover)})
            elif base == "gradle.lockfile":
                for m in re.finditer(r"(?m)^([\w.-]+):([\w.-]+):(\d[\w.+-]*)=", text):
                    add("Maven", "%s:%s" % (m.group(1), m.group(2)), m.group(3), f)
            elif base == "packages.lock.json":
                data = loads(text)
                for fw in (data.get("dependencies") or {}).values():
                    for name, v in (fw or {}).items():
                        if isinstance(v, dict) and v.get("type") != "Project":
                            add("NuGet", name, v.get("resolved"), f, direct=v.get("type") == "Direct")
            elif base == "packages.config":
                for m in re.finditer(r"<package\s+id=\"([^\"]+)\"\s+version=\"([^\"]+)\"", text):
                    add("NuGet", m.group(1), m.group(2), f, direct=True)
            elif is_proj or base == "Directory.Packages.props":
                if "packages.lock.json" in siblings:
                    continue
                for m in re.finditer(r"<Package(?:Reference|Version)\s+[^>]*?Include=\"([^\"]+)\"[^>]*?Version=\"([^\"]+)\"|<PackageReference\s+Include=\"([^\"]+)\"[^>]*>\s*<Version>([^<]+)</Version>", text):
                    add("NuGet", m.group(1) or m.group(3), (m.group(2) or m.group(4)).strip("[]() "), f, direct=True)
                m = re.search(r"<TargetFramework(?:Version)?>\s*([^<]+)<", text)
                if m and re.search(r"(?i)^v?[1-4]\.\d|netcoreapp[12]\.|netcoreapp3\.0|net5\.0|net6\.0|net7\.0", m.group(1).strip()):
                    info.setdefault("end_of_life", []).append({"file": f, "what": "Targets %s, a .NET version that no longer receives security fixes" % m.group(1).strip()})
            elif base == "pubspec.lock":
                for m in re.finditer(r"(?m)^  ([\w.-]+):\n(?:    [^\n]*\n)*?    source: (\w+)\n(?:    [^\n]*\n)*?    version: \"([^\"]+)\"", text):
                    if m.group(2) == "hosted":
                        add("Pub", m.group(1), m.group(3), f)
            else:  # requirements*.txt / .in
                for line in text.splitlines():
                    m = re.match(r"^[ \t]*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*(==\s*([\w.+!-]+))?", line)
                    if m and not line.strip().startswith(("#", "-")):
                        info["direct"].setdefault("PyPI", set()).add(m.group(1))
                        if m.group(3):
                            add("PyPI", m.group(1), m.group(3), f)
        except (ValueError, AttributeError, TypeError):
            info["not_checked"].append({"file": f, "why": "could not be parsed"})
            continue
        if len(pkgs) > before:
            info["parsed"].append(f)
    # browser libraries copied into the repository (no package manager knows about them)
    vendored = 0
    for f in files:
        low = f.lower()
        if not low.endswith(".js") or vendored >= 80:
            continue
        b = os.path.basename(low)
        cands = [(n, frx, brx) for n, frx, brx in VENDORED_JS if n.split("-")[0][:5] in b or n in ("ckeditor4", "tinymce") and re.search(r"ckeditor|tinymce", b)]
        if not cands:
            continue
        head = None
        for name, frx, brx in cands:
            m = re.search(frx, b)
            ver = m.group(1) if m else None
            if not ver:
                if head is None:
                    head = read_text_head(os.path.join(target, f), 6000) or ""
                m = re.search(brx, head)
                if m:
                    ver = ".".join(g for g in m.groups() if g)
            if ver:
                if ver.count(".") == 1:
                    ver += ".0"
                add("npm", name, ver, f + " (copied library)")
                vendored += 1
                break
    info["direct"] = {k: sorted(v) for k, v in info["direct"].items()}
    return pkgs


def suspicious_packages(direct, pkgs, online=True):
    """Names the project itself depends on that look wrong: one typo away from a famous package (offline),
    or missing from / brand-new on the public registry (online; only public names of direct dependencies are asked about)."""
    import urllib.request
    import urllib.error
    import urllib.parse
    private = {(p["ecosystem"], p["name"].lower()) for p in pkgs if p.get("private")}
    out, asked, errors = [], 0, 0
    for eco in ("npm", "PyPI"):
        famous = set(POPULAR[eco])
        names = [n for n in direct.get(eco, []) if (eco, n.lower()) not in private and not PRIVATE_PKG.search(n)]
        for n in names:
            low = n.lower().replace("_", "-")
            if low in famous or n.startswith("@"):
                continue
            near = [p for p in famous if len(low) >= 5 and (_edit1(low, p) or low.replace("-", "") == p.replace("-", "") and low != p)]
            if near:
                out.append({"ecosystem": eco, "package": n, "reason": "name is one typo away from the well-known package '%s'" % near[0], "source": "offline name check"})
        if not online:
            continue
        check = [n for n in names if n.lower() not in famous][:60]

        def ask(n):
            url = ("https://registry.npmjs.org/" + urllib.parse.quote(n, safe="@")) if eco == "npm" else "https://pypi.org/pypi/%s/json" % urllib.parse.quote(n)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "security-scan-skill", "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=12) as r:
                    return n, loads(r.read(3_000_000).decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                return n, e.code
            except Exception:
                return n, None

        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=8) as ex:
            for n, d in ex.map(ask, check):
                asked += 1
                if d == 404:
                    out.append({"ecosystem": eco, "package": n, "source": "public registry",
                                "reason": "not found on the public registry: a made-up name (AI assistants invent package names) or a private package. "
                                          "If it is private, anyone can register this name publicly and your install may pull theirs."})
                elif d is None or isinstance(d, int):
                    errors += 1
                else:
                    created = ""
                    if eco == "npm":
                        created = str((d.get("time") or {}).get("created") or "")[:10]
                    else:
                        ups = [u.get("upload_time", "") for rel in (d.get("releases") or {}).values() for u in (rel or [])]
                        created = min(ups)[:10] if ups else ""
                    if created:
                        try:
                            age = (time.time() - time.mktime(time.strptime(created, "%Y-%m-%d"))) / 86400
                        except ValueError:
                            age = 9999
                        if age < 90:
                            out.append({"ecosystem": eco, "package": n, "source": "public registry", "first_published": created,
                                        "reason": "first published less than 90 days ago: check that it is the package you meant and who publishes it"})
    return {"status": "ran" if online else "offline name check only", "direct_dependencies_checked": sum(len(v) for k, v in direct.items() if k in ("npm", "PyPI")),
            "registry_lookups": asked, "registry_lookup_errors": errors, "findings": out[:60]}


def tool_osv_api(target, files, pkgs=None):
    """Zero-install fallback: ask the public OSV.dev database about package name + version pairs.
    Only public package names and version numbers leave the machine; no source code, no file paths."""
    import urllib.request
    if pkgs is None:
        pkgs = collect_packages(target, files)
    if not pkgs:
        return {"status": "skipped", "detail": "no lockfile or pinned manifest found, so dependency versions are unknown"}

    def call(url, body=None, timeout=25):
        req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                     headers={"Content-Type": "application/json", "User-Agent": "security-scan-skill"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return loads(r.read().decode("utf-8", "replace"))

    # Internal package names are company information: never send them to a public service.
    not_sent = [p for p in pkgs if p.get("private")]
    pkgs = [p for p in pkgs if not p.get("private")]
    hits, pkgs = {}, pkgs[:3000]
    try:
        for i in range(0, len(pkgs), 500):
            chunk = pkgs[i:i + 500]
            res = call("https://api.osv.dev/v1/querybatch",
                       {"queries": [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": p["version"]} for p in chunk]})
            for p, r in zip(chunk, res.get("results", [])):
                ids = [v["id"] for v in (r or {}).get("vulns", [])]
                if ids:
                    hits[(p["ecosystem"], p["name"], p["version"])] = (p, ids)
    except Exception as e:
        return {"status": "failed", "detail": "could not reach api.osv.dev: %s" % str(e)[:150], "packages_read": len(pkgs)}
    rank = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1}
    from concurrent.futures import ThreadPoolExecutor
    wanted = []
    for p, ids in hits.values():
        for vid in ids:
            if vid not in wanted:
                wanted.append(vid)
    wanted = wanted[:400]

    def fetch(vid):
        try:
            return vid, call("https://api.osv.dev/v1/vulns/" + vid, timeout=15)
        except Exception:
            return vid, None

    raw = {}
    with ThreadPoolExecutor(max_workers=12) as ex:
        for vid, d in ex.map(fetch, wanted):
            raw[vid] = d

    def vkey(v):
        return tuple(int(x) for x in re.findall(r"\d+", v)[:4])

    items = []
    for p, ids in hits.values():
        adv, unfixed_same_major, targets = [], 0, []
        major = vkey(p["version"])[:1]
        for vid in ids:
            d = raw.get(vid)
            if not d:
                adv.append({"id": vid, "severity": "UNKNOWN", "summary": "", "fixed_in": []})
                continue
            fixed = sorted({e["fixed"] for a in d.get("affected", []) if (a.get("package") or {}).get("name", "").lower() == p["name"].lower()
                            for r in a.get("ranges", []) for e in r.get("events", []) if e.get("fixed") and re.match(r"\d", e["fixed"])}, key=vkey)
            same = [v for v in fixed if vkey(v)[:1] == major and vkey(v) > vkey(p["version"])]
            if same:
                targets.append(same[0])
            elif fixed:
                unfixed_same_major += 1
            adv.append({"id": vid, "severity": str((d.get("database_specific") or {}).get("severity") or "UNKNOWN").upper(),
                        "summary": (d.get("summary") or "")[:140], "fixed_in": fixed[-4:]})
        adv.sort(key=lambda x: -rank.get(x["severity"], 0))
        worst = max([rank.get(x["severity"], 0) for x in adv] or [0])
        malware = any(i.startswith("MAL-") for i in ids)
        items.append({"package": p["name"], "version": p["version"], "ecosystem": p["ecosystem"], "manifest": p["manifest"],
                      "version_is_exact": p["exact"], "known_malicious_package": malware,
                      "copied_into_repo": p["manifest"].endswith("(copied library)"),
                      "severity": "CRITICAL" if malware else {4: "CRITICAL", 3: "HIGH", 2: "MODERATE", 1: "LOW", 0: "UNKNOWN"}[worst],
                      "advisory_count": len(ids),
                      "upgrade_within_same_major": max(targets, key=vkey) if targets else None,
                      "advisories_needing_major_upgrade": unfixed_same_major,
                      "top_advisories": adv[:8]})
    items.sort(key=lambda x: -(5 if x["known_malicious_package"] else rank.get(x["severity"], 0)))
    by_eco = {}
    for p in pkgs:
        by_eco[p["ecosystem"]] = by_eco.get(p["ecosystem"], 0) + 1
    return {"status": "ran", "detail": "queried api.osv.dev for %d packages (%d private/internal packages not sent)" % (len(pkgs), len(not_sent)),
            "packages_read": len(pkgs), "packages_by_ecosystem": by_eco, "private_packages_not_sent": len(not_sent),
            "packages_with_advisories": len(items), "findings": items[:120]}


def tool_npm_audit(target, files):
    exe = shutil.which("npm")
    locks = [f for f in files if os.path.basename(f) == "package-lock.json"]
    if not locks:
        return {"status": "skipped", "detail": "no package-lock.json"}
    if not exe:
        return {"status": "not_installed"}
    if any(p.get("private") and os.path.basename(p["manifest"]) == "package-lock.json" for p in collect_packages(target, locks)):
        return {"status": "skipped", "detail": "lockfile contains private/internal packages; npm audit would send their names to the registry"}
    out_items, counts, status = [], {}, "ran"
    for lock in locks[:5]:
        d = os.path.join(target, os.path.dirname(lock))
        # Force the public registry: a project .npmrc could otherwise send the dependency list to any host.
        rc, out, err = run([exe, "audit", "--json", "--package-lock-only", "--ignore-scripts", "--registry=https://registry.npmjs.org/"], cwd=d, timeout=180)
        try:
            data = loads(out)
        except ValueError:
            status = "failed"
            continue
        if "error" in data and "vulnerabilities" not in data:
            status = "failed"
            continue
        for k, v in ((data.get("metadata") or {}).get("vulnerabilities") or {}).items():
            if isinstance(v, int) and k != "total":
                counts[k] = counts.get(k, 0) + v
        for name, v in (data.get("vulnerabilities") or {}).items():
            titles = [x.get("title") for x in v.get("via", []) if isinstance(x, dict)][:3]
            fix = v.get("fixAvailable")
            out_items.append({"package": name, "severity": v.get("severity"), "direct_dependency": bool(v.get("isDirect")),
                              "advisories": titles, "fix": (("upgrade %s to %s" % (fix.get("name"), fix.get("version"))) if isinstance(fix, dict) else ("npm audit fix" if fix else "no fix yet")),
                              "manifest": lock})
    order = {"critical": 0, "high": 1, "moderate": 2, "low": 3, "info": 4}
    out_items.sort(key=lambda x: (order.get(x["severity"], 9), not x["direct_dependency"]))
    return {"status": status, "counts": counts, "findings": out_items[:80]}


def tool_pip_audit(target, files):
    reqs = [f for f in files if re.match(r"requirements[\w.-]*\.txt$", os.path.basename(f))]
    if not reqs:
        return {"status": "skipped", "detail": "no requirements.txt"}
    exe = shutil.which("pip-audit")
    if not exe:
        return {"status": "not_installed"}
    items, status, detail = [], "ran", ""
    for r in reqs[:5]:
        rc, out, err = run([exe, "-r", os.path.join(target, r), "--no-deps", "--disable-pip", "-f", "json", "--progress-spinner", "off"], timeout=240)
        try:
            data = loads(out)
        except ValueError:
            status, detail = "failed", "%s: %s" % (r, (err or "")[-200:].strip())
            continue
        for d in data.get("dependencies", []):
            for v in d.get("vulns", []):
                items.append({"package": d.get("name"), "version": d.get("version"), "advisory": v.get("id"),
                              "fixed_in": v.get("fix_versions", [])[:3], "manifest": r})
    res = {"status": status, "count": len(items), "findings": items[:100]}
    if detail:
        res["detail"] = detail + " (pip-audit needs pinned versions, e.g. package==1.2.3)"
    return res


SCANNER_VERSION = "3.0"
STRONG_PII_KEYS = ("resident_registration_numbers", "card_numbers_luhn_valid", "identity_verification_ci_di", "driver_licence_numbers", "passport_like_numbers")
BULK_PII_KEYS = ("mobile_numbers_real_looking", "emails_real_looking", "bank_account_like_numbers", "korean_addresses")
PII_COUNT_KEYS = ("resident_registration_numbers", "card_numbers_luhn_valid", "driver_licence_numbers", "passport_like_numbers",
                  "identity_verification_ci_di", "mobile_numbers_real_looking", "emails_real_looking",
                  "bank_account_like_numbers", "korean_addresses", "landline_numbers")


# --- decisions: what the owner already decided about an item, so the next scan does not start from zero -------------
DECISION_KINDS = {
    "false-positive": "not a real secret / not personal data (say why in --note)",
    "test-data": "made-up data, confirmed by the person who created it",
    "rotated": "the key was revoked and re-issued; the old value in history is dead",
    "accepted-risk": "the responsible person accepts the risk until a date (never allowed for live keys or real customer data)",
    "fixed": "fixed; kept so the next scan can confirm it stays fixed",
}
DECISION_ITEM = re.compile(r"^(secret|file|pii|dep|infra|lead|finding):.{1,300}$")


NO_ACCEPTED_RISK = ("secret:", "pii:", "file:")   # show stoppers with no "run it anyway" option


def decisions_file(target):
    return os.path.join(target, ".security-scan", "decisions.json")


def load_decisions(target, tracked):
    """Returns ({item: decision}, warning). A decisions file that is committed to git is repository content, not the
    owner's record on this machine, so it is ignored: otherwise a repository could tell the scan to wave its own problems through."""
    p = decisions_file(target)
    if not os.path.lexists(p) and not os.path.islink(os.path.dirname(p)):
        return {}, None
    why = path_problem(target, p, tracked)
    if why:
        return {}, ".security-scan/decisions.json was ignored: %s (decisions must be a plain local file that is not committed)" % why
    if not os.path.isfile(p):
        return {}, None
    try:
        with open(p, encoding="utf-8") as fh:
            data = loads(fh.read())
        items = data.get("decisions", [])
    except (OSError, ValueError, AttributeError):
        return {}, ".security-scan/decisions.json could not be read, so it was ignored"
    today, out = datetime.date.today().isoformat(), {}
    for d in items if isinstance(items, list) else []:
        if not isinstance(d, dict) or d.get("kind") not in DECISION_KINDS or not DECISION_ITEM.match(str(d.get("item", ""))) or not str(d.get("by", "")).strip():
            continue
        if d["kind"] == "accepted-risk" and str(d["item"]).startswith(NO_ACCEPTED_RISK):
            continue
        e = {k: str(d.get(k, ""))[:300] for k in ("kind", "item", "by", "date", "until", "note")}
        e["expired"] = bool(e["until"] and e["until"] < today)
        out[e["item"]] = e
    return out, None


def record_decision(target, kind, item, by, until, note):
    if kind not in DECISION_KINDS:
        sys.exit("--record-decision must be one of: " + ", ".join(sorted(DECISION_KINDS)))
    if not item or not DECISION_ITEM.match(item):
        sys.exit("--item must look like secret:<fingerprint>, pii:<content_id>, file:<path>, dep:<ecosystem>/<name>@<version>, "
                 "infra:<rule>:<file>, lead:<id>:<file> or finding:<id>")
    if not (by or "").strip():
        sys.exit("--by NAME is required: a decision without a person behind it is not a decision")
    if kind == "accepted-risk" and item.startswith(NO_ACCEPTED_RISK):
        sys.exit("A live key, a secret file or real customer data cannot be recorded as an accepted risk. Revoke the key / remove the data, "
                 "or record it as rotated, test-data or false-positive with the name of the person who confirmed it.")
    today = datetime.date.today()
    if until:
        try:
            datetime.date.fromisoformat(until)
        except ValueError:
            sys.exit("--until must be a date like 2026-12-31")
    elif kind == "accepted-risk":
        until = (today + datetime.timedelta(days=90)).isoformat()
    p = decisions_file(target)
    gi = os.path.join(os.path.dirname(p), ".gitignore")
    try:
        if not os.path.lexists(gi):
            safe_write(gi, "*\n", inside=target)
    except UnsafePath as e:
        sys.exit(str(e))
    data = {"version": 1, "decisions": []}
    if os.path.isfile(p):
        try:
            with open(p, encoding="utf-8") as fh:
                data = loads(fh.read())
            if not isinstance(data.get("decisions"), list):
                data = {"version": 1, "decisions": []}
        except (OSError, ValueError, AttributeError):
            sys.exit("%s exists but cannot be read; fix or remove it first" % p)
    entry = {"kind": kind, "item": item, "by": by.strip()[:80], "date": today.isoformat(), "until": until or "", "note": scrub(note or "")}
    data["decisions"] = [d for d in data["decisions"] if not (isinstance(d, dict) and d.get("item") == item)] + [entry]
    try:
        safe_write(p, json.dumps(data, ensure_ascii=False, indent=1), inside=target)
    except UnsafePath as e:
        sys.exit(str(e))
    print(json.dumps({"recorded": entry, "file": p, "total_decisions": len(data["decisions"]),
                      "note": "Decisions annotate the next scan; they never remove an item from it."}, ensure_ascii=False, indent=1))


def apply_decisions(report, decisions):
    """Attach each decision to the items it is about. Nothing is removed from the report."""
    used = set()

    def tag(x, *ids):
        for i in ids:
            if i in decisions:
                d = decisions[i]
                x["decision"] = {k: d[k] for k in ("kind", "by", "date", "until", "note", "expired")}
                used.add(i)
                return

    for s in report["secrets_in_current_files"] + report.get("secrets_in_ignored_files", []) + report["git_history"].get("secrets", []):
        tag(s, "secret:" + s["fingerprint"])
    for f in report["sensitive_files"] + report["git_history"].get("deleted_sensitive_files", []) + report["git_history"].get("deleted_data_files", []):
        tag(f, "file:" + f["file"])
    for p in report["personal_data"]:
        tag(p, "pii:" + p.get("content_id", "-"), "file:" + p["file"])
    for p in report["git_history"].get("personal_data_in_history", []):
        tag(p, "file:" + p["file"])
    for items in report["dependency_findings"].values():
        for d in items:
            if isinstance(d, dict) and d.get("package"):
                tag(d, "dep:%s/%s@%s" % (d.get("ecosystem", ""), d["package"], d.get("version", "")))
    for i in report["infrastructure_leads"]:
        tag(i, "infra:%s:%s" % (i["rule"], i["file"]))
    for lid, b in report["code_leads"].items():
        for h in b["hits"]:
            tag(h, "lead:%s:%s" % (lid, h["file"]))
    return {"loaded": len(decisions), "matched": len(used),
            "expired": sorted(i for i, d in decisions.items() if d["expired"]),
            "not_matched_this_scan": sorted(i for i in decisions if i not in used and not i.startswith("finding:"))[:50],
            "for_the_reviewer": [d for i, d in sorted(decisions.items()) if i.startswith("finding:")][:50],
            "note": "A decision annotates an item; it never hides it. Expired decisions count as no decision. "
                    "'not_matched_this_scan' items are gone (fixed) or changed: say so in the report."}


# --- comparison with the previous scan ------------------------------------------------------------------------------
def _scan_keys(r):
    hist = r.get("git_history") or {}
    keys = {
        "secrets_in_current_files": {"%s (%s)" % (s.get("file"), s.get("fingerprint")) for s in r.get("secrets_in_current_files", [])},
        "secrets_in_git_history": {"%s (%s)" % (s.get("file"), s.get("fingerprint")) for s in hist.get("secrets", [])},
        "sensitive_files": {s.get("file") for s in r.get("sensitive_files", [])},
        "personal_data_files": {s.get("file") for s in r.get("personal_data", [])},
        "personal_data_in_git_history": {s.get("file") for s in hist.get("personal_data_in_history", [])},
        "infrastructure_leads": {"%s: %s" % (s.get("rule"), s.get("file")) for s in r.get("infrastructure_leads", [])},
        "vulnerable_packages": {"%s@%s" % (d.get("package"), d.get("version")) for v in (r.get("dependency_findings") or {}).values()
                                for d in v if isinstance(d, dict) and d.get("package")},
        "entry_points_without_visible_auth": {"%s %s %s" % (e.get("file"), e.get("method"), e.get("path"))
                                              for e in (r.get("entry_points") or {}).get("items", []) if e.get("auth_check_visible") == "none"},
        "hygiene": {h.get("what", "")[:90] for h in r.get("hygiene", []) if h.get("severity") != "info"},
    }
    return keys


def compare_scans(prev, cur):
    """What changed since the scan file found at --out. That file is input like any other: wrong shapes end the comparison,
    not the scan, and every string taken from it is cut short and scrubbed before it is repeated."""
    try:
        out = _compare_scans(prev, cur)
    except Exception as e:
        return {"comparable": False, "note": "The previous scan file could not be read as a scan result (%s), so no comparison was made." % type(e).__name__}
    clean = lambda v: scrub(str(v))[:160]
    for k in ("previous_scan_at", "previous_commit", "previous_scanner"):
        out[k] = clean(out[k])[:40] if out.get(k) else None
    out["gone"] = {k: [clean(x) for x in v] for k, v in out.get("gone", {}).items()}
    return out


def _compare_scans(prev, cur):
    pm, cm = as_dict(prev.get("meta")), cur.get("meta", {})
    out = {"previous_scan_at": pm.get("scanned_at"), "previous_commit": pm.get("commit"), "previous_scanner": pm.get("scanner"),
           "comparable": pm.get("mode") == cm.get("mode") and pm.get("target") == cm.get("target"), "new": {}, "gone": {}, "code_lead_counts_changed": {}}
    if not out["comparable"]:
        out["note"] = "The previous scan used a different mode or folder, so no item-by-item comparison was made."
        return out
    pk, ck = _scan_keys(prev), _scan_keys(cur)
    for k in ck:
        new, gone = sorted(x for x in ck[k] - pk.get(k, set()) if x), sorted(x for x in pk.get(k, set()) - ck[k] if x)
        if new:
            out["new"][k] = new[:40]
        if gone:
            out["gone"][k] = gone[:40]
    pl = {k: v.get("count", 0) for k, v in (prev.get("code_leads") or {}).items()}
    cl = {k: v.get("count", 0) for k, v in (cur.get("code_leads") or {}).items()}
    for k in sorted(set(pl) | set(cl)):
        if pl.get(k, 0) != cl.get(k, 0):
            out["code_lead_counts_changed"][k] = {"before": pl.get(k, 0), "now": cl.get(k, 0)}
    out["note"] = ("'gone' means the scanner no longer sees it: confirm it was really fixed (a key removed from a file is still in git history "
                   "and still needs revoking). 'new' items are the first thing to check. If the scanner version changed, some differences come from new rules.")
    return out


# --- context facts the tier rules depend on -------------------------------------------------------------------------
def context_facts(target, is_git, use_network):
    facts = {"repository_visibility": "unknown", "how": "not checked"}
    if not is_git:
        facts["how"] = "not a git repository"
        return facts
    rc, out, _ = run(["git", "-C", target, "remote", "get-url", "origin"])
    url = out.strip() if rc == 0 else ""
    host = re.sub(r"^(?:\w+://)?(?:[^@/]+@)?([^/:]+).*$", r"\1", url) if url else ""
    facts["remote_host"] = host or "none"
    if not url:
        facts["how"] = "no remote named origin: the repository exists only on this computer (or is pushed under another remote name)"
        return facts
    if not use_network:
        facts["how"] = "--no-tools: not asked"
        return facts
    if host.lower() == "github.com" and shutil.which("gh"):
        rc, out, _ = run(["gh", "repo", "view", "--json", "visibility", "-q", ".visibility"], cwd=target, timeout=20)
        if rc == 0 and out.strip().upper() in ("PUBLIC", "PRIVATE", "INTERNAL"):
            facts["repository_visibility"] = out.strip().upper()
            facts["how"] = "asked GitHub through the gh CLI (the repository's own host)"
        else:
            facts["how"] = "gh CLI could not answer (not logged in, or no access): ask the owner"
    else:
        facts["how"] = "cannot be read from the folder for this host: ask the owner whether the repository is public"
    return facts


# --- the gate: a fast yes/no that blocks only on facts ---------------------------------------------------------------
def gate_blockers(report):
    """Deterministic blockers. Only facts a pattern can establish with near certainty; everything that needs judgement
    stays with the full review. Decisions (false-positive, test-data, rotated) are honoured and listed, never silent."""
    blockers, waived = [], []
    scope_changed = report["meta"]["mode"] == "changed"

    def ok(x, kinds):
        d = x.get("decision")
        return bool(d and not d.get("expired") and d["kind"] in kinds)

    def put(x, kinds, kind, where, what):
        (waived if ok(x, kinds) else blockers).append({"kind": kind, "where": where, "what": what})

    for s in report["secrets_in_current_files"]:
        if s["severity_hint"] in ("critical", "high") and not s["looks_like_example"] and (s["tracked"] or not scope_changed):
            put(s, {"false-positive", "test-data"}, "secret", "%s:%s" % (s["file"], s["line"]), s["what"])
    hist = report["git_history"]
    for s in hist.get("secrets", []):
        # a key that is also in a current TRACKED file is reported once, by the loop above; a key whose file is no longer
        # tracked is not in what gets pushed as a file, but it is in the commits
        if s["severity_hint"] in ("critical", "high") and not s["looks_like_example"] and not (s["still_in_current_files"] and s.get("file_still_tracked")):
            put(s, {"false-positive", "test-data", "rotated"}, "secret-in-history", "%s (commit %s)" % (s["file"], s["commit"]), s["what"])
    for f in report["sensitive_files"]:
        if f.get("tracked") and not f.get("git_ignored") and f["severity"] == "critical":
            put(f, {"false-positive", "test-data"}, "sensitive-file", f["file"], f["what"])
    for f in hist.get("deleted_sensitive_files", []):
        if f["severity"] == "critical":
            put(f, {"false-positive", "test-data", "rotated"}, "sensitive-file-in-history", f["file"], f["what"])

    def real_pii(c, synthetic):
        if synthetic:
            return False
        return any(c.get(k) for k in STRONG_PII_KEYS) or sum(c.get(k, 0) for k in BULK_PII_KEYS) >= 5

    for p in report["personal_data"]:
        if p.get("git_ignored") or not p.get("tracked", True):
            continue
        if real_pii(p, (p.get("synthetic_check") or {}).get("all_values_look_synthetic")):
            put(p, {"false-positive", "test-data"}, "personal-data", p["file"], "real-looking personal data (%s)" % ", ".join(
                "%s %d" % (k, p[k]) for k in STRONG_PII_KEYS + BULK_PII_KEYS if p.get(k)))
    for p in hist.get("personal_data_in_history", []):
        if not p.get("still_in_current_files") and real_pii(p.get("counts", {}), False):
            put(p, {"false-positive", "test-data"}, "personal-data-in-history", "%s (commit %s)" % (p["file"], p.get("latest_commit_with_data", "")),
                "real-looking personal data in a commit")
    for items in report["dependency_findings"].values():
        for d in items:
            if isinstance(d, dict) and d.get("known_malicious_package"):
                put(d, {"false-positive"}, "malicious-package", "%s@%s (%s)" % (d["package"], d.get("version"), d.get("manifest")), "package reported as malware")
    return blockers, waived


GATE_LABELS = {"secret": "비밀키·비밀번호가 파일에 들어 있습니다", "secret-in-history": "비밀키·비밀번호가 올리려는 커밋 기록에 남아 있습니다",
               "sensitive-file": "올리면 안 되는 파일이 포함되어 있습니다", "sensitive-file-in-history": "올리면 안 되는 파일이 커밋 기록에 남아 있습니다",
               "personal-data": "실제 개인정보로 보이는 파일이 포함되어 있습니다", "personal-data-in-history": "실제 개인정보로 보이는 내용이 커밋 기록에 남아 있습니다",
               "malicious-package": "악성으로 신고된 패키지를 쓰고 있습니다"}


def print_gate(report, blockers, waived):
    w = sys.stderr.write
    scope = report["git_history"].get("scope", "")
    scope = "기록 전체 확인" if scope.startswith(("whole", "no remote")) else "아직 올리지 않은 커밋 확인" if scope else "git 기록은 확인하지 않음"
    gaps = report.get("coverage_gaps", {})
    unseen = len(gaps.get("files_skipped_too_slow", [])) + len(gaps.get("files_failed_to_scan", [])) + len(gaps.get("scanner_parts_that_did_not_finish", []))
    if unseen:
        w("[보안 게이트] 주의: 점검하지 못한 파일·단계가 %d개 있습니다. 전체 점검의 '점검하지 못한 것'을 확인해 주세요.\n" % unseen)
    if not blockers:
        w("[보안 게이트] 통과: 확실한 차단 사유가 없습니다 (점검 파일 %d개%s).\n" % (report["meta"]["files_listed"], ", " + scope if scope else ""))
        if waived:
            w("  기록된 결정에 따라 넘어간 항목 %d개 (.security-scan/decisions.json)\n" % len(waived))
        w("  이 게이트는 키·개인정보·악성 패키지만 봅니다. 운영 전에는 Claude Code에서 \"보안 점검해 줘\"로 전체 점검을 실행해 주세요.\n")
        return 0
    w("[보안 게이트] 중단: 지금 올리면 안 되는 항목이 %d개 있습니다.\n" % len(blockers))
    for b in blockers[:25]:
        w("  - %s\n      위치: %s\n      종류: %s\n" % (GATE_LABELS.get(b["kind"], b["kind"]), b["where"], b["what"]))
    if len(blockers) > 25:
        w("  ... 외 %d개\n" % (len(blockers) - 25))
    w("\n  해야 할 일\n"
      "   1. 키·비밀번호: 해당 서비스에서 지금 폐기하고 새로 발급합니다. 파일에서 지우는 것만으로는 부족합니다.\n"
      "   2. 개인정보·민감한 파일: 저장소에서 빼고(.gitignore), 이미 커밋했다면 개발자에게 기록 삭제를 요청합니다.\n"
      "   3. 가짜 데이터이거나 이미 폐기한 키라면 확인한 사람 이름으로 기록합니다:\n"
      "      python3 scan.py <폴더> --record-decision test-data|rotated|false-positive --item <ID> --by <이름>\n"
      "   자세한 내용은 Claude Code에서 \"보안 점검해 줘\"로 전체 점검을 실행해 주세요.\n")
    return 2


HOOK_MARK = "# barunson-security-scan gate"


def hook_script(scanner):
    """The pre-push hook. A plugin install keeps each version in its own folder and removes the old one some days after
    an update, so the hook looks for the newest copy next to the one that installed it instead of trusting one path."""
    path = scanner.replace("\\", "/") if os.sep == "\\" else scanner          # git runs hooks with sh, on Windows too
    quoted = "'" + path.replace("'", "'\\''") + "'"
    return ("#!/bin/sh\n" + HOOK_MARK + " (installed by scan.py --install-hook; remove with --uninstall-hook)\n"
            "# Stops a push only on certain facts: a live key, a secret file, real customer data, a package reported as malware.\n"
            "PY=$(command -v python3 || command -v python) || { echo 'security gate: python not found, skipped' >&2; exit 0; }\n"
            "SCAN=" + quoted + "\n"
            "case \"$SCAN\" in\n"
            "  */plugins/cache/*/skills/*)\n"
            "    BASE=${SCAN%/*/skills/*}          # .../plugins/cache/<marketplace>/<plugin>\n"
            "    REST=${SCAN#\"$BASE\"/*/}          # skills/<name>/scripts/scan.py\n"
            "    for c in \"$BASE\"/*/\"$REST\"; do\n"
            "      [ -f \"$c\" ] || continue\n"
            "      [ -e \"${c%/\"$REST\"}/.orphaned_at\" ] && continue     # a version that an update has replaced\n"
            "      SCAN=$c\n"
            "    done ;;\n"
            "esac\n"
            "[ -f \"$SCAN\" ] || { echo \"security gate: scanner not found at $SCAN, skipped. Ask Claude Code to install the pre-push check again.\" >&2; exit 0; }\n"
            "exec \"$PY\" \"$SCAN\" \"$(git rev-parse --show-toplevel)\" --gate --mode changed\n")


def install_hook(target, remove=False):
    rc, top, _ = run(["git", "-C", target, "rev-parse", "--show-toplevel"])
    if rc != 0:
        sys.exit("not a git repository: %s" % target)
    rc, gd, _ = run(["git", "-C", target, "rev-parse", "--absolute-git-dir"])
    if rc != 0:
        sys.exit("could not find the .git folder")
    # asked with plain git on purpose: the scanner's own git calls blank core.hooksPath, so they cannot see the real value
    try:
        hp = subprocess.run(["git", "-C", target, "config", "--get", "core.hooksPath"], capture_output=True, text=True, timeout=15).stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        hp = ""
    line = 'python3 "%s" "$(git rev-parse --show-toplevel)" --gate --mode changed' % os.path.abspath(__file__)
    if hp:
        sys.exit("This repository uses its own hook folder (%s, e.g. husky). Nothing was changed.\nAdd this line to the pre-push hook there:\n  %s" % (hp, line))
    hook = os.path.join(gd.strip(), "hooks", "pre-push")
    existing = ""
    if os.path.exists(hook):
        try:
            with open(hook, encoding="utf-8", errors="replace") as fh:
                existing = fh.read()
        except OSError:
            sys.exit("cannot read %s" % hook)
    if remove:
        if HOOK_MARK in existing:
            os.remove(hook)
            print("removed %s" % hook)
        else:
            print("no gate hook installed by this scanner at %s: nothing removed" % hook)
        return
    if existing and HOOK_MARK not in existing:
        sys.exit("A different pre-push hook already exists (%s). Nothing was changed.\nAdd this line to it:\n  %s" % (hook, line))
    script = hook_script(os.path.abspath(__file__))
    try:
        safe_write(hook, script, inside=target if os.path.abspath(hook).startswith(os.path.abspath(target) + os.sep) else None)
    except UnsafePath as e:
        sys.exit(str(e))
    os.chmod(hook, 0o755)
    print("installed %s\nEvery 'git push' now runs the gate on the commits that are about to leave this computer.\nRemove it with: python3 %s %s --uninstall-hook"
          % (hook, os.path.abspath(__file__), target))


# --- passive check of a running site the user operates --------------------------------------------------------------
PROBE_PATHS = [
    # (path, what it means when really served, body signature that confirms it, severity)
    ("/.env", "environment file with passwords and keys is downloadable", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "critical"),
    ("/.env.production", "production environment file is downloadable", r"(?m)^[A-Z][A-Z0-9_]{2,}\s*=", "critical"),
    ("/.git/HEAD", "the whole git history (source code, old secrets) is downloadable", r"^ref: refs/|^[0-9a-f]{40}\s*$", "critical"),
    ("/.git/config", "git configuration is downloadable (the history usually is too)", r"\[core\]", "critical"),
    ("/.svn/entries", "Subversion metadata is downloadable", r"^\d+\s|svn", "high"),
    ("/.DS_Store", "macOS folder listing file: reveals file names in the web root", r"Bud1", "medium"),
    ("/backup.zip", "a backup archive is downloadable", r"^PK\x03\x04", "critical"),
    ("/backup.sql", "a database dump is downloadable", r"(?i)INSERT INTO|CREATE TABLE|-- MySQL dump|PostgreSQL database dump", "critical"),
    ("/dump.sql", "a database dump is downloadable", r"(?i)INSERT INTO|CREATE TABLE|-- MySQL dump|PostgreSQL database dump", "critical"),
    ("/db.sqlite3", "a database file is downloadable", r"^SQLite format 3", "critical"),
    ("/phpinfo.php", "phpinfo page: shows server settings and environment variables", r"(?i)phpinfo\(\)|PHP Version", "high"),
    ("/info.php", "phpinfo page: shows server settings and environment variables", r"(?i)phpinfo\(\)|PHP Version", "high"),
    ("/server-status", "Apache server-status page is public", r"(?i)Apache Server Status", "medium"),
    ("/actuator/env", "Spring Boot actuator exposes environment variables", r"\"propertySources\"|\"activeProfiles\"", "critical"),
    ("/actuator/heapdump", "Spring Boot actuator serves a memory dump", r"^JAVA PROFILE", "critical"),
    ("/actuator", "Spring Boot actuator index is public", r"\"_links\"", "medium"),
    ("/elmah.axd", "ASP.NET error log viewer is public", r"(?i)Error log for|ELMAH", "high"),
    ("/trace.axd", "ASP.NET trace viewer is public", r"(?i)Application Trace", "high"),
    ("/web.config", "IIS configuration file is downloadable", r"(?i)<configuration", "critical"),
    ("/wp-config.php.bak", "WordPress configuration backup is downloadable", r"DB_PASSWORD", "critical"),
    ("/config.json", "a configuration file is downloadable (check what it contains)", r"(?i)\"(?:password|secret|token|api_?key|private_?key)\"\s*:", "high"),
    ("/.vscode/sftp.json", "editor FTP settings with the server password are downloadable", r"(?i)\"(?:password|host)\"\s*:", "critical"),
    ("/.idea/workspace.xml", "IDE project files are downloadable", r"<project", "medium"),
    ("/storage/logs/laravel.log", "application log is downloadable", r"(?m)^\[\d{4}-\d{2}-\d{2}", "high"),
    ("/debug.log", "a debug log is downloadable", r"(?im)^\[?\d{4}-\d{2}-\d{2}|error|warning", "high"),
    ("/swagger-ui.html", "API documentation page is public (lists every endpoint)", r"(?i)swagger", "low"),
    ("/api-docs", "API description is public (lists every endpoint)", r"\"(?:openapi|swagger)\"\s*:", "low"),
    ("/openapi.json", "API description is public (lists every endpoint)", r"\"(?:openapi|swagger)\"\s*:", "low"),
    ("/graphql?query=%7B__schema%7Btypes%7Bname%7D%7D%7D", "GraphQL introspection is open (the whole API shape is readable)", r"\"__schema\"", "medium"),
    ("/uploads/", "directory listing is on for uploaded files", r"(?i)<title>Index of /|Directory listing for|\[To Parent Directory\]", "high"),
    ("/files/", "directory listing is on", r"(?i)<title>Index of /|Directory listing for|\[To Parent Directory\]", "high"),
    ("/backup/", "directory listing is on for a backup folder", r"(?i)<title>Index of /|Directory listing for|\[To Parent Directory\]", "high"),
]
PERSONAL_URL = re.compile(r"(?i)/(?:customers?|members?|users?|orders?|guests?|invit\w*|rsvps?|profiles?|mypage|accounts?)/[^/\s<]+")


def probe_url(base, confirmed, out_path=None):
    """About 40 plain GET requests to a site the user operates. Nothing is sent but the paths above; no login, no form,
    no parameter tampering, normal TLS checking. Response bodies are never stored: only status, size and whether a
    known signature matched. Hard-limited so it cannot be turned into a scanner for other people's sites."""
    import random
    import ssl
    import urllib.error
    import urllib.parse
    import urllib.request
    if not confirmed:
        sys.exit("--probe-url sends requests to a live site. Use it only on a site you operate, and say so with --i-operate-this-site.")
    u = urllib.parse.urlsplit(base)
    if u.scheme not in ("http", "https") or not u.netloc:
        sys.exit("--probe-url needs a full address such as https://example.com")
    root = "%s://%s" % (u.scheme, u.netloc)
    ctx = ssl.create_default_context()   # default verification; this tool never weakens TLS

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
    sent = [0]

    def get(url, headers=None):
        sent[0] += 1
        time.sleep(0.15)
        req = urllib.request.Request(url, headers=dict({"User-Agent": "security-scan-skill (passive owner check)", "Accept": "*/*"}, **(headers or {})))
        try:
            with opener.open(req, timeout=10) as r:
                return r.status, r.headers, r.read(8192)
        except urllib.error.HTTPError as e:
            try:
                body = e.read(2048)
            except Exception:
                body = b""
            return e.code, e.headers, body
        except Exception as e:
            return None, {}, str(e)[:120].encode()

    res = {"target": root, "checked_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "findings": [], "good": [], "not_checked": [],
           "note": "Passive check only: plain GET requests, no login, no input tampering. A clean result here does not mean the site is safe."}

    def find(sev, what, where=""):
        res["findings"].append({"severity": sev, "what": what, "where": where})

    status, headers, body = get(root + "/")
    if status is None:
        res["status"] = "failed: could not connect (%s)" % body.decode("utf-8", "replace")
        res["requests_sent"] = sent[0]
        return res
    res["status"] = "ran"
    res["home_page_status"] = status
    h = {k.lower(): v for k, v in headers.items()}
    if u.scheme == "http" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        find("high", "the site was checked over http://, with no encryption: logins and personal data travel in clear text", root)
    if u.scheme == "https":
        if "strict-transport-security" not in h:
            find("low", "no Strict-Transport-Security header: browsers are not told to always use https", root)
        else:
            res["good"].append("Strict-Transport-Security is set")
        s2, h2, _ = get("http://%s/" % u.netloc)
        loc = (h2.get("Location") or "") if s2 else ""
        if s2 in (301, 302, 307, 308) and loc.startswith("https://"):
            res["good"].append("http:// redirects to https://")
        elif s2 == 200:
            find("medium", "the site also answers over plain http:// without redirecting to https://", "http://%s/" % u.netloc)
        else:
            res["not_checked"].append("http to https redirect (no usable answer on port 80)")
    csp = h.get("content-security-policy", "")
    if not csp:
        find("low", "no Content-Security-Policy header: an injected script would run without restriction", root)
    elif "unsafe-inline" in csp and "nonce-" not in csp:
        find("low", "Content-Security-Policy allows inline scripts ('unsafe-inline'), which removes most of its protection", root)
    else:
        res["good"].append("Content-Security-Policy is set")
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        find("low", "the page can be embedded in another site's frame (no X-Frame-Options / frame-ancestors): click-jacking", root)
    if h.get("x-content-type-options", "").lower() != "nosniff":
        find("low", "no X-Content-Type-Options: nosniff header", root)
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        if name in h and re.search(r"\d", h[name]):
            find("low", "the %s header tells visitors the exact software version" % name, root)
    for c in headers.get_all("Set-Cookie") or []:
        cname = c.split("=", 1)[0].strip()[:40]
        low = c.lower()
        if re.search(r"(?i)sess|sid|token|auth|jwt|login", cname):
            miss = [f for f, k in (("Secure", "secure"), ("HttpOnly", "httponly"), ("SameSite", "samesite")) if k not in low]
            if miss:
                find("medium", "login/session cookie '%s' is missing: %s" % (cname, ", ".join(miss)), root)
            else:
                res["good"].append("session cookie '%s' has Secure, HttpOnly and SameSite" % cname)
    s3, h3, _ = get(root + "/", {"Origin": "https://security-scan.invalid"})
    if s3:
        acao = h3.get("Access-Control-Allow-Origin", "")
        cred = (h3.get("Access-Control-Allow-Credentials", "") or "").lower() == "true"
        if acao == "https://security-scan.invalid":
            find("high" if cred else "medium", "the server accepts requests from ANY other website (it echoes the Origin header)%s"
                 % (" and allows cookies with them: another site can act as a logged-in visitor" if cred else ""), root)
        elif acao == "*" and cred:
            find("medium", "CORS is set to '*' together with credentials", root)
    # a made-up path shows what "not found" looks like here, so a catch-all page is not mistaken for a real file
    rnd = "/zz-not-here-%06d" % random.randint(0, 999999)
    s404, _, b404 = get(root + rnd + ".txt")
    soft404 = s404 == 200
    if soft404:
        res["not_checked"].append("the site answers 200 for pages that do not exist, so only files with a recognisable content signature were counted")
    for path, what, sig, sev in PROBE_PATHS:
        if sent[0] >= 45:
            res["not_checked"].append("request limit reached before every path was tried")
            break
        s, hh, b = get(root + path)
        if s != 200:
            continue
        text = b.decode("latin-1", "replace")
        if re.search(sig, text):
            find(sev, what, path.split("?")[0])
        elif not soft404 and len(b) != len(b404) and not re.search(r"(?i)<html|<!doctype", text[:300]):
            find("low", "%s answers 200 with content the scanner could not classify: open it yourself and check" % path.split("?")[0], path.split("?")[0])
    s, hh, b = get(root + "/robots.txt")
    if s == 200 and re.search(rb"(?i)user-agent", b):
        t = b.decode("utf-8", "replace")
        hidden = len(re.findall(r"(?im)^[ \t]*Disallow:\s*/\S*(?:admin|backup|private|internal|secret|manage)", t))
        if hidden:
            find("low", "robots.txt lists %d admin/private paths: it hides them from search engines but points attackers straight at them" % hidden, "/robots.txt")
    s, hh, b = get(root + "/sitemap.xml")
    if s == 200 and b"<loc>" in b:
        n = len(PERSONAL_URL.findall(b.decode("utf-8", "replace")))
        if n:
            find("high", "sitemap.xml lists %d address(es) that look like personal pages (customer / order / invitation): search engines will index them" % n, "/sitemap.xml")
    s, hh, b = get(root + "/.well-known/security.txt")
    if s == 200 and re.search(rb"(?i)contact:", b):
        res["good"].append("security.txt is published")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    res["findings"].sort(key=lambda x: order.get(x["severity"], 9))
    res["requests_sent"] = sent[0]
    return res


# --- report linter: the last check before a report leaves the machine -------------------------------------------------
REPORT_HEADINGS = ("## 한눈에 보기", "## 지금 바로 해야 할 일", "## 🛑 운영 불가", "## 🔶 심각", "## 점검 범위", "## 점검하지 못한 것")
REPORT_SUMMARY = re.compile(r"(?m)^[-*\s]*요약\s*[:：][^\n]*?🛑\D{0,20}(\d+)[^\n]*?🔶\D{0,20}(\d+)[^\n]*?🔷\D{0,20}(\d+)[^\n]*?⚪\D{0,20}(\d+)")
VERDICT_MARKS = {"🔴": "red", "🟠": "orange", "🟡": "yellow", "🟢": "green"}
TIER_NAMES = ("blocker", "serious", "moderate", "hardening")


REPORT_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
REPORT_PASSWORD = re.compile(r"(?i)(?:비밀\s?번호|비번|패스워드|암호|password|passwd)\s{0,3}(?:는|은|가|이|is|was|[:=：])?\s{0,3}[`\"'“‘]?([^\s`\"'”’,)]{6,40})")
REPORT_PASSWORD_OK = re.compile(r"(?i)^(?:[A-Z][A-Z0-9_]*|\$?\{?[A-Z_][A-Z0-9_]*\}?|process\.env.*|os\.environ.*|\.env.*|argon2\w*|bcrypt\w*|sha-?\d+|md5|pbkdf2|scrypt|base64|utf-?8|"
                                r".*….*|.*redacted.*|\w+\.(?:js|ts|py|php|json|ya?ml|md|txt|env|config)(?::\d+)?|[a-z]+(?:[_.][a-z0-9]+)+\(?\)?|\d+자.*|\d+글자.*|.*[가-힣].*)$")
REPORT_EMAIL_OK = re.compile(r"(?i)@(?:[\w-]+\.)*(?:kisa\.or\.kr|privacy\.go\.kr|pipc\.go\.kr|police\.go\.kr|spo\.go\.kr|anthropic\.com)$")


def check_report(paths):
    """Refuse a report or findings file that carries a secret value or personal data, or whose verdict contradicts its findings."""
    problems, checked = [], []
    said, counted = {}, {}      # tier counts: what the report's summary line says, what findings.json holds
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(5_000_000)
        except OSError as e:
            problems.append({"file": path, "problem": "cannot be read: %s" % e})
            continue
        checked.append(path)

        def bad(msg, line=None):
            problems.append({"file": path, "line": line, "problem": msg})

        for n, line in enumerate(text.split("\n"), 1):
            for sid, label, sev, val in (x for w in line_windows(line, cap=200_000) for x in find_secrets(w, config=True)):
                if "redacted" in val or "…" in val or EXAMPLE_HINT.search(val):
                    continue   # the scanner's own preview (abcd…[redacted, 40 chars]) or a labelled example
                if sev in ("critical", "high") or sid in ("config-credential", "hardcoded-credential"):
                    bad("a secret value is written out (%s): use the redacted preview from scan.json" % sid, n)
            if REPORT_JWT.search(line):
                bad("a token (JWT) is written out: tokens are reported by where they are, never by value", n)
            pw = REPORT_PASSWORD.search(line[:4000])
            if pw and re.search(r"[A-Za-z]", pw.group(1)) and re.search(r"[\d!@#$%^&*]", pw.group(1)) \
                    and not all(REPORT_PASSWORD_OK.search(part) for part in re.split(r"[/·+|]", pw.group(1).strip(".;:")) if part):
                bad("a password seems to be written out in a sentence: say where it is, never what it is", n)
            for em in EMAIL.finditer(line[:4000]):
                if not EMAIL_ECHO_OK.search(em.group(0)) and not REPORT_EMAIL_OK.search(em.group(0)):
                    bad("an e-mail address is written out: if it belongs to a customer or a member of staff, remove it", n)
        c, _ = pii_counts(text, True)
        for k, label in (("resident_registration_numbers", "resident registration number"), ("card_numbers_luhn_valid", "card number"),
                         ("mobile_numbers_real_looking", "real-looking mobile number"), ("bank_account_like_numbers", "bank account number"),
                         ("korean_addresses", "street address"), ("identity_verification_ci_di", "CI/DI value"),
                         ("driver_licence_numbers", "driver licence number"), ("passport_like_numbers", "passport number"),
                         ("landline_numbers", "telephone number")):
            if c.get(k):
                bad("%d %s(s) appear in the text: personal data is reported by category and count only" % (c[k], label))
        # 김*수, 김**, 010-****-1234. Markdown bold next to Korean text (**굵게**는) is not a masked value.
        masked = re.compile(
            r"(?<![가-힣*])[가-힣]\*{1,2}[가-힣](?![가-힣*])|(?<![가-힣*])[가-힣]\*{2}(?![\w*가-힣])|(?<![가-힣*])[가-힣]{2}\*(?![\w*가-힣])"
            r"|(?<![가-힣])[가-힣][○●Xx＊][가-힣](?![가-힣])"
            r"|01[016789][-.\s]?\*{3,4}[-.\s]?\d{4}|01[016789][-.\s]?\d{3,4}[-.\s]?\*{4}|\d{2,4}-\*{2,}-\d{2,4}|\d{2,6}-\d{2,6}-\*{3,}"
            r"|\d{6}\s?-\s?[1-8*]\*{5,6}|\*{6}\s?-\s?\d{7}"
            r"|[A-Za-z0-9]\*{2,}[\w.*-]*@[\w-]+\.[\w.-]+"
            r"|(?:\d{4}|\*{4})[- ](?:\d{2}\*{2}|\*{4})[- ]\*{4}[- ]\d{4}")
        for n, line in enumerate(text.split("\n"), 1):
            # the textbook examples used when advising how to mask (홍*동, 김*수, 010-****-1234) are not somebody's data
            if masked.search(re.sub(r"홍\*동|김\*수|홍길\*|01[016789]-\*{3,4}-(?:1234|0000|5678)", "", line)):
                bad("a partially masked name / phone / account appears: masked values still identify people, remove them", n)
        if path.lower().endswith(".json"):
            try:
                data = loads(text)
            except ValueError:
                bad("not valid JSON")
                continue
            if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
                bad("findings file must be an object with a 'findings' list")
                continue
            tiers = []
            for i, f in enumerate(data["findings"]):
                if not isinstance(f, dict):
                    bad("finding #%d is not an object" % (i + 1))
                    continue
                for req in ("id", "tier", "title", "where", "how_verified", "fix"):
                    if not str(f.get(req, "")).strip():
                        bad("finding %s has no '%s'" % (f.get("id", "#%d" % (i + 1)), req))
                if f.get("tier") not in TIER_NAMES:
                    bad("finding %s: tier must be one of %s" % (f.get("id", "#%d" % (i + 1)), ", ".join(TIER_NAMES)))
                elif f.get("status") != "closed-by-decision":   # closed by a named person's recorded decision: listed, not counted
                    tiers.append(f["tier"])
            want = "red" if "blocker" in tiers else "orange" if "serious" in tiers else None
            v = data.get("verdict")
            if v not in VERDICT_MARKS.values():
                bad("'verdict' must be one of red, orange, yellow, green")
            elif want and v != want and not (want == "orange" and v == "red"):
                bad("verdict is '%s' but the findings require '%s'" % (v, want))
            elif v == "green" and (set(tiers) - {"hardening"} or data.get("core_checks_missing")):
                bad("verdict 'green' is only allowed when nothing above 'hardening' was found and every core check ran")
            counted[path] = tuple(tiers.count(t) for t in ("blocker", "serious", "moderate", "hardening"))
            ep = data.get("entry_points")
            if isinstance(ep, dict) and ep.get("total") and ep.get("reviewed", 0) < ep["total"] and not str(ep.get("why_not_all", "")).strip():
                bad("entry_points: %s of %s reviewed and no 'why_not_all' given" % (ep.get("reviewed", 0), ep["total"]))
            if isinstance(ep, dict) and isinstance(ep.get("total"), int):
                here = os.path.dirname(os.path.abspath(path))
                try:
                    with open(os.path.join(here, "scan.json"), encoding="utf-8") as fh:
                        found = as_dict(as_dict(as_dict(loads(fh.read(60_000_000))).get("entry_points")).get("summary")).get("total")
                except (OSError, ValueError):
                    found = None
                if isinstance(found, int) and ep["total"] < found:
                    bad("entry_points.total is %d but the scanner listed %d: rows may be added, never dropped" % (ep["total"], found))
                try:
                    with open(os.path.join(here, "entry-points.md"), encoding="utf-8", errors="replace") as fh:
                        sheet = fh.read(5_000_000)
                except OSError:
                    sheet = ""
                empty = len(re.findall(r"(?m)^\|[ \t]*\d+[ \t]*\|[^\n]*\|[ \t]*\|[ \t]*$", sheet))
                if empty > max(0, ep["total"] - int(ep.get("reviewed") or 0)):
                    bad("entry-points.md has %d rows with an empty '검토 결과' but findings.json says %s of %s were reviewed"
                        % (empty, ep.get("reviewed", 0), ep["total"]))
        else:
            for hd in REPORT_HEADINGS:
                if hd not in text:
                    bad("section missing: %s" % hd)
            sm = REPORT_SUMMARY.search(text)
            if sm:
                said[path] = tuple(int(x) for x in sm.groups())
            m = re.search(r"(?m)^[-*\s]*판정\s*[:：]\s*([^\n]*)", text)
            marks = [k for k in VERDICT_MARKS if m and k in m.group(1)]
            if not m or len(marks) != 1:
                bad("the '판정:' line must carry exactly one verdict (🔴 / 🟠 / 🟡 / 🟢)")
            else:
                has_block = bool(re.search(r"(?m)^###\s*🛑", text))
                has_serious = bool(re.search(r"(?m)^###\s*🔶", text))
                if has_block and marks[0] != "🔴":
                    bad("there is a 🛑 finding but the verdict is not 🔴")
                elif not has_block and has_serious and marks[0] in ("🟡", "🟢"):
                    bad("there is a 🔶 finding but the verdict is %s" % marks[0])
            if re.search(r"(?i)코드는 안전합니다|is secure\b|완벽하게 안전", text):
                bad("the report must not say the code is safe: say what was checked and what was not")
    if len(said) == 1 and len(counted) == 1:      # a report and its findings.json were checked together: their counts must agree
        (rp, a_), (fp, b_) = list(said.items())[0], list(counted.items())[0]
        if a_ != b_:
            problems.append({"file": rp, "line": None, "problem": "the 요약 line says 🛑 %d · 🔶 %d · 🔷 %d · ⚪ %d but %s holds %d · %d · %d · %d open findings"
                                                                  % (a_ + (os.path.basename(fp),) + b_)})
    out = {"checked": checked, "ok": not problems, "problems": problems[:80]}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0 if not problems else 1


def write_entry_point_sheet(path, ep, meta, secret_values=(), inside=None):
    """The work sheet the reviewer fills in: one row per way in. A row left empty is a row nobody looked at."""
    rows = ["# 진입점 점검표 (entry points)", "",
            "- 대상: %s · 커밋 %s · %s" % (os.path.basename(meta["target"]), meta.get("commit") or "-", meta["scanned_at"]),
            "- 스캐너가 찾은 진입점 %d개 (실행 코드 기준). 표에 없는 진입점을 발견하면 행을 추가합니다." % ep["summary"].get("total", 0),
            "- '로그인 확인 흔적'은 스캐너의 힌트입니다. 판정이 아닙니다. 직접 읽고 '검토 결과'를 채웁니다.",
            "- '핸들러에 없음(파일 다른 곳)'은 같은 파일의 다른 경로에만 확인이 있을 수 있다는 뜻입니다. '없음'과 똑같이 먼저 읽습니다.",
            "- 검토 결과 값: 공개 의도 / 로그인 필요·확인됨 / 본인 것만·확인됨 / 관리자만·확인됨 / 문제 있음(F-번호) / 확인 필요(Q-번호) / 확인 못함(이유). 여러 값은 ' · '로 잇습니다.", "",
            "| # | 위치 | 종류 | 메서드 | 경로 | 로그인 확인 흔적 | 표시 | 검토 결과 |", "|---|---|---|---|---|---|---|---|"]
    hint = {"in handler": "핸들러 안", "elsewhere in file": "핸들러에 없음(파일 다른 곳)", "none": "없음"}
    for i, e in enumerate(ep["items"], 1):
        rows.append("| %d | `%s:%s` | %s | %s | `%s` | %s | %s |  |" % (
            i, e["file"].replace("|", "\\|").replace("`", "'"), e["line"], e["kind"], e["method"], (e["path"] or "-").replace("|", "\\|").replace("`", "'"),
            hint.get(e["auth_check_visible"], "다른 파일(미확인)"), ", ".join(e["flags"]) or "-"))
    if ep.get("truncated"):
        rows.append("")
        rows.append("표시하지 못한 진입점 %d개: scan.json `entry_points.summary` 참고. 보고서의 '점검하지 못한 것'에 적습니다." % ep["truncated"])
    safe_write(path, hide_known_secrets("\n".join(rows) + "\n", secret_values), inside=inside)


def peek(path):
    """Masked preview for deciding real-vs-synthetic without exposing anyone: column categories plus value shapes."""
    ext = os.path.splitext(path)[1].lower()
    rows, header, source = [], [], "text"
    if ext in OFFICE_ZIP_EXT:
        got = read_office_text(path)
        text = got[0] if got else None
        if got and got[2]:
            header, rows = [str(c) for c in got[2][0]], got[2][1:]
        source = "office document"
    elif ext in SQLITE_EXT:
        got = read_sqlite(path)
        text = got[1] if got else None
        header = got[0] if got else []
        source = "sqlite database (read-only)"
    elif ext in ARCHIVE_EXT:
        arc = read_archive(path, ext)
        if arc is None:
            print(json.dumps({"file": path, "error": "archive could not be opened"}, ensure_ascii=False))
            return
        total = {}
        for _, mext, t in arc.pop("texts"):
            c, _ = pii_counts(t, True, office=mext in OFFICE_ZIP_EXT)
            for k, v in c.items():
                if v:
                    total[k] = total.get(k, 0) + v
        print(json.dumps({"file": path, "archive": {k: (len(v) if isinstance(v, list) else v) for k, v in arc.items()}, "counts": total,
                          "note": "Counts only. Member names are not listed here because file names can carry people's names."}, ensure_ascii=False, indent=1))
        return
    elif ext in (".xls", ".doc") and not looks_like_text(path):
        text, source = binary_strings(path), "binary office file: text fragments only"
    else:
        text = read_text_head(path, MAX_DATA_BYTES)
    if text is None:
        print(json.dumps({"file": path, "error": "not readable as text"}, ensure_ascii=False))
        return
    lines = [l for l in text.split("\n") if l.strip()]
    counts, _ = pii_counts(text, True, office=ext in OFFICE_ZIP_EXT)
    if not header:
        if ext in (".json", ".jsonl", ".ndjson"):
            header, rows = json_records(text)
        if not header:
            header, rows = split_rows(lines)
    out = {"file": path, "source": source, "non_empty_lines": len(lines), "column_count": len(header),
           "personal_data_columns": classify_columns(header),
           "counts": {k: v for k, v in counts.items() if v},
           "korean_name_shaped_cells": name_like_cells(rows) if rows else 0,
           "synthetic_check": rows_synthetic_check(header, rows, counts) if rows else None,
           "first_rows_shape_only": [shape_mask(scrub_pii(l))[:160] for l in lines[1:4]],
           "note": "Shapes only (가=Hangul, a/A=letters, 0=digits). Do not open the file itself."}
    print(json.dumps(out, ensure_ascii=False, indent=1))


RUNTIME_DB_PORTS = {27017: "MongoDB", 27018: "MongoDB", 5432: "PostgreSQL", 3306: "MySQL/MariaDB", 6379: "Redis",
                    9200: "Elasticsearch", 5672: "RabbitMQ", 15672: "RabbitMQ admin", 1433: "SQL Server", 11211: "Memcached",
                    9042: "Cassandra", 8081: "DB admin UI (mongo-express etc.)", 8080: "admin UI / app", 5050: "pgAdmin"}
RUNTIME_APP_PROCS = re.compile(r"(?i)^(?:node|nodejs|python\d?(?:\.\d+)?|ruby|php(?:-fpm)?|java|deno|bun|uvicorn|gunicorn|dotnet|go|air|com\.docke\w*|docker-proxy|vpnkit\w*|mongod|postgres|mysqld|redis-server)$")


def local_runtime():
    """Read-only look at THIS computer: containers publishing ports to every interface, servers listening on every
    interface, firewall state. Never connects to a service, never reads environment VALUES (names only)."""
    res = {"status": "ran", "platform": sys.platform, "docker_containers_with_public_ports": [],
           "listening_on_all_interfaces": [], "firewall": "not checked", "notes": []}
    if shutil.which("docker"):
        rc, out, err = run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"], timeout=20)
        if rc == 0:
            for line in out.splitlines():
                name, image, ports = (line.split("\t") + ["", ""])[:3]
                public = sorted({int(h) for h in re.findall(r"(?:0\.0\.0\.0|\[::\]|:::?):(\d+)->\d+", ports)})
                if not public:
                    continue
                rc2, env_out, _ = run(["docker", "inspect", name, "--format", "{{range .Config.Env}}{{println .}}{{end}}"], timeout=20)
                env_names = sorted({l.split("=", 1)[0] for l in env_out.splitlines() if l.strip()}) if rc2 == 0 else []
                rc3, args_out, _ = run(["docker", "inspect", name, "--format", "{{json .Config.Cmd}} {{json .Args}}"], timeout=20)
                auth_vars = [n for n in env_names if re.search(r"(?i)ROOT_PASSWORD|ROOT_USERNAME|_PASSWORD(?:_FILE)?$|REQUIREPASS|BASICAUTH|AUTH_METHOD", n)]
                res["docker_containers_with_public_ports"].append({
                    "container": name, "image": image, "ports_on_all_interfaces": public,
                    "database_or_admin_ports": {str(p): RUNTIME_DB_PORTS[p] for p in public if p in RUNTIME_DB_PORTS},
                    "auth_setting_names_present": auth_vars,
                    "auth_flag_in_command": bool(rc3 == 0 and re.search(r"--auth\b|--requirepass", args_out)),
                    "noauth_flag_in_command": bool(rc3 == 0 and re.search(r"--noauth\b", args_out))})
        else:
            res["notes"].append("docker is installed but not running or not reachable: containers not checked")
    else:
        res["notes"].append("docker not installed: containers not checked")
    listeners = []
    if shutil.which("lsof"):
        rc, out, _ = run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"], timeout=20)
        if rc in (0, 1):
            for l in out.splitlines()[1:]:
                parts = l.split()
                if len(parts) < 9:
                    continue
                proc, addr = parts[0], parts[8]
                m = re.match(r"^(?:\*|0\.0\.0\.0|\[::\]):(\d+)$", addr)
                if m:
                    listeners.append((proc, int(m.group(1))))
    elif shutil.which("ss"):
        rc, out, _ = run(["ss", "-ltnpH"], timeout=20)
        for l in out.splitlines():
            parts = l.split()
            if len(parts) >= 4:
                m = re.match(r"^(?:\*|0\.0\.0\.0|\[::\]):(\d+)$", parts[3])
                pm = re.search(r'users:\(\("([^"]+)"', l)
                if m:
                    listeners.append((pm.group(1) if pm else "?", int(m.group(1))))
    elif sys.platform.startswith("win") and shutil.which("netstat"):
        names = {}
        rc, out, _ = run(["tasklist", "/FO", "CSV", "/NH"], timeout=25)
        if rc == 0:
            for row in csv.reader(io.StringIO(out)):
                if len(row) > 1 and row[1].isdigit():
                    names[row[1]] = re.sub(r"(?i)\.exe$", "", row[0])
        rc, out, _ = run(["netstat", "-ano", "-p", "TCP"], timeout=25)
        for l in out.splitlines():
            parts = l.split()
            if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
                m = re.match(r"^(?:0\.0\.0\.0|\[::\]):(\d+)$", parts[1])
                if m:
                    listeners.append((names.get(parts[4], "pid %s" % parts[4]), int(m.group(1))))
    else:
        res["notes"].append("no lsof, ss or netstat found: listening ports not checked")
    seen = set()
    for proc, port in listeners:
        if (proc, port) in seen or not (RUNTIME_APP_PROCS.match(proc) or port in RUNTIME_DB_PORTS):
            continue
        seen.add((proc, port))
        res["listening_on_all_interfaces"].append({"process": proc, "port": port, "known_service": RUNTIME_DB_PORTS.get(port, "")})
    if sys.platform == "darwin" and os.path.exists("/usr/libexec/ApplicationFirewall/socketfilterfw"):
        rc, out, _ = run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=10)
        res["firewall"] = "enabled" if "enabled" in out.lower() else "disabled" if "disabled" in out.lower() else "unknown"
    elif sys.platform.startswith("win"):
        rc, out, _ = run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=15)
        res["firewall"] = "unknown" if rc != 0 else ("disabled on at least one profile" if re.search(r"(?i)\bOFF\b", out) else "enabled")
    elif shutil.which("ufw"):
        rc, out, _ = run(["ufw", "status"], timeout=10)
        res["firewall"] = "enabled" if "active" in out.lower() and "inactive" not in out.lower() else "disabled" if "inactive" in out.lower() else "unknown (needs root)"
    return res


LAST_TRACKED = ()     # the tracked file list of the last build_report(), for main()


def build_report(a, target):
    """Run every check and return (report, secret values seen). Shared by the normal scan and the gate."""
    global LAST_TRACKED
    rc, out, _ = run(["git", "-C", target, "rev-parse", "--show-toplevel"])
    is_git = rc == 0
    branch = commit = ""
    if is_git:
        branch = run(["git", "-C", target, "rev-parse", "--abbrev-ref", "HEAD"])[1].strip()
        commit = run(["git", "-C", target, "rev-parse", "--short", "HEAD"])[1].strip()
    files, tracked, ignored = list_files(target, is_git, a.mode)
    LAST_TRACKED = tracked
    all_files = files
    if a.mode == "changed":
        all_files, _, _ = list_files(target, is_git, "full")
    errors = []

    def phase(name, seconds, fn, default):
        if name in SKIP_SLOW_PHASES:
            errors.append({"part": name, "problem": "skipped: it did not finish in time"})
            return default
        beat("phase", name, seconds)
        try:
            return fn()
        except Exception as e:
            errors.append({"part": name, "problem": "stopped on unexpected input (%s)" % type(e).__name__})
            return default
        finally:
            beat()

    langs, frameworks, manifests = phase("stack detection", 90, lambda: detect_stack(target, all_files), ([], [], []))
    t = scan_tree(target, files, tracked, is_git, ignored)
    beat()
    secrets, leads, infra, pii, sensitive, gaps = t["secrets"], t["leads"], t["infra"], t["pii"], t["sensitive"], t["gaps"]
    ignored_fp = {s["fingerprint"] for s in t["ignored_secrets"]}

    history = {"status": "skipped"}
    if is_git and not a.no_history:
        failed = {"status": "failed: the history check stopped early", "secrets": [], "deleted_sensitive_files": [], "deleted_data_files": [],
                  "personal_data_in_history": [], "commits_seen": 0}
        if a.mode == "full":
            history = phase("git history", a.history_seconds + 180,
                            lambda: scan_history(target, t["present_fp"], a.history_seconds, tracked, ignored_fp=ignored_fp), failed)
        else:
            rev, scope = unpushed_range(target)
            secs = min(a.history_seconds, 45 if a.gate else a.history_seconds)
            history = phase("git history", secs + 180, lambda: scan_history(target, t["present_fp"], secs, tracked, rev, scope, ignored_fp), failed)
    hist_fp = {s["fingerprint"] for s in history.get("secrets", [])}
    for s in t["ignored_secrets"]:
        s["also_in_git_history"] = s["fingerprint"] in hist_fp

    dep_info = {}
    pkgs = phase("dependency manifests", 120, lambda: collect_packages(target, all_files, dep_info), [])
    dep_info.setdefault("direct", {})
    tools = {}
    if a.no_tools:
        for name in ("gitleaks", "semgrep", "osv-scanner", "osv-api", "npm-audit", "pip-audit"):
            tools[name] = {"status": "skipped", "detail": "--no-tools"}
        suspicious = suspicious_packages(dep_info["direct"], pkgs, online=False)
    else:
        tools["gitleaks"] = tool_gitleaks(target, is_git)
        tools["semgrep"] = tool_semgrep(target)
        tools["osv-scanner"] = tool_osv(target)
        if tools["osv-scanner"]["status"] != "ran":
            tools["osv-api"] = tool_osv_api(target, all_files, pkgs)
        tools["npm-audit"] = tool_npm_audit(target, all_files)
        tools["pip-audit"] = tool_pip_audit(target, all_files)
        suspicious = suspicious_packages(dep_info["direct"], pkgs, online=True)
    gaps["dependency_manifests_not_checked"] = (dep_info.get("not_checked") or [])[:60]
    gaps["removed_office_or_archive_files_in_history_not_inspected"] = history.get("binary_files_not_inspected") or []
    lookup = next((tools[k]["status"] for k in ("osv-scanner", "osv-api") if tools.get(k, {}).get("status") == "ran"), None)
    by_eco = {}
    for pk in pkgs:
        by_eco[pk["ecosystem"]] = by_eco.get(pk["ecosystem"], 0) + 1
    inventory = {"packages_read": len(pkgs), "by_ecosystem": by_eco,
                 "copied_libraries": sorted({"%s (%s %s)" % (pk["manifest"].replace(" (copied library)", ""), pk["name"], pk["version"])
                                             for pk in pkgs if pk["manifest"].endswith("(copied library)")})[:60],
                 "advisory_lookup": "ran" if lookup else "not run: no advisory was looked up for any of these (say so in the report)"}

    runtime = {"status": "skipped", "detail": "--no-runtime"} if a.no_runtime else phase("local runtime", 120, local_runtime, {"status": "failed"})
    hygiene = phase("hygiene", 90, lambda: hygiene_checks(target, all_files, tracked, is_git, manifests), [])
    gaps["scanner_parts_that_did_not_finish"] = errors
    for e in dep_info.get("end_of_life", []):
        hygiene.append({"severity": "medium", "what": "%s: %s" % (e["file"], e["what"])})

    eps = t["entry_points"]
    eps.sort(key=lambda e: (e["in_test_or_docs"], {"none": 0, "elsewhere in file": 1, "in handler": 2}.get(e["auth_check_visible"], 1),
                            "admin-like" not in e["flags"], e["file"], e["line"]))
    live = [e for e in eps if not e["in_test_or_docs"]]
    ep_summary = {"total": len(live), "in_test_or_docs_not_listed": len(eps) - len(live)}
    for e in live:
        k = e["auth_check_visible"] if e["auth_check_visible"] in ("in handler", "elsewhere in file", "none") else "not checked (handler in another file)"
        ep_summary[k] = ep_summary.get(k, 0) + 1
    entry_points = {"summary": ep_summary, "items": live[:400], "truncated": max(0, len(live) - 400),
                    "note": "Every way in from outside that the scanner could find. 'auth_check_visible' is a hint about where a login / token / "
                            "signature check appears, not a verdict: 'in handler' can still be the wrong check, 'none' can be protected by global "
                            "middleware. The review must account for every row (see SKILL.md step 2)."}

    report = {
        "meta": {"target": target, "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "mode": a.mode, "git_repository": is_git, "branch": scrub(branch)[:120], "commit": commit,
                 "files_listed": len(files), "git_ignored_files_checked": len(ignored), "text_files_scanned": t["scanned"],
                 "scanner": "barunson-security-scan/scan.py " + SCANNER_VERSION},
        "stack": {"languages": langs, "frameworks": frameworks, "manifests": manifests},
        "references_to_load": references_for(frameworks, langs, all_files, leads, infra, pii),
        "context": dict(context_facts(target, is_git, not a.no_tools), **t["project_facts"]),
        "tools": {k: {x: y for x, y in v.items() if x != "findings"} for k, v in tools.items()},
        "hygiene": hygiene,
        "sensitive_files": sensitive,
        "secrets_in_current_files": secrets,
        "secrets_in_ignored_files": t["ignored_secrets"],
        "git_history": history,
        "personal_data": pii,
        "coverage_gaps": gaps,
        "dependency_findings": {k: tools[k].get("findings", []) for k in ("osv-scanner", "osv-api", "npm-audit", "pip-audit") if k in tools},
        "dependency_inventory": inventory,
        "suspicious_packages": suspicious,
        "tool_findings": {k: tools[k].get("findings", []) for k in ("gitleaks", "semgrep") if k in tools},
        "infrastructure_leads": infra,
        "local_runtime": runtime,
        "entry_points": entry_points,
        "code_leads": leads,
        "note": ("Leads are places to read, not confirmed vulnerabilities. Secret values and personal data are redacted; never print "
                 "the originals. Do not open files listed under personal_data: use --peek for a masked view if counts are not enough. "
                 "secrets_in_ignored_files are files git does not upload: they matter when the folder is copied, zipped, built into an image or read by a tool."),
    }
    decisions, warn = load_decisions(target, tracked)
    report["decisions"] = apply_decisions(report, decisions)
    if warn:
        report["decisions"]["warning"] = warn
    return report, t["secret_values"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", default=".")
    ap.add_argument("--out", help="write the full JSON here (the folder is created and made self-ignoring)")
    ap.add_argument("--mode", choices=["full", "changed"], default="full")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--no-tools", action="store_true", help="skip external scanners and every network lookup (fully offline)")
    ap.add_argument("--history-seconds", type=int, default=90)
    ap.add_argument("--no-runtime", action="store_true", help="skip the read-only check of this computer (open ports, docker, firewall)")
    ap.add_argument("--peek", metavar="FILE", help="show only the masked SHAPE of a data file (가/a/0), never its values")
    ap.add_argument("--gate", action="store_true", help="fast yes/no: exit 2 when a certain fact (live key, secret file, real customer data, malware package) blocks a push")
    ap.add_argument("--install-hook", action="store_true", help="install the gate as this repository's pre-push hook")
    ap.add_argument("--uninstall-hook", action="store_true")
    ap.add_argument("--probe-url", metavar="URL", help="passive check of a running site you operate (about 40 GET requests)")
    ap.add_argument("--i-operate-this-site", action="store_true", help="required with --probe-url")
    ap.add_argument("--check-report", metavar="FILE", nargs="+", help="lint a report (.md) and/or findings file (.json) before it is shared")
    ap.add_argument("--record-decision", metavar="KIND", help="record what the owner decided about one item: " + ", ".join(sorted(DECISION_KINDS)))
    ap.add_argument("--item", help="the item a decision is about, e.g. secret:<fingerprint>, pii:<content_id>, file:<path>, finding:<id>")
    ap.add_argument("--by", help="who decided")
    ap.add_argument("--until", help="YYYY-MM-DD: when the decision must be looked at again")
    ap.add_argument("--note", help="why (never put a secret or a customer's details here)")
    ap.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--progress-file", help=argparse.SUPPRESS)
    ap.add_argument("--skip-file", action="append", default=[], help=argparse.SUPPRESS)
    ap.add_argument("--skip-phase", action="append", default=[], help=argparse.SUPPRESS)
    a = ap.parse_args()
    reads_input = not (a.probe_url or a.record_decision or a.install_hook or a.uninstall_hook)
    if reads_input and not a.worker:
        sys.exit(supervise(sys.argv[1:], "The report could not be checked in time: treat it as NOT verified." if a.check_report else None))
    PROGRESS["path"] = a.progress_file
    SKIP_SLOW_FILES.update(a.skip_file)
    SKIP_SLOW_PHASES.update(a.skip_phase)
    if a.peek:
        beat("fatal", "peek", 60)
        peek(a.peek)
        return
    if a.check_report:
        beat("fatal", "check-report", 90)
        sys.exit(check_report(a.check_report))
    if a.probe_url:
        res = probe_url(a.probe_url, a.i_operate_this_site)
        text = json.dumps(res, ensure_ascii=False, indent=1)
        if a.out:
            try:
                safe_write(a.out, text)
            except UnsafePath as e:
                sys.exit(str(e))
        print(text)
        return

    target = os.path.abspath(a.target)
    if not os.path.isdir(target):
        sys.exit("target is not a directory: %s" % target)
    harden_git(target)
    if a.record_decision:
        record_decision(target, a.record_decision, a.item, a.by, a.until, a.note)
        return
    if a.install_hook or a.uninstall_hook:
        install_hook(target, remove=a.uninstall_hook)
        return
    if a.gate:
        a.no_tools = a.no_runtime = True   # the gate must be fast and offline; the full scan does the rest

    report, secret_values = build_report(a, target)
    if a.gate:
        blockers, waived = gate_blockers(report)
        if a.out:
            report["gate"] = {"blockers": blockers, "waived_by_decision": waived}
        code = print_gate(report, blockers, waived)
        if not a.out:
            sys.exit(code)
    prev = None
    if a.out:
        why = path_problem(target, a.out, LAST_TRACKED)
        if why:   # a scan file that is committed, or reached through a link, is repository content: never read it, never write through it
            if "link" in why:
                sys.exit("refusing to write %s: %s. Remove the link or choose another --out." % (a.out, why))
            report["changes_since_last_scan"] = {"comparable": False, "note": "The existing scan file was not used for comparison: %s." % why}
        elif os.path.isfile(a.out):
            try:
                with open(a.out, encoding="utf-8") as fh:
                    prev = loads(fh.read(60_000_000))
            except (OSError, ValueError):
                prev = None
    if isinstance(prev, dict) and prev.get("meta"):
        report["changes_since_last_scan"] = compare_scans(prev, report)
    # last line of defence: no secret value the scan saw may appear anywhere in what it writes
    text = hide_known_secrets(json.dumps(report, ensure_ascii=False, indent=1), secret_values)
    if a.out:
        out_dir = os.path.dirname(os.path.abspath(a.out))
        gi = os.path.join(out_dir, ".gitignore")
        sheet = None
        try:
            if os.path.basename(out_dir) == ".security-scan" and not os.path.lexists(gi):
                safe_write(gi, "*\n", inside=target)
            safe_write(a.out, text, inside=target)
            if report["entry_points"]["items"] and not a.gate:
                sheet = os.path.join(out_dir, "entry-points.md")
                write_entry_point_sheet(sheet, report["entry_points"], report["meta"], secret_values, inside=target)
        except UnsafePath as e:
            sys.exit(str(e))
        if a.gate:
            sys.exit(code)
        history, pii, secrets, gaps, leads, runtime = (report["git_history"], report["personal_data"], report["secrets_in_current_files"],
                                                       report["coverage_gaps"], report["code_leads"], report["local_runtime"])
        sev = lambda items, s: sum(1 for i in items if i.get("severity_hint", i.get("severity")) == s)
        summary = {
            "written_to": os.path.abspath(a.out),
            "entry_point_sheet": sheet,
            "stack": report["stack"]["frameworks"], "languages": report["stack"]["languages"],
            "references_to_load": report["references_to_load"],
            "context": report["context"],
            "tools": {k: v["status"] for k, v in report["tools"].items()},
            "counts": {
                "sensitive_files": len(report["sensitive_files"]),
                "secrets_current_critical_or_high": sev(secrets, "critical") + sev(secrets, "high"),
                "secrets_current_other": len(secrets) - sev(secrets, "critical") - sev(secrets, "high"),
                "secrets_in_git_ignored_files": len(report["secrets_in_ignored_files"]),
                "secrets_in_git_history": len(history.get("secrets", [])),
                "deleted_sensitive_files_in_history": len(history.get("deleted_sensitive_files", [])),
                "files_with_personal_data": len(pii),
                "files_with_personal_data_served_publicly": sum(1 for x in pii if x.get("served_publicly")),
                "files_with_personal_data_git_ignored": sum(1 for x in pii if x.get("git_ignored")),
                "personal_data_in_git_history": len(history.get("personal_data_in_history", [])),
                "deleted_data_files_in_history": len(history.get("deleted_data_files", [])),
                "coverage_gaps": {k: len(v) for k, v in gaps.items() if v},
                "dependency_findings": {k: len(v) for k, v in report["dependency_findings"].items()},
                "suspicious_packages": len(report["suspicious_packages"]["findings"]),
                "tool_findings": {k: len(v) for k, v in report["tool_findings"].items()},
                "infrastructure_leads": len(report["infrastructure_leads"]),
                "entry_points": report["entry_points"]["summary"],
                "code_leads": {k: v["count"] for k, v in leads.items()},
                "hygiene_notes": len(report["hygiene"]),
                "decisions": {k: (len(v) if isinstance(v, list) else v) for k, v in report["decisions"].items() if k not in ("note",)},
                "local_runtime": {"status": runtime.get("status"),
                                  "containers_with_public_ports": len(runtime.get("docker_containers_with_public_ports", [])),
                                  "servers_on_all_interfaces": len(runtime.get("listening_on_all_interfaces", [])),
                                  "firewall": runtime.get("firewall")},
            },
            "git_history_status": history.get("status"), "git_history_scope": history.get("scope"),
        }
        if "changes_since_last_scan" in report:
            ch = report["changes_since_last_scan"]
            summary["changes_since_last_scan"] = {"previous_scan_at": ch.get("previous_scan_at"), "comparable": ch.get("comparable"),
                                                  "new": {k: len(v) for k, v in ch.get("new", {}).items()},
                                                  "gone": {k: len(v) for k, v in ch.get("gone", {}).items()}}
        print(json.dumps(summary, ensure_ascii=False, indent=1))
    else:
        print(text)


if __name__ == "__main__":
    main()
