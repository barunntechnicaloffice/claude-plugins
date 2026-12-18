# Dependencies and supply chain

AI assistants pick library versions from memory, so vibe-coded projects routinely start life on
versions with published vulnerabilities, and sometimes on packages that do not exist.

## Reading the scan output

`dependency_findings` comes from whichever source ran: `osv-scanner` (installed tool), `osv-api`
(the built-in lookup against the public OSV.dev database), `npm-audit`, `pip-audit`.

- `version_is_exact: false` means the version came from a range in `package.json` (`^4.17.1`)
  because no lockfile exists; the installed version may be newer. Say so, and report the missing
  lockfile.
- If every source is `skipped` or `failed`, dependency security was **not checked**. Say that in
  the report; do not write "no vulnerable dependencies".
- The built-in lookup reads: npm (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`,
  `pnpm-lock.yaml`, text `bun.lock`, pinned `package.json`), PyPI (`requirements*.txt`,
  `poetry.lock`, `uv.lock`, `Pipfile.lock`, pinned `pyproject.toml`), Packagist
  (`composer.lock`), Maven (`pom.xml` with `${property}` versions, `build.gradle(.kts)`,
  `gradle.lockfile`), Go (`go.mod`, including the Go version itself), RubyGems
  (`Gemfile.lock`), NuGet (`packages.lock.json`, `*.csproj`, `packages.config`,
  `Directory.Packages.props`), crates.io (`Cargo.lock`), Pub (`pubspec.lock`).
  `tools.osv-api.packages_by_ecosystem` shows how many it read from each: put that in the
  coverage table (offline: `dependency_inventory.by_ecosystem`).
- `coverage_gaps.dependency_manifests_not_checked` lists manifests it recognised but could not
  turn into versions: a `pom.xml` whose versions come from a parent or BOM, Gradle files with
  variables or dynamic versions, a `Gemfile`/`Cargo.toml`/`pubspec.yaml` without its lockfile,
  CocoaPods, Swift packages, conda, a binary `bun.lockb`. Those dependencies were **not
  checked**; say so, and give the one command that produces a lockfile
  (`gradle dependencies --write-locks`, `bundle lock`, `cargo generate-lockfile`).
- `copied_into_repo: true` is a browser library that was copied into the repository (an old
  `jquery-1.12.4.min.js`, Bootstrap, AngularJS, CKEditor), recognised by file name or banner.
  No package manager will ever update it. Report it like any advisory; the fix is replacing
  the file. Only well-known libraries are recognised: other copied files are not checked.
- Maven/Gradle without a lockfile shows only what the project declares, not what those
  libraries pull in. The most exploited Java flaws (Log4j, Spring, Struts, Jackson,
  commons-collections) often arrive that way: say that transitive dependencies were not
  checked.

## Triage

Dozens of advisories overwhelm a non-developer. Group and rank instead of listing everything:

1. **Known-malicious packages** (`known_malicious_package: true`, `MAL-` ids): Critical. The
   package itself is malware. Treat the machine that installed it and every secret on it as
   compromised: remove the package, rotate keys.
2. **Critical/High advisories in direct dependencies** of code that faces the internet (web
   framework, auth library, database driver, file/image parser, template engine). Read the
   advisory summary and say in one line what it allows.
3. Everything else: one summary line with counts ("그 외 보통 12건, 낮음 5건: 일괄 업데이트 권장").

Give the fix as a command the reader can run or hand to their AI assistant, with the first
fixed version: `npm install next@<fixed>`; `pip install "django>=<fixed>"`. A major-version jump
can break the app: say so and suggest testing after the upgrade.

Do not run `npm audit fix --force`, and do not upgrade anything yourself during a scan.

## Package names invented by AI (slopsquatting) and typosquats

Check each direct dependency name. Suspicious signs:

- A name one character away from a famous package (`reqeusts`, `expres`, `lodahs`, `python-jwt`
  vs `pyjwt`, `colourama`).
- A plausible-sounding package you do not recognise that the code imports for a common task.
  AI assistants invent such names, and attackers register them.
- An unscoped package whose name looks like an internal company module (dependency confusion).
- `git+https://`, tarball URLs or `file:` entries pointing at unknown accounts.

The scanner does the first pass for npm and PyPI direct dependencies (`suspicious_packages`):

| `reason` | Meaning | What to do |
|---|---|---|
| one typo away from a well-known package | Name comparison, offline | Check what the code imports. A real, different package (`preact`) is fine; a misspelling is 🛑 until removed. A package in the manifest is installed, and its install scripts run, whether or not anything imports it: "nothing imports it" does not clear it |
| not found on the public registry | The registry answered "no such package" | 🛑 until explained: either a private package (then its registry must be configured, and the name should be scoped or reserved so nobody else can register it: dependency confusion) or a name an AI assistant made up (remove it before someone registers it) |
| first published less than 90 days ago | Registry metadata | "개발자 확인 필요": who publishes it, is it the package the author meant |

`status: "offline name check only"` means the registry was not asked (`--offline`). Private
packages are never asked about. For other ecosystems (Maven, Go, NuGet, RubyGems…) nothing is
asked: check unfamiliar names by hand and say this part was manual.

When you cannot confirm a suspicious name, list it under "개발자 확인이 필요한 항목" with the
reason, and ask the user to look the package up on npmjs.com / pypi.org (age, downloads,
repository).

`hygiene` also reports: versions that accept anything (`*`, `latest`, `>=`), dependencies
installed from a git URL or tarball without a pinned commit, `--extra-index-url` (pip takes
whichever index has the higher version, so a public package can replace a private one),
`--trusted-host` / `http://` indexes, `.npmrc` with `strict-ssl=false`. These are 🔷 by
default and 🔶 when the unpinned source is outside the team's control.

## Install-time scripts

`preinstall` / `postinstall` / `prepare` scripts in the project's own `package.json` that
download and execute something (`curl | sh`, `node -e`, base64 blobs) are how supply-chain worms
spread. Report as High and do not run them. For Python, look at `setup.py` doing network or
subprocess work.

## Lockfiles and pinning

- A committed lockfile (`package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`,
  `uv.lock`) makes every install identical. Missing lockfile: Medium.
- A lockfile listed in `.gitignore` is the same problem. So is a lockfile that does not
  cover what the manifest declares (hint: `dependency_inventory.packages_read` lower than
  `suspicious_packages.direct_dependencies_checked`) and code that imports a package the
  manifest does not declare: Medium.
- `requirements.txt` without `==` versions: Low to Medium.
- A lockfile whose `resolved` URLs point somewhere other than the official registry: High, ask.

## Abandoned or end-of-life runtimes

Note (Low) a runtime or framework major version that no longer receives security fixes when the
manifest states it (`"node": "14"`, `python_requires = "3.7"`, Django 2.x, Next.js 12, PHP 7).
The scanner notes end-of-life .NET targets under `hygiene` and checks the Go version in
`go.mod` against advisories for the Go standard library. For a runtime that faces the internet
and is years out of support (PHP 5, .NET Framework 4.5, Java 7, Node 10), raise it to 🔷:
known flaws in it will never be fixed.

## Optional deeper tools

If the user wants stronger coverage, these free tools are picked up automatically once
installed (`brew install gitleaks osv-scanner semgrep`): gitleaks (secrets across full history),
osv-scanner (all lockfile types, transitive dependencies), semgrep (data-flow code rules).
Offer them; never install software during a scan without the user's agreement.

## What leaves the machine

The built-in lookup sends public package names and versions to api.osv.dev, and the names of
npm/PyPI direct dependencies to registry.npmjs.org / pypi.org (to learn whether they exist and
when they were first published). Nothing else: no code, no file paths, no repository name.

Packages that look internal are **not sent** to either: company npm scopes, any scope that
`.npmrc` / `.yarnrc.yml` maps to its own registry, a lockfile `resolved` URL outside the
public registry, every package from a Python requirements file or project that configures
another index (`--index-url`, `--extra-index-url`, a Poetry/uv source), Go modules on
unfamiliar hosts, Cargo crates from another registry, NuGet packages when a private feed is
configured. `npm audit` is skipped when the lockfile contains them, because internal package
names are company information. The count appears as `private_packages_not_sent`; say in the
coverage table that those packages were not checked against public advisories.

Repository visibility is asked from GitHub through the `gh` CLI only when the remote is
github.com and `gh` is installed (the repository's own host, the user's own login).
`--offline` (`--no-tools`) switches all of the above off.
