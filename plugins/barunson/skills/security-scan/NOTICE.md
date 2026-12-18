# Notice

This skill is based on **vibe-security** by Chris Raroque
(https://github.com/raroque/vibe-security-skill), MIT License. See `LICENSE-vibe-security`.

Taken from vibe-security 1.0 (unchanged unless noted):
`references/secrets-and-env.md`, `database-security.md`, `authentication.md`,
`deployment.md`, `data-access.md`; and, with sections appended for this skill and marked as
such, `payments.md` (Korean payment providers), `rate-limiting.md` (SMS, lookups, OTP),
`mobile.md` (native configuration) and `ai-integration.md` (personal data and LLMs).

Ideas, not text, were taken from: Anthropic `claude-code-security-review` (excluding
low-value findings), Trail of Bits `fp-check` (verification gates), and AgriciDaniel `pya`
(reporting which tools actually ran, treating the repository as untrusted input).

Everything else (`SKILL.md`, `scripts/scan.py`, and the other reference files) was written
for this skill.

Version 3.0 added `mcp-and-agents.md`, `files-uploads-and-storage.md`, `legacy-stacks.md`,
`safety-measures-checklist.md`, `owner-console-checklist.md`, `scanner-guide.md` and
`fixing.md` (the last two hold detail moved out of `SKILL.md`). The legal rows in
`safety-measures-checklist.md` summarise 「개인정보의 안전성 확보조치 기준」
(개인정보보호위원회고시 제2026-9호) and 정보통신망법 제50조 as read in December 2026; they are a
review aid, not legal advice, and must be re-checked when the notice is revised.

What the scanner contacts, and with what, is listed in the README ("외부로 나가는 정보") and in
`dependencies-and-supply-chain.md` ("What leaves the machine"): api.osv.dev (public package
names and versions), registry.npmjs.org and pypi.org (public direct-dependency names), GitHub
through the user's own `gh` login (repository visibility), and, only with `--probe-url`, the
site the user names. `--no-tools` turns all of it off.
