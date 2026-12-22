# DECISIONS.md — Architecture Decision Records

Format: ADR-NNN — Status (accepted/rejected/superseded) · Context · Decision · Consequences.
Only decisions actually made are listed. Nothing here is speculative.

---

## ADR-001 — Python 3.14 + async httpx stack

- **Status**: accepted (2026-12-22)
- **Context**: Tool must probe many targets concurrently, follow redirects, parse HTML, POST to
  vuln APIs. Environment has Python 3.14.10, no system pip, Node 22 also present.
- **Decision**: Python package with `httpx[http2]` (async), `beautifulsoup4` + `lxml` for parsing.
  Node rejected — Python dominates security-tooling ecosystem (stdlib parsing, bandit/mypy/pytest
  all Python-native), and the QA toolchain is Python-only (one toolchain, not two).
- **Consequences**: single venv, single `check.sh`, uniform typing story. HTTP/2 available for
  faster probing.

## ADR-002 — Local venv, sudo never required

- **Status**: accepted (2026-12-22)
- **Context**: System pip absent. User offered sudo password for installs.
- **Decision**: All installs via `.venv` bootstrapped with `python3 -m venv` (ensurepip works —
  verified). `sudo` is policy-denied in `opencode.json`. User password is **not stored anywhere**.
- **Consequences**: no privilege escalation risk from agent activity; project fully self-contained
  in `~/tools/webprobe/`. To lift: edit `policies` in `opencode.json`.

## ADR-003 — Split run modes: `safe` vs `full`

- **Status**: accepted (2026-12-22)
- **Context**: User's site is in development but production also exists. Full payload testing on
  prod risks data/user impact.
- **Decision**: `--mode safe` = read-only recon (status, tech, CVE, crawl, header/SSL/CORS/leak
  audit) — prod-safe. `--mode full` = adds XSS/SQLi/LFI/cmd-injection/stored-XSS/exposure payloads —
  dev/staging only. `--mode full --allow-prod` override exists with warning banner. User explicitly
  chose split runs (session Q&A 2026-12-22).
- **Consequences**: two test matrices documented in spec; report records which mode ran.

## ADR-004 — No destructive SQL payloads (default)

- **Status**: accepted (2026-12-22)
- **Context**: User asked to remove guardrails for full coverage.
- **Decision**: Error/boolean/time-based confirmation already proves full DB compromise — same
  severity in report, zero data risk. `DROP/DELETE/UPDATE/TRUNCATE` payloads excluded even in
  `--mode full`. Escape hatch `--unsafe-destructive` flag (off by default, warning banner) reserved
  for explicit user request. User accepted this framing (session Q&A 2026-12-22).
- **Consequences**: report states "destructive capability confirmed, payloads not executed" —
  auditable, reversible, prod-safe even if mode flag misused.

## ADR-005 — Stored XSS: unique markers + auto-cleanup attempt

- **Status**: accepted (2026-12-22)
- **Context**: Stored XSS must insert payloads into the user's DB. User chose auto-cleanup.
- **Decision**: payload embeds `XSSTEST_<epoch>_<rand>` marker; after verification tool attempts
  cleanup only for its own marker entries (delete endpoint discovery: same-page controls, REST
  `DELETE` pattern, id in fetched page). Un-cleanable entries listed in report under
  `NEEDS_MANUAL_CLEANUP` with exact marker for DB grep. Never touches non-marker entries.
- **Consequences**: test data may partially persist — documented in report header in full mode.

## ADR-006 — Crawl: depth 5, same-origin, hard caps

- **Status**: accepted (2026-12-22)
- **Context**: User chose depth 5 for maximum endpoint discovery. SSRF/cross-site risk and
  runaway crawling must be bounded.
- **Decision**: same-origin lock (OWASP A10), redirect cap 10 hops, max 300 pages / 1000 params
  default (CLI-adjustable), URL canonicalization + dedupe, depth tracked per queue item.
- **Consequences**: coverage scales with caps, request volume bounded and logged.

## ADR-007 — QA toolchain: ruff + mypy + pytest + bandit (nothing else)

- **Status**: accepted (2026-12-22)
- **Context**: No QA tools installed. Standards require lint, format, types, tests, security.
- **Decision**: `ruff` replaces black+flake8+isort+pyupgrade (one binary, faster). `mypy --strict`.
  `pytest`. `bandit` for static security. `types-PyYAML` added at gate verification — PyYAML is
  bandit's transitive dep used by foundation tests to parse frontmatter; strict mypy requires stubs. Rejected for now: `pylint` (overlaps ruff, slower),
  `semgrep` (ruleset heavy, needs config to be useful), `pip-audit` (valuable for dep CVEs —
  revisit at first release, ADR pending then), `pre-commit` (no remote push flow yet — `check.sh`
  is the gate).
- **Consequences**: 4 dev deps, one gate command, zero overlap.

## ADR-008 — Vuln lookup: OSV primary, NVD fallback

- **Status**: accepted (2026-12-22)
- **Context**: Need known CVEs for detected product+version. Both verified live 2026-12-22
  (HTTP 200). NVD unauthenticated ~5 req/30s; OSV keyless with batch `POST /v1/query`.
- **Decision**: batch OSV first (fast, keyless, ecosystem-agnostic); NVD only for products OSV
  misses (keyword search, throttled). Results merged, deduped by CVE id.
- **Consequences**: no API keys anywhere in repo; rate limiter mandatory for NVD (spec §3).

## ADR-009 — Least-privilege OpenCode configuration

- **Status**: accepted (2026-12-22)
- **Context**: Requested "least-privilege access". Config syntax must be verified, not guessed.
- **Decision**: project `opencode.json` with: `sudo *` denied (permission **and** hard policy per
  docs `tool.use` example), `rm -rf *` denied, `git push *` → ask, `external_directory *` → ask.
  Five role agents with narrow permission sets (QA/Deployment can't edit; Design/Architecture
  can't shell). Syntax verified against opencode.ai/docs `/config`, `/permissions`, `/agents`.
- **Consequences**: agent rules append after global rules (last match wins) — every agent file
  re-asserts the three restrictions as trailing rules so blanket `shell allow` can't override them.

## ADR-010 — Fingerprints embedded, not downloaded

- **Status**: accepted (2026-12-22)
- **Context**: Tech detection needs a rule DB. External DBs (Wappalyzer full) are large, churn,
  and add a network dependency at runtime.
- **Decision**: ~120 curated rules embedded as Python data in `techdetect.py`. Payloads and error
  signatures likewise embedded data (SOLID open/closed).
- **Consequences**: zero runtime downloads for detection; coverage grows by editing data lists
  (no control-flow changes, covered by tests).

## ADR-011 — Documentation set + role agents as foundation

- **Status**: accepted (2026-12-22)
- **Context**: Requested production-grade AI engineering environment before any feature code.
- **Decision**: `AGENTS.md` (standards+roles, auto-loaded), `MEMORY.md` (verified state,
  auto-loaded), `DECISIONS.md` (this file, reference), `WORKFLOWS.md` (handoffs, auto-loaded),
  `references/` (spec, API notes, audits, checklists), five `.opencode/agents/*.md` role agents
  with least-privilege permissions. Instructions field loads MEMORY+WORKFLOWS; references field
  exposes `references/`.
- **Consequences**: every session starts with state+process; deep detail on demand via references.

## Rejected / deferred (recorded to avoid re-litigating)

- **Ponytail, RTK**: do not exist in this environment (verified 2026-12-22) — cannot be audited or
  configured. Do not add without verifying availability first.
- **Cross-origin crawling**: rejected always (not your site, not your permission).
- **Stored-XSS skip or manual-only cleanup**: rejected — user chose auto-cleanup (ADR-005).
- **Coverage gate in `check.sh`**: deferred until first source module exists (no code to cover yet).
