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

## ADR-012 — Pipeline order, shared primary fetch, skip rules, concurrency

- **Status**: accepted (2026-12-22)
- **Context**: `references/spec.md` defines the stages but not their order, what they share, or
  how targets/requests are concurrent. Development needs a deterministic, testable pipeline.
- **Decision**: stage order `status → techdetect → exposure → cve → crawl → audit → (full only)
  xss → sqli → lfi → cmdinj`. Status performs the single **primary fetch** per target; its
  `FetchResult` snapshot + `StatusResult` are stored in the shared `StageContext.prior` and
  reused by techdetect/audit/xss-fallback (auxiliary requests — favicon, probe paths, crawl,
  payload probes — are separate and all logged). `DOWN`/`TIMEOUT` short-circuits the remaining
  stages for that target (recorded as skipped); `BLOCKED`/`ERROR` do not. Targets run
  concurrently via `asyncio.gather`; request concurrency = one global
  `asyncio.Semaphore(--threads, default 10)`. Stage instances are shared across concurrent
  targets and must not mutate instance state inside `run()`. `--cve-only` =
  `status + techdetect + cve` only; `--cve-only --no-cve` is a usage error (exit 2).
- **Consequences**: deterministic report ordering, bounded request volume (A10/DoS non-goal),
  no-cast typed data flow (mypy-strict friendly), one testable gating function
  (`pipeline.enabled_stages`).

## ADR-013 — Exit-code thresholds and prod-guard enforcement

- **Status**: accepted (2026-12-22)
- **Context**: spec §10 lists exit codes `0/1/2/3` but not what counts as "findings present",
  nor how the interactive prod-guard behaves without a TTY (CI, pipes).
- **Decision**: exit **1** iff ≥1 `Finding` with severity ≠ `info`, **or** ≥1 `CveFinding`,
  **or** a non-empty `NEEDS_MANUAL_CLEANUP` list; info-only observations → 0. Exit **2**:
  argparse/validation errors, `-o` resolving outside `reports/`, `--cve-only --no-cve`,
  prod-guard denial in a non-TTY run. Exit **3**: unhandled exception during the run or any
  report-write failure. Individual stage errors (e.g. "CVE lookup failed") are recorded in the
  report and do **not** change the exit code. Prod-guard runs after `status`, before payload
  stages: prod-looking = final 2xx **and** resolved IP `ipaddress.is_global` **and** host not
  `localhost`/`*.local`; on a TTY prompt y/N (default N); non-TTY without `--allow-prod` →
  message + exit 2 (fail closed).
- **Consequences**: CI-usable exit semantics; a misconfigured full-mode run against prod can
  never silently proceed.

## ADR-014 — SSL/TLS audit via stdlib socket handshake

- **Status**: accepted (2026-12-22)
- **Context**: spec §8 requires cert expiry, protocol versions, and chain issues. `httpx` does
  not expose the peer certificate; `cryptography`/`pyopenssl` would be new runtime dependencies
  (AGENTS.md minimal-deps rule — existing tools must suffice first).
- **Decision**: `webprobe/sslprobe.py` performs one TLS handshake with stdlib `ssl` + `socket`
  (host/port/timeout injected), wrapped in `asyncio.to_thread`. Extracts negotiated protocol,
  `notBefore`/`notAfter`, subject/SAN, and chain flags (expired, self-signed, hostname
  mismatch) from `getpeercert()`. Called only by the `audit` stage.
- **Consequences**: zero new dependencies; blocking call isolated to a thread; unit tests use
  canned `getpeercert()` dicts, the live handshake is an `integration`-marked test.

## ADR-015 — Exposure and info-leak probes run in both modes

- **Status**: accepted (2026-12-22)
- **Context**: apparent conflict — spec §3 puts exposure probes in **safe** mode (read-only GET,
  existence only) while ADR-003 lists "exposure payloads" among full-mode additions.
- **Decision**: these are two different things. Read-only existence probes (`/.git/config`,
  `/.env`, backups, …) and content-based info-leak scanning are **read-only recon → both
  modes** (spec §3; ADR-003 already lists "leak audit" in the safe set). "Exposure payloads" in
  ADR-003 means the request-mutating exposure tests — LFI/traversal and command injection —
  which remain **full-only** per spec §8.
- **Consequences**: safe mode stays strictly read-only; mode matrix in `architecture.md` §4 is
  the single gating reference.

## ADR-016 — Data in `webprobe/data/` subpackage (amends ADR-010 location detail)

- **Status**: accepted (2026-12-22)
- **Context**: ADR-010 decided embedded (not downloaded) data but named `techdetect.py` as its
  home. Actual volume (~120 fingerprints, XSS/SQLi/LFI/cmd payload classes, ~50 error
  signatures, leak regexes, probe paths) would bloat stage modules and mix data with stage
  control flow (SOLID-S/O).
- **Decision**: `webprobe/data/` package with `fingerprints.py`, `payloads.py`, `signatures.py`,
  `exposure_paths.py` — pure data constants, no logic; stage modules import them. ADR-010's
  core decision (embedded, zero runtime downloads) is **unchanged**; only the file location is
  amended.
- **Consequences**: extending coverage = editing data files (no control-flow edits); QA payload
  audits grep one package; stage modules stay small.

## ADR-017 — mmh3 in pure Python (no `mmh3` dependency)

- **Status**: accepted (2026-12-22)
- **Context**: spec §3 requires a favicon **mmh3** hash. Python has no MurmurHash3 in stdlib;
  the `mmh3` package is a C-extension runtime dependency, which AGENTS.md forbids without an
  ADR proving existing tools don't suffice — stdlib genuinely lacks it.
- **Decision**: `webprobe/hashutil.py` implements MurmurHash3 x86_32 (~40 lines), validated
  against published test vectors (empty input with seed 0 must yield 0; standard SMHasher
  strings). Hash convention: `mmh3(base64(icon_bytes))`, seed 0 — Shodan-compatible, so
  embedded hash fingerprints stay cross-checkable against public datasets.
- **Consequences**: zero new dependencies; one small, vector-tested module; convention documented
  so fingerprint authors hash identically.

## ADR-018 — Spec §6/§7/§10 interpretation details

- **Status**: accepted (2026-12-22)
- **Context**: several spec details are underspecified but must be pinned before Development.
- **Decision** (each lettered item is binding):
  - **(a)** Stored-XSS "writable field" = `text|search|email|url|tel` inputs, `<textarea>`,
    `<select>` — excludes password/file/hidden/button/checkbox/radio (values not persisted as
    free text).
  - **(b)** `--post` gates POST requests in `xss`/`sqli` (GET always tested); skipped POST
    fields are listed in `ProbeResult.untested`. The crawl stage is GET-only in both modes
    (read-only recon) — form *submission* happens only in payload stages.
  - **(c)** `--no-time-based` disables the SQLi time branch **and** skips `cmdinj` (it is
    time-based only), recorded as a skip reason.
  - **(d)** Boolean thresholds (10% length delta / 0.90 similarity) are `RunConfig` fields, not
    CLI flags — spec §10's CLI is exhaustive; new flags require Design.
  - **(e)** `--threads` maps to a global asyncio request-concurrency semaphore (no OS
    threads); similarity metric = stdlib `difflib.SequenceMatcher.ratio()`.
  - **(f)** Info-leak scan surface = primary response body + exposure-probe response bodies
    (crawl pages are scanned for links/params only; bodies are not retained — memory bound).
  - **(g)** Open-redirect probe origin = `https://webprobe.invalid/` (RFC 2606 `.invalid` —
    never resolves, no third-party contact). Favicon fetch is same-origin only.
- **Consequences**: no silent behavior invention; every item has a direct unit test.

## ADR-019 — Status classification gap: `ERROR` for reachable non-blocked 4xx / redirect-cap

- **Status**: accepted (2026-12-22)
- **Context**: spec §2 defines LIVE/REDIRECT/DOWN/TIMEOUT/BLOCKED but is silent on a final 404
  (or 400/405/…) and on a redirect chain that never reaches 2xx within 10 hops. Every response
  must classify (report tables are keyed on it).
- **Decision**: add classification value `ERROR` = server reachable, final status not 2xx, not
  blocked, not 5xx (i.e. other 4xx), or redirect cap/loop exceeded before any non-3xx final.
  Precedence: transport errors → `TIMEOUT`/`DOWN` (DNS/conn/5xx) → blocked statuses
  (401/403/429/999) or WAF signature → `BLOCKED` → 2xx → `REDIRECT`/`LIVE` → everything else
  `ERROR`. `final_status` + `StatusResult.note` carry the detail (e.g. "redirect cap exceeded
  at hop 10").
- **Consequences**: all responses classifiable; `ERROR` is report-visible, so Design should
  fold it into spec §2 at the next spec revision (flagged in the Architecture→Development
  handoff).

## ADR-020 — Fetcher audit metadata params + status stage owns PriorResults.primary

- **Status**: accepted (2026-12-22, parent adjudication of QA M1 finding 3)
- **Context**: QA review found a contract gap: architecture §3 `Fetcher` request methods have no
  `param`/`payload`/`body` audit parameters, so `fetcher.py` hardcodes `param=None/payload=None`
  in every AuditRecord — violating A09 (audit trail must show injected payloads) for all M2+
  payload stages. Separately, ADR-012 requires the single primary fetch snapshot in
  `StageContext.prior.primary`, but nothing writes it (pipeline defers to the status stage, which
  does not exist yet).
- **Decision**: (a) `Fetcher` protocol methods (`get`/`post_form`/`post_json`) gain optional
  audit-metadata parameters — `param: str | None`, `payload: str | None`, `body: str | None` —
  threaded into the emitted `AuditRecord` (defaults None keep M1 behavior byte-identical).
  (b) The status stage, as its first action, writes `ctx.prior.primary` directly (channel
  per ADR-012; not routed through `StageResult`). Architecture §3/§6.3 amended by this ADR.
- **Consequences**: M2 implements both; A09 complete for XSS/SQLi/LFI/cmdi stages; M1 tests
  unchanged (defaults preserve behavior).

## ADR-021 — Fetcher explicit headers + CORS/origin probes + CVE ecosystem data

- **Status**: accepted (2026-12-22)
- **Context**: the audit stage must send an `Origin` header for CORS probes and test
  open-redirect parameters with a controlled `Referer`; the narrow `Fetcher` protocol
  (ADR-012/§3) carried no headers. ADR-016 also placed all detection data in
  `webprobe/data/`, but the OSV ecosystem map is product→ecosystem data that belongs
  there alongside fingerprints/payloads/signatures.
- **Decision**: (a) `Fetcher.get/post_form/post_json` gain optional `headers:
  Mapping[str, str] | None`, forwarded to the single httpx request; defaults None keep
  M1 behavior byte-identical. Audit gains CORS/origin probes using `Origin: https://webprobe.invalid/`
  (RFC 2606, never resolved). (b) Add `webprobe/data/cve_ecosystems.py` (pure data) mapping
  detected products to OSV ecosystems, with an explicit "no ecosystem" case for servers
  that fall through to the NVD keyword fallback (ADR-008).
- **Consequences**: report schema unchanged (no new `Report`/finding fields); A09 audit
  still records URL/method/status/body; one new pure-data module. No new dependencies.

## ADR-022 — M2 stage implementation: report package, no-tech CVE, TLS scope, atomic writes

- **Status**: accepted (2026-12-23)
- **Context**: M2 implements the architecture's 28 modules. Four choices were needed beyond the
  existing ADRs and had no approved spec text: how the report writers package dispatches, what a
  CVE stage does when no tech was detected, when TLS probing is meaningful, and how the three
  report writes are ordered/failed.
- **Decision**: (a) `webprobe/report/` is a package with `write_all(report, out_dir)` writing
  JSON, HTML, then terminal (terminal is last and pure stdout); JSON and HTML are written before
  terminal so a terminal failure still leaves artifacts, and any write failure exits 3 with one
  stderr line (ADR-013). (b) `CveStage` returns `ok=True` with an empty `CveResult` when
  `ctx.prior.tech` is empty — "nothing to look up" is a successful no-op, not a stage error
  (the previous `ok=False` made every no-tech target show a cve failure in report.json). (c)
  TLS probing runs only for `https` primaries; an `http` primary gets no TLS handshake finding
  (otherwise every http target would report a bogus TLS failure). (d) Report writing is atomic
  per call: `write_all` writes JSON then HTML then terminal; a failure propagates and cli exits 3
  without claiming success.
- **Consequences**: report schema unchanged; no new dependencies; `check.sh` stays the gate.
  Exit 1 still fires on LOW findings per ADR-019 (verified on the local e2e page).

## Rejected / deferred (recorded to avoid re-litigating)

- **Ponytail, RTK**: do not exist in this environment (verified 2026-12-22) — cannot be audited or
  configured. Do not add without verifying availability first.
- **Cross-origin crawling**: rejected always (not your site, not your permission).
- **Stored-XSS skip or manual-only cleanup**: rejected — user chose auto-cleanup (ADR-005).
- **Coverage gate in `check.sh`**: deferred until first source module exists (no code to cover yet).
- **`--unsafe-destructive` payload data**: deferred — spec §11 lists destructive SQL as a
  non-goal; v0.1 parses the flag and prints the warning banner but ships **no** destructive
  payloads until an explicit user request (ADR-004).
- **Subdomain-takeover hints (dangling CNAME)**: appears only in `references/original-plan.md`;
  `references/spec.md` supersedes the original plan where they differ and does not include it —
  out of scope for v0.1 (not an ADR; recorded here to prevent scope creep).
