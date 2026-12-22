# AGENTS.md — webprobe Engineering Foundation

> Loaded automatically in every session. State lives in `MEMORY.md`, rationale in
> `DECISIONS.md`, process in `WORKFLOWS.md`, verified detail in `references/`.

## What this project is

`webprobe` — async CLI that takes a list of domains/subdomains/endpoints and reports:

1. **Live status** — HTTP status, redirect chains, latency, classification (LIVE/REDIRECT/DOWN/TIMEOUT/BLOCKED)
2. **Tech stack** — ~120 embedded fingerprints over headers, cookies, HTML/JS, paths, favicon hash
3. **Known vulns** — OSV.dev (primary) + NVD (fallback) CVE lookup for detected product+version
4. **Security testing** — XSS (reflected + stored), SQLi (error/boolean/time/UNION), LFI, command
   injection (time-based), open redirect, exposure sweep, info leaks, CORS/header/SSL audit
5. **Reports** — colored terminal, `report.json`, self-contained `report.html`

Run modes: `--mode safe` (read-only recon, prod-safe) and `--mode full` (all payloads, dev/staging).
Full spec: `references/spec.md`.

## Layout

```
webprobe/          # package source (one module per pipeline stage)
tests/             # pytest suite
references/        # verified project knowledge (spec, APIs, audits, checklists)
.opencode/agents/  # five role agents (design, architecture, development, qa, deployment)
opencode.json      # least-privilege permissions + policies + instructions
check.sh           # all five quality gates — single entry point
```

## Stack (fixed — see DECISIONS.md before changing)

Python 3.14, `httpx[http2]` async, `beautifulsoup4`+`lxml` parsing. Dev-only QA tools:
`ruff` (lint+format), `mypy` (strict), `pytest`, `bandit`. No other dependencies without an ADR.

## Standards (enforceable — enforced by `./check.sh`)

### SOLID
- **S**ingle responsibility: one pipeline stage per module (`status`, `techdetect`, `cve`, `crawl`,
  `xss`, `sqli`, `exposure`, `report`). No module does two stages.
- **O**pen/closed: fingerprint rules, payloads, and error signatures are *data* (lists/dicts), not
  `if` chains — extending coverage never edits control flow.
- **L**iskov: stages implement the same `async def run(target, ctx) -> StageResult` contract.
- **I**nterface segregation: stages depend on a narrow `Fetcher` protocol, never the full client.
- **D**ependency inversion: modules accept client/config via constructor injection; no module
  constructs its own `httpx.AsyncClient` except `fetcher.py`.

### OWASP (mapped to this codebase)
- **A01 Broken access / A02 Crypto**: none in scope (client-side tool); no secrets in repo, no
  `.env` committed, API access is keyless (verified OSV/NVD).
- **A03 Injection**: our *test payloads* are data files; never `eval`/`exec`/`shell=True`/f-string SQL.
- **A04 Insecure design**: split safe/full modes; destructive payloads excluded by design (ADR-004).
- **A05 Misconfiguration**: least-privilege `opencode.json`; `sudo` hard-denied by policy.
- **A06 Vulnerable components**: deps pinned via ranges in `pyproject.toml`; QA tools dev-only.
- **A07 Auth failures**: N/A (no auth surface).
- **A08 Data integrity**: report files written only under `reports/` (git-ignored).
- **A09 Logging failures**: every payload sent is recorded in `report.json` (audit trail).
- **A10 SSRF**: crawl locked to same-origin (ADR-006); redirects capped at 10 hops.
- **A11/A12**: covered by bandit gate + `check.sh`.

### Accessibility (applies to `report.html` — WCAG 2.2 AA)
- Semantic landmarks (`<main>`, `<table>` with `<th scope>`), `lang` attribute, skip-link,
  keyboard-reachable expandable findings, contrast ≥ 4.5:1, no color-only severity
  (icon + text label too), works without JS for core content (JS only enhances).
- Checklist: `references/owasp-a11y-checklist.md` — QA verifies every item before handoff.

### Testing
- Unit tests: no network (mock `Fetcher`). Integration tests: marked `@pytest.mark.integration`.
- Target ≥ 80% line coverage once source exists (gate: add `--cov` to `check.sh` at first release).
- Every bug fix ships a regression test. Every stage module has tests before QA handoff.

### Linting / formatting / typing
- `ruff format` + `ruff check` (rules in `pyproject.toml`) — zero warnings policy.
- `mypy --strict` — zero errors, no `type: ignore` without a comment explaining why.

### Security
- `bandit` full coverage, no skips in `bandit.yaml`.
- `sudo *` → denied by permission rule **and** hard policy. Never needed (ADR-002).
- Never commit: `.env`, reports containing target data, session logs.
- Payload rules: no destructive SQL (`DROP/DELETE/UPDATE/TRUNCATE`), no file-write payloads,
  no cross-origin crawling — even in `--mode full`. Escape hatch `--unsafe-destructive` requires
  explicit user request + warning banner (ADR-004).

## Quality gate

```sh
./check.sh    # ruff format → ruff lint → mypy → bandit → pytest
```

**All five must pass before any role handoff, commit, or merge.** No exceptions, no "fix later".

## Agent roles

| Role | Agent file | May edit | May shell | Hands off to |
|---|---|---|---|---|
| Design | `.opencode/agents/design.md` | docs/spec only | no | Architecture |
| Architecture | `.opencode/agents/architecture.md` | docs only | read-only git | Development |
| Development | `.opencode/agents/development.md` | everything | yes (gates) | QA |
| QA | `.opencode/agents/qa.md` | **nothing** (reports only) | gates only | Deployment / back to Dev |
| Deployment | `.opencode/agents/deployment.md` | records only (`MEMORY.md`, `CHANGELOG.md`) | release cmds | — |

Responsibilities, required handoff artifacts, and rejection criteria: `WORKFLOWS.md`.

## Ground rules

1. **Never fabricate** — if it isn't in `MEMORY.md`/`references/`, verify it or say "unknown".
2. **Foundation before features** — feature development starts only after this doc set exists and
   all gates pass (tracked in `MEMORY.md` → Status).
3. **Preserve behavior** — refactors must keep `check.sh` green and reports schema unchanged unless
   an ADR approves the change.
4. **Minimal deps** — every new dependency needs an ADR explaining why existing tools don't suffice.
5. **Update MEMORY.md** when verified state changes (deps, gates, environment).
