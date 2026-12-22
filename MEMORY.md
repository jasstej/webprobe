# MEMORY.md — verified current state

> Only verified facts. Update whenever state changes. Never write speculation here.

Last verified: **2026-12-23** (M2 implementation session)

## Status

| Phase | State |
|---|---|
| Foundation (docs, configs, gates, roles) | ✅ complete — see Readiness Report in session log |
| Architecture (`references/architecture.md`, ADR-012..019 in `DECISIONS.md`) | ✅ complete 2026-12-22 — parent-verified: tree clean of non-`.md` changes, `./check.sh` ALL GATES PASSED |
| Milestone 1 core (`models`, `fetcher`, `pipeline`, `cli`, `__main__`, `hashutil` + tests) | ✅ complete 2026-12-22 — `./check.sh` ALL GATES PASSED, 160 tests green |
| Feature development (stage modules, `data/`, `report/`) | ✅ complete 2026-12-23 — 10 stage modules, 6 data modules, report/ package, cli factory wiring; M3 (same day): crawl BFS queue/seen fix, stored-XSS/e2e tests, docs/mindmap/HTML report. `./check.sh` ALL GATES PASSED with 179 tests; e2e safe+full and local finding-path fixture verified. Changes committed: M2 `70dee68`, M3 code `6b15bdc`, and the M3 docs commit. |
| First release | ⬜ not started |

## Environment (verified by command)

| Fact | Value |
|---|---|
| OS / platform | Linux, x86_64 (Omarchy) |
| Working dir | `/home/devul/tools/webprobe` (git repo, initialized 2026-12-22; foundation committed same day, working tree clean) |
| Python | 3.14.10 at `/usr/bin/python3`; venv at `.venv/` (pip 26.2.2 bootstrapped via ensurepip — **no sudo required**) |
| System pip | absent (`python3 -m pip` → no module); always use `.venv/bin/pip` |
| Node | v22.24.0 via nvm (unused by this project) |
| sudo | available (user-provided) but **policy-denied for this project** — never needed so far |

### Installed packages (`.venv`, verified 2026-12-22)

Runtime: `httpx 0.29.0` (+http2 stack: h2/hpack/hyperframe/httpcore/h11), `beautifulsoup4 4.15.0`,
`lxml 6.2.1`, `soupsieve 4.1.6`, `anyio 4.16.0`, `certifi 2026.11.20`, `idna 3.22`,
`typing_extensions 4.16.0`.

Dev/QA (gates): `ruff 0.17.8`, `mypy 2.5.0`, `pytest 9.2.0`, `bandit 1.9.4`,
`types-PyYAML 6.0.12.*` (stubs for bandit's PyYAML, used by foundation tests).

## Quality gates (all verified passing at foundation init)

`./check.sh` → [1] ruff format --check [2] ruff check [3] mypy --strict [4] bandit [5] pytest —
result: **ALL GATES PASSED** (verified 2026-12-22).

Least-privilege enforcement verified live 2026-12-22: `sudo -n true` → `permission.rejected`;
`rm -rf <path>` → `permission.rejected`. Five role agents visible in subagent catalog.

## External dependencies (verified live 2026-12-22)

| Service | Endpoint | Verification |
|---|---|---|
| OSV.dev | `POST https://api.osv.dev/v1/query` | HTTP 200 |
| NVD CVE 2.0 | `GET https://services.nvd.nist.gov/rest/json/cves/2.0` | HTTP 200, live data |
| opencode docs | `https://opencode.ai/docs/config`, `/permissions`, `/agents` | fetched, used as config source of truth |

## AI tooling audit (verified 2026-12-22)

- **MCP servers**: exactly one — `caveman` (local, `/home/devul/.caveman/bin/caveman-mcp`, enabled).
  No others configured.
- **"Ponytail" / "RTK"**: **do not exist in this environment** — zero matches across
  `~/.config/opencode/` and `~/.agents/`. Not installed, not configured, not available. Do not
  reference them as if present.
- **Skills available**: `caveman`, `graphify`, `omarchy`, `omarchy-contribute`,
  `omarchy-diagnose-crash`, `omarchy-make-app`, `omarchy-make-game`, `omarchy-make-plugin`,
  `omarchy-make-theme`, `opencode`, `report`, `superwhisper`, `usage-limit-reducer`.
  None are webprobe-specific; `opencode` skill was used to verify config syntax.
- **Project agents**: five roles defined in `.opencode/agents/` (design, architecture, development,
  qa, deployment) — frontmatter verified against V2 agents docs.

## M2/M3 verification (verified 2026-12-23, real tool output)

- `./check.sh` → `ALL GATES PASSED`, `179 passed` (ruff format/check, mypy strict, bandit, pytest).
- End-to-end against a local `http.server` (127.0.0.1:8099): safe and full runs both produce
  `report.json` + `report.html`; all 10 stages `ok=True` (xss/sqli/lfi/cmdinj execute in full
  mode, 0 findings on the static page); cve no-tech now `ok=True`.
- E2E finding-path fixture (`tests/test_e2e_finding_path.py`): local server reflects a param,
  returns a DBMS error for `id`, serves passwd markers for `p`; exit 1, all stages ok, JSON/HTML
  contain the escaped XSS payload and SQL injection title. No external network.
- M3 bug fix: crawl marked queued links as processed, so only the primary page was crawled and
  linked-URL params were missed. Separated `queued` from `seen`; regression test covers linked
  pages/params, and the e2e fixture now reaches LFI through the crawled `/file?p=` surface.
- Exit code semantics per ADR-019: runs with LOW/INFO findings exit 1 (LOW is non-info; intended).
- Report writers: JSON 1:1 keys, HTML single-escaped (script payload appears escaped), terminal
  ASCII-safe under non-UTF8 stdout (covered by tests).

## Known gaps / TODO

- M2/M3 changes are committed (M2 `70dee68`, M3 code `6b15bdc`); the M3 docs commit
  includes `docs/project-report.html`, `docs/project-mindmap.html` and the report skip-link
  focus styles. No push without explicit authorization.
- Coverage gate remains deferred by decision (`check.sh` has no `--cov`); source now exists, so
  the first release should add it (tracked, not re-opened here).
- `pyproject.toml` now has `pythonpath = ["."]` under pytest config (M1, needed to import package in tests)
  and `[project.scripts] webprobe = "webprobe.cli:main"` (architecture §10).
- First release not tagged; `CHANGELOG.md` will be created by Deployment at first release.
- NVD rate limits: unauthenticated ~5 req/30s — implementation must throttle (recorded in spec).
- Accepted residuals from QA M1 re-verification (2026-12-22): **R3(a)** ascii stderr renders
  literal `\u2014` escapes where stdout shows `?` (cosmetic); **R4** broken stdout pipe at
  interpreter shutdown exits 120 (pre-existing CPython behavior, outside ADR-013 codes, no
  traceback); **R5** five commented `type: ignore` in `tests/test_models.py` (compliant with
  AGENTS.md why-comment rule, pre-existing, mypy strict clean).
