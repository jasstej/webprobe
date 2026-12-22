# MEMORY.md — verified current state

> Only verified facts. Update whenever state changes. Never write speculation here.

Last verified: **2026-12-23** (M2 implementation session)

## Status

| Phase | State |
|---|---|
| Foundation (docs, configs, gates, roles) | ✅ complete — see Readiness Report in session log |
| Architecture (`references/architecture.md`, ADR-012..019 in `DECISIONS.md`) | ✅ complete 2026-12-22 — parent-verified: tree clean of non-`.md` changes, `./check.sh` ALL GATES PASSED |
| Milestone 1 core (`models`, `fetcher`, `pipeline`, `cli`, `__main__`, `hashutil` + tests) | ✅ complete 2026-12-22 — `./check.sh` ALL GATES PASSED, 160 tests green |
| Feature development (stage modules, `data/`, `report/`) | ✅ complete 2026-12-23 — 10 stage modules (`status`…`cmdinj`), `webprobe/data/` (6 modules), `webprobe/report/` package (terminal/json/html), cli factory wiring; `./check.sh` ALL GATES PASSED with 176 tests; end-to-end safe+full runs on a local HTTP server all 10 stages ok. Changes **uncommitted** (no commit/push authorized). |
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

## M2 verification (verified 2026-12-23, real tool output)

- `./check.sh` → `ALL GATES PASSED`, `176 passed` (ruff format/check, mypy strict, bandit, pytest).
- End-to-end against a local `http.server` (127.0.0.1:8099): safe and full runs both produce
  `report.json` + `report.html`; all 10 stages `ok=True` (xss/sqli/lfi/cmdinj execute in full
  mode, 0 findings on the static page); cve no-tech now `ok=True` (was false before ADR-022).
- Exit code semantics per ADR-019: safe/full on the static page exit 1 because 6 LOW audit
  findings + 1 INFO exposure finding exist (LOW is non-info). This is intended, not a defect.
- Report writers: JSON 1:1 keys, HTML single-escaped (script payload appears escaped), terminal
  ASCII-safe under `LC_ALL=C`/`PYTHONUTF8=0` (covered by tests).

## Known gaps / TODO

- M2 changes are **uncommitted**; commit/push require explicit user authorization (operator policy).
- Coverage gate remains deferred by decision (`check.sh` has no `--cov`); source now exists, so
  the first release should add it (tracked, not re-opened here).
- `webprobe/report.py` no longer exists; `pyproject.toml` still lists it in ruff per-file-ignores
  (stale, harmless).
- `pyproject.toml` now has `pythonpath = ["."]` under pytest config (M1, needed to import package in tests)
  and `[project.scripts] webprobe = "webprobe.cli:main"` (architecture §10).
- First release not tagged; `CHANGELOG.md` will be created by Deployment at first release.
- NVD rate limits: unauthenticated ~5 req/30s — implementation must throttle (recorded in spec).
- Accepted residuals from QA M1 re-verification (2026-12-22): **R3(a)** ascii stderr renders
  literal `\u2014` escapes where stdout shows `?` (cosmetic); **R4** broken stdout pipe at
  interpreter shutdown exits 120 (pre-existing CPython behavior, outside ADR-013 codes, no
  traceback); **R5** five commented `type: ignore` in `tests/test_models.py` (compliant with
  AGENTS.md why-comment rule, pre-existing, mypy strict clean).
