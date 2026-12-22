# Environment & tooling audit — 2026-12-22

Evidence-based audit run during foundation initialization. Every line was produced by a command
or a fetched document; nothing inferred.

## Project state at audit time

```
/home/devul/tools/webprobe/
├── .venv/          # Python 3.14.10 venv, pip 26.2.2
└── webprobe/       # EMPTY — no source code yet (feature dev not started)
```

- Not a git repository → `git init` performed as part of foundation (no commits yet at audit).
- No configs, no tests, no docs existed → nothing to preserve/merge; no legacy constraints.

## System

| Item | Finding |
|---|---|
| Python | 3.14.10 (`/usr/bin/python3`) |
| System pip | **absent** (`python3 -m pip` → `No module named pip`) |
| venv module | present; ensurepip bootstraps pip 26.2.2 — sudo NOT required |
| Node / npm | v22.24.0 (nvm) — present, unused by project |
| sudo | available; project-policy-denied (ADR-002/009); password never stored |
| OS | Linux (Omarchy desktop) |

## QA tooling before audit: NONE

`ruff mypy pytest black flake8 pylint bandit semgrep hadolint shellcheck` → all MISSING.
Installed during foundation: **ruff 0.17.8, mypy 2.5.0, pytest 9.2.0, bandit 1.9.4** (dev-only,
venv-local). Rejected: black/flake8 (ruff covers), pylint (overlap), semgrep (ADR-007).

## Runtime deps (venv, pre-existing from setup phase)

httpx 0.29.0 (+ h2 4.4.1, hpack 4.2.0, hyperframe 6.2.1, httpcore 1.0.9, h11 0.16.0),
beautifulsoup4 4.15.0 (+ soupsieve 4.1.6), lxml 6.2.1, anyio 4.16.0, certifi 2026.11.20,
idna 3.22, typing_extensions 4.16.0. All recorded in `pyproject.toml` `[project.dependencies]`.

## AI tooling

### MCP servers (from `~/.config/opencode/opencode.json`)

| Server | Type | Status |
|---|---|---|
| `caveman` | local (`/home/devul/.caveman/bin/caveman-mcp`) | enabled — the ONLY MCP server |

### "Ponytail" / "RTK" claim

**Not present.** `grep -ril "ponytail\|rtk"` over `~/.config/opencode/` and `~/.agents/` → zero
matches. Not a skill, not an MCP server, not a config entry. Cannot be audited or configured;
recorded in DECISIONS.md rejected list so nobody re-litigates from memory.

### Skills (available, from system + `~/.agents/skills/`)

caveman · graphify · opencode · report · usage-limit-reducer · omarchy · omarchy-contribute ·
omarchy-diagnose-crash · omarchy-make-app · omarchy-make-game · omarchy-make-plugin ·
omarchy-make-theme · superwhisper.

Relevance to webprobe: **none directly**. `opencode` skill used (correctly) as source of truth
for config syntax during this audit. No skill was misapplied to this project.

### Global provider config (observed, not modified)

Local proxy endpoints at `127.0.0.1:8787` for openai/anthropic/opencode-go transports; update
checks disabled. Foundation work did **not** touch global config — project config only.

## External service verification (2026-12-22)

| Service | Command essence | Result |
|---|---|---|
| OSV | `POST api.osv.dev/v1/query` | HTTP 200 `{}` |
| NVD | `GET services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=test` | HTTP 200, 4320 results |
| OpenCode docs | fetch `/docs/config`, `/docs/permissions`, `/docs/agents` | fetched; source of `opencode.json` |

## Security posture at foundation

- No secrets in repo (none existed; `.gitignore` blocks `.env*`, `reports/`).
- User's sudo password: appeared in chat only; **not written to any file**; sudo denied by
  project policy anyway.
- Least-privilege `opencode.json` + five narrow role agents: see DECISIONS.md ADR-009.
- bandit gate active with zero skips; mypy strict; ruff zero-warning policy.
