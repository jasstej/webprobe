# webprobe

An async CLI for authorized recon: target status, tech stack, known CVEs, a same-origin
crawl, header/cookie/CORS/TLS audits, and active non-destructive XSS/SQLi/LFI/command-injection
testing in full mode. Outputs: sanitized terminal, explicit-schema `report.json`, and a
self-contained accessible `report.html`.

Status: M2 feature development and M3 hardening/testing/docs complete. 179 tests passing;
`./check.sh` prints `ALL GATES PASSED` (ruff format/check, mypy strict, bandit, pytest).

## Quick start

```sh
python -m venv .venv
. .venv/bin/activate
pip install -e .

# production-safe recon: read-only, no injection payloads
webprobe -t targets.txt -o reports/out --mode safe

# dev/staging active testing (own site; --allow-prod for non-TTY full runs)
webprobe -t dev.txt -o reports/out --mode full --allow-prod
```

Outputs are written under `reports/` (git-ignored). Exit codes: 0 clean, 1 findings/CVE/manual
cleanup, 2 usage/prod-guard error, 3 runtime/report-write failure.

## What is included

- Stages: status, techdetect, exposure, cve (OSV primary + NVD throttled fallback), crawl,
  audit, and in full mode xss, sqli, lfi, cmdinj.
- Pure-data detection modules under `webprobe/data/` (fingerprints, payloads, signatures,
  exposure paths, CVE ecosystems) — no logic in data (ADR-016).
- Shared probe surface in `webprobe/probe.py` so active stages cannot drift.
- Stored XSS uses `XSSTEST_` markers, attempts auto-cleanup of its own marker, and lists
  leftovers for manual cleanup.
- No destructive SQL payloads; `--unsafe-destructive` parses and prints a banner only (ADR-004).
- Crawl is same-origin and capped (300 pages / 1000 params, ADR-006).

## Documentation

- [Project report](docs/project-report.html) — architecture, module map, stage behavior, reports,
  verification, security/a11y, gaps, ADRs.
- [Project mindmap](docs/project-mindmap.html) — self-contained SVG mindmap.
- [DECISIONS.md](DECISIONS.md) — ADR-001..022 plus rejected/deferred items.
- [MEMORY.md](MEMORY.md) — verified state, gates, residuals.

## Development gates

```sh
./check.sh   # ruff format --check, ruff check, mypy --strict, bandit, pytest
```

Tests use a scripted `FakeFetcher` (no network) plus a localhost e2e fixture that triggers
reflected XSS, SQLi error and LFI. No target data or reports are committed.

## Safety

Scan only domains you own or have written permission to test. The tool is client-side with no
auth surface; `--mode safe` is the default-safe path for production, `--mode full` is for
dev/staging or an explicit `--allow-prod` override.