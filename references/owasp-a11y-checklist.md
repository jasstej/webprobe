# OWASP + Accessibility checklist (QA verification)

Every item: `PASS` / `FAIL <evidence>` / `N/A <why>`. QA fills this at each handoff — findings go
to Development with file/line. Spec §8 defines the tests; this defines *what QA confirms*.

## OWASP — tool-side (our code is the product)

| # | Check | How QA verifies |
|---|---|---|
| A03 | No `eval`/`exec`/`shell=True`/f-string-constructed queries anywhere | grep gate + bandit clean; review payload modules are pure data |
| A03 | HTML report escapes target-controlled data | inject `<script>alert(1)</script>` as page title/param in test fixture → report.html renders it inert (visible as text, no execution) |
| A04 | Destructive SQL absent from ALL payload lists | grep payload data for `DROP\|DELETE FROM\|UPDATE .* SET\|TRUNCATE` → zero hits (unless `--unsafe-destructive` path, which must be separately flagged) |
| A04 | `--mode full` warns on prod-like targets | run against public 2xx target → warning/confirm appears |
| A05 | `sudo` denied by policy + permission | attempt `sudo true` in session → denied |
| A05 | Role permissions hold | launch `qa` subagent → confirm edit denied; `design` → shell denied |
| A08 | Reports only written under `reports/` | strace or code review: `open()` targets constrained; `reports/` git-ignored |
| A09 | Audit trail complete | report.json contains every payload sent, every URL requested (spot-check against terminal output) |
| A10 | Crawl same-origin enforced | fixture site with external links → crawler must not fetch them; redirect off-origin must be recorded but not followed beyond cap |
| A10 | Redirect cap 10 enforced | loop fixture → chain truncated, marked |
| A11/A12 | bandit full run, zero skips | `./check.sh` step 4 green; `bandit.yaml` has empty `skips` |

## OWASP — target-side findings hygiene (report quality)

| # | Check |
|---|---|
| Findings have PoC | every critical/high finding includes copy-paste PoC URL/payload |
| No false "safe" | API failure renders as `lookup failed`, never as "no vulns" (spec §4) |
| CVE relevance | every CVE's product+version matches a fingerprint (no keyword-only leaks) |
| WAF caveat | blocked probes flagged inconclusive, not passed |

## Accessibility — `report.html` (WCAG 2.2 AA)

| # | Check | Criterion |
|---|---|---|
| 1 | `<!DOCTYPE html>`, `lang="en"` on `<html>` | 3.1.1 |
| 2 | Semantic landmarks: `<header>`, `<main>`, `<footer>`; one `<h1>`; ordered headings | 1.3.1 |
| 3 | Data tables: `<caption>` or adjacent heading + `<th scope="col">` | 1.3.1 |
| 4 | Severity conveyed by text label + icon, not color alone | 1.4.1 |
| 5 | Text contrast ≥ 4.5:1 (normal), ≥ 3:1 (large) — check palette values, not eyeball | 1.4.3 |
| 6 | No content requiring hover to reveal; focus visible on all interactive elements (≥3:1) | 1.4.11, 2.4.7 |
| 7 | Full keyboard walkthrough: skip-link → nav → expand every finding detail → back. No traps | 2.1.1 |
| 8 | Core content readable with JS disabled (details/summary or plain open text; JS only enhances) | progressive enhancement |
| 9 | Page `<title>` describes content; landmarks discoverable by screen reader order | 2.4.2 |
| 10 | No external requests: grep file for `http://`/`https://` in `src=`/`href=`/`@import` → only fragment/local links | self-contained |
| 11 | Resize to 320px width → no horizontal scroll for report content; 200% zoom intact | 1.4.4, 1.4.10 |
| 12 | `<meta name="viewport" width=device-width, initial-scale=1>` | 1.4.4 |

## Procedure

1. Rerun `./check.sh` (never trust pasted output).
2. Open `reports/report.html` in browser: keyboard pass (items 7), JS-off pass (8), devtools
   contrast spot-check (5), viewport pass (11).
3. Payload audits (grep commands in table above).
4. Edge inputs: empty targets file, garbage lines, unreachable host, redirect loop, non-UTF8 body,
   10MB page (cap respected?).
5. Fill checklist → sign-off (pass) or findings (reject) per WORKFLOWS.md.
