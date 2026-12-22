# webprobe — Original Plan (from build discussion, 2026-12-22)

Raw plan as discussed and locked in the founding conversation, including every user decision.
`references/spec.md` is the normalized, approved version of this plan — where they differ, spec.md
governs; this file preserves the original discussion and decision trail.

## User requirement (as stated)

> Make a tool which will take list of domains — any type, subdomain, endpoint or anything — it'll
> get its working status (live, redirect or whatever), it'll also get me its tech stack (what has
> been using on the website) and known vulnerabilities from that site, and also do a simple XSS and
> SQL testing if gotten any or if there is any chance.

Later amended: *"ill be using this on my domain sos go full out"* and *"remove the guard rails
because i want my site to be safe and fully tested and i am building my site"*.

## Decisions taken during the discussion (user answers)

| # | Question | User's answer | Effect on plan |
|---|---|---|---|
| D1 | XSS/SQLi depth | **"go full out"** (own domain) | Full active testing: POST forms, full payload sets, time-based on |
| D2 | Report formats | **Terminal + JSON + HTML** | Three writers; HTML self-contained |
| D3 | Param discovery | **Crawl depth 5** | BFS crawl depth 5, same-origin, capped |
| D4 | Guardrails | **Remove them** (site is theirs, still being built) | Deeper coverage added; 3 kept as engineering sense (below) |
| D5 | Test environment | **"Both, split runs"** | `--mode safe` for prod, `--mode full` for dev |
| D6 | Stored XSS data | **Auto-cleanup attempt** | Marker payloads + delete-endpoint discovery + manual list |

### Guardrails: removed vs kept (round D4)

Removed → replaced with deeper coverage:
- GET-only → **all form fields tested** (login, search, contact, comment)
- Reflected-only XSS → **stored XSS** added
- Basic payloads → **full payload arsenal** (double-encoding, case-mixing, nested, null-byte, charset tricks)
- Time-based SQLi behind flag → **on by default**
- Simple UNION detection → **full UNION column bisection + type sniffing**
- Added **common-file exposure sweep** (`.git/config`, `.env`, `backup.sql`, phpmyadmin, server-status, dir listing, `.bak`/`~`/`.swp` variants)

Kept (3, with rationale the user accepted):
1. **No `DROP`/`DELETE`/`UPDATE` payloads by default** — confirming injection already proves full
   destructive capability (same severity in report, zero data lost); escape hatch
   `--unsafe-destructive` flag exists, off by default, warning banner.
2. **Same-origin crawl lock** — other domains aren't the user's site; no coverage loss.
3. **Full payload log in report** — audit trail; exactly what was sent and what worked.

## Pipeline plan (as planned)

**Input**: file (`-t targets.txt`) and/or args. Bare domain / subdomain / full URL / endpoint with
params. Auto-`https://`, fallback `http://`; ports, paths, query strings preserved.

### Stage 1 — Status
- GET, follow redirects (cap 10 hops, record every hop: URL + status)
- Record: final status, final URL, latency, title, `Server`/`X-Powered-By`, size
- Classify: `LIVE` / `REDIRECT` / `DOWN` / `TIMEOUT` / `BLOCKED` (403/WAF)
- Try both schemes when one fails

### Stage 2 — Tech stack
- Embedded regex fingerprint ruleset, **~120 rules** (Wappalyzer-lite)
- Categories: server, language, CMS (WordPress/Joomla/Drupal), frameworks (Laravel/Django/Rails/Next.js),
  JS libs (jQuery/React/Vue), CDN/WAF (Cloudflare/Akamai), analytics, panels, caching
- Sources: response headers, cookies, HTML/JS bodies, path signatures, **favicon mmh3 hash**
- Report product + version where detectable, with detection source

### Stage 3 — Known vulnerabilities
- Detected product+version → **OSV.dev batch API** (primary, keyless) → **NVD fallback** (throttled)
- Emit CVE id, CVSS/severity, summary; dedupe by CVE id; only verified version matches
- Also flag versionless dangerous exposures (`/.git/`, `/phpmyadmin/`, `server-status` etc.)

### Stage 4 — Crawl (depth 5)
- Same-origin only; canonicalize + dedupe; caps **300 pages / 1000 params** (CLI-adjustable)
- Extract: links, forms (GET+POST, all fields), JS-discovered endpoints (regex over JS), common param patterns
- Breadth-first, depth-tagged queue; every request logged

### Stage 5 — XSS (full mode)
- All URL params + all form fields (GET and POST)
- Pipeline: reflection check → encoding check → context classification (HTML body / tag / attribute
  / JS string / URL) → unencoded in context = FINDING
- Payload classes: tag breakout, event-handler injection, attribute escape, `javascript:` URL,
  filter evasion set
- **Stored XSS**: submit marker `XSSTEST_<epoch>_<rand>` to every writable field → re-fetch →
  verify persistence/render → **auto-cleanup attempt** (delete endpoint discovery: same-page delete
  controls, REST `DELETE /api/entries/<id>` pattern, id present in fetched page) → leftovers listed
  in `NEEDS_MANUAL_CLEANUP` with exact marker for DB grep → never touches non-marker entries
- Finding: URL, param, method, context, payload, copy-paste PoC URL, evidence snippet

### Stage 6 — SQLi (full mode)
- **Error-based**: `'`, `"`, `')`, `"')`, backtick → ~50 DB error signatures (MySQL, Postgres,
  MSSQL, SQLite, Oracle, generic)
- **Boolean-based**: `1=1` vs `1=2` differential — length delta >10% or similarity <0.90
- **Time-based (on by default)**: `SLEEP(5)` / `WAITFOR DELAY` / `pg_sleep(5)` / `BENCHMARK(...)` —
  measured confirmation (baseline ×3 and >4s)
- **UNION**: ORDER BY column bisection → null-padding column count/type sniff
- **WAF detection**: consistent 403/406/429 on injected requests → flag `WAF present, results may
  be inconclusive` (never silently pass)
- GET + POST fields; no destructive payloads ever (unless `--unsafe-destructive`)

### Stage 7 — Audits (both modes)
- **New tests added in guardrail round**: path traversal/LFI (`../` benign reads, encoded/null-byte
  variants), command injection (time-based `sleep` only), open redirect, CORS misconfig (origin
  reflection, `null` origin, wildcard+credentials), security headers (CSP/HSTS/X-Frame/
  X-Content-Type/Referrer/Permissions + cookie flags), SSL/TLS (cert expiry, protocols), subdomain
  takeover hints (dangling CNAME), info leaks (stack traces, debug pages, verbose errors, HTML
  comments, API-key-shaped strings in JS, `Server` version disclosure)

### Stage 8 — Reports
1. **Terminal**: colored table per target (status, tech count, CVE count, findings count) +
   findings summary + cleanup reminders
2. **report.json**: full machine-readable — every stage result, request/response proof snippets,
   every payload sent (audit trail), mode that ran, timestamps, tool version
3. **report.html**: single self-contained file (inline CSS, no external assets). Sections:
   overview table · tech badges · CVE table · findings grouped by severity · expandable PoC
   details · `NEEDS_MANUAL_CLEANUP` pinned top when non-empty. WCAG 2.2 AA; core content readable
   without JS

Severity taxonomy: `critical` (confirmed injection w/ PoC) · `high` (confirmed weakness, needs
conditions) · `medium` (misconfig/exposure with impact) · `low` (hardening gap) · `info`.

## Run modes (decision D5 — split runs)

```
webprobe -t prod.txt --mode safe   # prod: status, tech, CVE, crawl, header/SSL/CORS audit,
                                   #       error-leak scan, open-redirect — NO injection payloads
webprobe -t dev.txt  --mode full   # dev: everything + XSS/SQLi/LFI/cmd-injection + stored XSS
                                   #       + file sweep
```

- Same `report.json`/`report.html` structure in both modes; report states which mode ran
- `--mode full --allow-prod` = override with big warning banner (user's call, their site)

## CLI (as planned)

```
webprobe -t targets.txt -o reports/out --mode safe|full [--allow-prod]
         [--crawl-depth 5] [--max-pages 300] [--max-params 1000]
         [--threads 10] [--timeout 10] [--time-based | --no-time-based]
         [--unsafe-destructive]      # warning banner; explicit user request only (D4-kept #1)
         [--no-xss] [--no-sqli] [--no-cve] [--no-crawl] [--cve-only]
         [--post]                    # allow POST form testing
```

Exit codes: `0` clean · `1` findings · `2` usage/config error · `3` runtime failure.

## Build plan (as planned)

- **Location**: `~/tools/webprobe/`
- **Stack**: Python 3 + `httpx[http2]` (async) + `beautifulsoup4` + `lxml`, venv local
- Fingerprint rules, payloads, error signatures **embedded** (no external DB download)
- OSV/NVD APIs free, no keys; NVD throttled
- sudo (`devul`) only if python3-venv/pip missing — turned out unnecessary (venv bootstrapped
  pip fine; sudo later policy-denied, ADR-002)

## Safety notes carried from the original plan

- Read-only probes by default, no brute force, no credential guessing, no DoS (rate-limited + capped)
- Only scan domains you own or have written permission for (user confirmed: own site)
- Everything logged in report for audit
- Authorization reminder stands for any target list the user provides
