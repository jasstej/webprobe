# webprobe — Product Specification (source of truth for behavior)

Status: approved (session Q&A, 2026-12-22). Changes require Design role + ADR.
Raw discussion plan with decision trail: `references/original-plan.md` (this spec supersedes it
where they differ).

## 1. Input

- One or more targets via file (`-t targets.txt`, one per line, `#` comments) and/or CLI args.
- Accepted forms: bare domain (`example.com`), subdomain (`api.example.com`), full URL
  (`https://example.com/path?x=1`), endpoint with params, with or without scheme, optional port.
- Normalization: no scheme → try `https://` then `http://`; keep path/query/fragment; lowercase
  host; preserve explicit port.
- Dedupe (contract amended 2026-12-22, QA M1 finding 4/R1): after parsing, targets are
  deduplicated on **wire-equivalent identity** — default scheme applied (`https` when absent),
  default ports collapsed (`:443`/`:80` → none), path `""` normalized to `/`, empty query
  dropped, **fragment excluded** (never sent on the wire). First occurrence wins; file and
  positional inputs are merged before dedupe.

## 2. Stage — Status

- GET primary URL, follow redirects (cap 10 hops, record every hop: URL, status).
- Record: final status, final URL, latency (TTFB + total), page title, `Server`, `X-Powered-By`,
  content-length, content-type, IP (if resolvable).
- Classification: `LIVE` (2xx final) · `REDIRECT` (3xx chain ended 2xx) · `DOWN` (conn refused/DNS
  fail/5xx) · `TIMEOUT` (exceeds `--timeout`, default 10s) · `BLOCKED` (401/403/429/999 or WAF
  signature).
- Try both schemes when one fails; report best result + note which schemes were attempted.

## 3. Stage — Tech detection

- ~120 embedded fingerprint rules (data, not control flow — ADR-010). Sources checked:
  response headers, cookies, HTML/JS source, URL path signatures, favicon mmh3 hash.
- Categories: server · language · CMS · framework · JS library · CDN/WAF · analytics · panel ·
  caching · misc.
- Emit product name + version when detectable; note detection source (header/body/path/hash).
- Exposure probes in safe mode (read-only GET, existence only): `/.git/config`, `/.env`,
  `/server-status`, `/phpmyadmin/`, directory listing, backup variants (`.bak`, `~`, `.swp`,
  `.old`) — reported as `EXPOSED` if non-404 and body matches expectation.

## 4. Stage — Known vulnerabilities

- For each detected product **with version**: `POST https://api.osv.dev/v1/query`
  (batch) → primary. Misses → NVD keyword search (throttled ≤5 req/30s — ADR-008).
- Emit: CVE id, CVSS/severity, summary, source (OSV/NVD), matched product+version.
- Dedupe by CVE id. Versionless detections are listed as `version unknown — CVE check skipped`.

## 5. Stage — Crawl

- Depth default **5** (`--crawl-depth`), same-origin only (ADR-006), canonicalize + dedupe.
- Caps: 300 pages, 1000 params (both CLI-adjustable). Redirect cap 10.
- Extract: `<a href>`, forms (GET+POST, all input fields), URL params, JS-discovered endpoints
  (regex over inline + same-origin JS), common param patterns.
- Queue: breadth-first, depth-tagged; every request logged in report.

## 6. Stage — XSS (full mode)

- Test surface: all URL params + all form fields (GET and POST).
- Pipeline per param: inject marker → check reflection → check encoding → classify context
  (HTML body / tag name / attribute / JS string / URL) → if unencoded in context → FINDING.
- Payload classes: tag breakout, event-handler injection, attribute escape, `javascript:` URL,
  filter evasion (double-encoding, case mixing, nested, null-byte, whitespace variants).
- Stored XSS: submit marker payload `XSSTEST_<epoch>_<rand>` to every writable field; re-fetch;
  verify persistence + render; auto-cleanup attempt for own markers only (ADR-005); leftovers →
  `NEEDS_MANUAL_CLEANUP` section with exact marker + field.
- Finding record: URL, param, method, context, payload, PoC URL (copy-paste), evidence snippet.

## 7. Stage — SQLi (full mode)

- Error-based: `'`, `"`, `')`, `"')`, backtick → match ~50 signatures (MySQL, Postgres, MSSQL,
  SQLite, Oracle, generic).
- Boolean-based: `1=1` vs `1=2` differential — length + content similarity threshold
  (configurable, default: >10% length delta or similarity <0.90).
- Time-based (default ON in full mode): `SLEEP(5)` / `WAITFOR DELAY '0:0:5'` / `pg_sleep(5)` /
  `BENCHMARK(...)` with measured response-time confirmation (baseline ×3 and >4s).
- UNION: ORDER BY column bisection, then `UNION SELECT` null-padding for column count/type sniff.
- WAF detection: consistent 403/406/429 on injected requests → flag `WAF present, results may be
  inconclusive` (does not silently pass).
- GET + POST fields both tested. No destructive payloads ever (ADR-004).

## 8. Stages — audits (both modes)

- **Headers**: CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
  Permissions-Policy, cookie Secure/HttpOnly/SameSite.
- **CORS**: origin reflection, `null` origin, wildcard + credentials.
- **SSL/TLS**: cert expiry, protocol versions, chain issues.
- **Info leaks**: stack traces, debug pages, verbose errors, HTML comments (secrets/patterns),
  API-key-shaped strings in JS, `Server` version disclosure.
- **Open redirect**: redirect params pointing to external origin.
- **LFI/traversal** (full): `../` benign reads (`/etc/passwd` marker), encoded/null-byte variants.
- **Command injection** (full): time-based `sleep` confirmation only.

## 9. Reports

1. **Terminal**: colored table per target (status, tech count, CVE count, findings count) +
   findings summary + cleanup reminders.
2. **report.json**: full machine-readable — every stage result, every request/response proof
   snippet, payloads sent (audit trail, OWASP A09), mode that ran, timestamps, tool version.
3. **report.html**: single self-contained file (inline CSS, no external assets, no CDN). Sections:
   overview table · tech badges · CVE table · findings grouped by severity · PoC details
   (expandable, keyboard-reachable) · `NEEDS_MANUAL_CLEANUP` top-pinned when non-empty.
   WCAG 2.2 AA per `references/owasp-a11y-checklist.md`; core content readable without JS.

Severity taxonomy (Design-owned): `critical` (confirmed injection with PoC) · `high` (confirmed
weakness, exploitation needs conditions) · `medium` (misconfig/exposure with impact) · `low`
(hardening gap) · `info` (observation).

## 10. CLI

```
webprobe -t targets.txt -o reports/out --mode safe|full [--allow-prod]
         [--crawl-depth 5] [--max-pages 300] [--max-params 1000]
         [--threads 10] [--timeout 10] [--time-based | --no-time-based]
         [--unsafe-destructive]   # warning banner; requires explicit user request (ADR-004)
         [--no-xss] [--no-sqli] [--no-cve] [--no-crawl] [--cve-only]
         [--post]                 # allow POST form testing
```

Exit codes: `0` clean · `1` findings present · `2` usage/config error · `3` runtime failure.
`--mode full` without `--allow-prod` on a prod-looking target (2xx, public IP, no `.local`/
`localhost`) → warning + require `--allow-prod` or interactive confirm.

## 11. Non-goals

- No exploitation beyond proof payloads, no brute force, no credential guessing, no DoS
  (rate-limited, capped), no cross-origin crawling, no persistence of payloads beyond ADR-005
  markers, no destructive SQL (ADR-004).
