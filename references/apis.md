# External APIs — verified notes

All endpoints below were live-tested **2026-12-22** from this machine. Re-verify if integration
breaks; do not assume — evidence commands included.

## OSV.dev (primary CVE source)

- **Endpoint**: `POST https://api.osv.dev/v1/query`
- **Verified**: HTTP 200 (2026-12-22)
- **Auth**: none (keyless)
- **Request** (single):
  ```json
  {"package": {"name": "jquery", "ecosystem": "Packagist"}}
  ```
- **Batch**: `POST https://api.osv.dev/v1/querybatch` with `{"queries": [ {...}, {...} ]}`
- **Response**: `{"vulns": [ {id, summary, severity[], affected[], published, ...} ]}` — empty
  object `{}` when no matches (verified).
- **Rate**: generous for our volume; still serialize batch calls (no parallel floods).
- **Ecosystems relevant to web fingerprints**: Packagist (PHP), npm (JS), PyPI, Go, Maven,
  RubyGems, crates.io, WordPress (via `Packagist`/GitHub-derived entries — verify per product;
  WordPress ecosystem entries also appear under `npm`/`Packagist` depending on advisory source).
  If a fingerprinted product has no OSV ecosystem match → fall back to NVD keyword search.

## NVD CVE 2.0 (fallback)

- **Endpoint**: `GET https://services.nvd.nist.gov/rest/json/cves/2.0`
- **Verified**: HTTP 200 with live data (2026-12-22), e.g.
  `?keywordSearch=test&resultsPerPage=1` → `totalResults: 4320`
- **Auth**: none used. API key optional (raises limits).
- **Unauthenticated throttle**: ~5 requests / 30 s — **hard requirement**: global rate limiter
  in the CVE stage; never fire NVD per-fingerprint in parallel.
- **Useful params**: `keywordSearch`, `cpeName` (precise, when we can build CPE), `resultsPerPage`
  (max 2000), `startIndex` paging.
- **Response**: `{"vulnerabilities": [{"cve": {"id", "descriptions", "metrics", ...}}]}`
- **Version matching**: keyword search returns broad sets — client-side filter required: product
  name match AND version match (or version range containing detected version). Never report a
  CVE without confirmed product+version relevance.

## Reporting rules (both APIs)

- Record source per CVE (`osv` / `nvd`) in `report.json`.
- Dedupe by CVE id; prefer OSV entry when duplicated (richer affected-range data).
- Cache responses in-memory per run; no API response bodies in `report.json` beyond extracted
  CVE fields (keeps reports small and avoids license/attribution bulk copy).
- On API failure: report stage result `CVE lookup failed: <reason>` — never silently pass as
  "no vulnerabilities found".

## OpenCode docs (config source of truth)

- `https://opencode.ai/docs/config` — config fields (`permissions`, `policies`, `agents`,
  `instructions`, `references`) — fetched 2026-12-22, used to author `opencode.json`.
- `https://opencode.ai/docs/permissions` — action names (`read`, `edit`, `shell`, `webfetch`,
  `external_directory`, `subagent`, `skill`, ...), last-match-wins ordering, `tool.use` policy
  form — fetched 2026-12-22.
- `https://opencode.ai/docs/agents` — Markdown agent files in `.opencode/agents/<name>.md`,
  frontmatter fields (`description`, `mode`, `permissions`, `steps`, `color`), system prompt =
  file body — fetched 2026-12-22.
- Never guess opencode config syntax — fetch the docs page (skill `opencode` says so too).
