# Cache-Control Analyzer — "More Powerful" Roadmap (79 features)

A concrete, code-grounded plan for taking Cache-Control Analyzer from a solid
20-rule header checker to a full **HTTP caching security platform**.

Everything below is grounded in the current code (`cache_analyzer/`, ~4,000 LOC,
70 tests). Each feature lists *why* it matters, *where* it hooks in, an effort
estimate, a priority, and a phase.

> **Identity guardrail.** The project is *defensive, passive, read-only*.
> Nothing in this roadmap adds exploitation (no cache poisoning, no cache
> deception, no auth bypass, no brute force). Features that need more than one
> request (auth differential, conditional probe, re-check) still issue only
> ordinary `GET`/`HEAD` requests against systems the operator is authorized to
> test, and are opt-in.

---

## How to read this

| Column | Meaning |
|---|---|
| **Effort** | `S` ≤ 2 days · `M` 3–5 days · `L` 1–2 weeks · `XL` 3–5 weeks (one maintainer, incl. tests + docs) |
| **Pri** | `P0` correctness/safety, do first · `P1` high value · `P2` valuable · `P3` exploratory |
| **Phase** | `0` v1.0.1 (1 wk) · `1` v1.1 (4–6 wks) · `2` v1.5 (6–8 wks) · `3` v2.0 (8–10 wks) · `4` v2.5 (ongoing) |
| **Touches** | Files/modules that change most |

**Totals:** 79 features — 8 × P0, 40 × P1, 26 × P2, 5 × P3.

---

## 1. Where the tool stands today

### Strengths worth protecting

* Clean pipeline: `fetcher/parser → build_cache_policy → assess_sensitivity → rules → scoring → reporter`.
* Explainable, non-alarmist findings with stable rule IDs (`CCA-###`).
* Five input modes (URL, raw response, headers, JSON, batch) and five output formats.
* Safety defaults: GET/HEAD only, TLS verification on, body cap, redacting logger, path-traversal-safe output.
* 70 tests covering parsing, rules, scoring, fetching, reporting.

### Gaps found in the code (these drive the roadmap)

| # | Gap | Evidence in code | Consequence |
|---|---|---|---|
| G1 | **Auth rules can never fire on live scans.** `HttpResponse.has_authorization_header()` reads *response* headers, but `Authorization` is a *request* header, and the fetcher sends only `User-Agent`. | `models.py` (`has_authorization_header`), `fetcher.py` (`headers = {"User-Agent": ...}`) | CCA-040/041 and the "+3 Authorization" sensitivity signal are dead in URL mode; they only fire for offline inputs that happen to carry the header. Largest accuracy gap. |
| G2 | No way to send custom headers or cookies; no auth profiles. | `fetcher.py`, `cli.py` | Cannot analyze authenticated endpoints at all. |
| G3 | `fetch_from_config(..., method=...)` supports `HEAD`, but the CLI never exposes it. | `fetcher.py` vs `cli.py` | Dead capability. |
| G4 | `Expires`, `Last-Modified`, `Vary` are stored as raw strings; `Date` is ignored; no freshness math. | `parser.py:build_cache_policy`, `models.py:CachePolicy` | No effective-TTL calculation, no conflict detection, no stale detection. |
| G5 | `Vary` analysis is limited to `Vary: *` and "contains cookie". | `rules/cache_control.py`, `rules/cookies.py` | Missing `Vary` is the most common real cache-key bug. |
| G6 | No shared-cache evidence: `X-Cache`, `CF-Cache-Status`, `Via`, `Age`, `X-Cache-Hits`, RFC 9211 `Cache-Status` are ignored. | no occurrences in `cache_analyzer/` | Findings stay probabilistic even when the edge *tells* us it served a hit. |
| G7 | `beautifulsoup4` is a declared dependency but never imported. | `pyproject.toml`, `requirements.txt`; no `bs4` import anywhere | Unused dependency; body analysis is plain keyword matching. |
| G8 | `rules/registry.py` is a hand-maintained static list separate from rule code. | `rules/registry.py` vs `rules/*.py` | Can drift; no CWE/RFC/OWASP metadata, no enable/disable. |
| G9 | Risk is only "highest severity"; no numeric score; no baseline/diff; no suppressions. | `scoring.py:compute_risk_level` | Hard to trend, gate CI, or manage accepted risk. |
| G10 | `batch` has no gating exit code (only `analyze` exits 3 on HIGH). | `cli.py:batch` | Batch can't be used as a CI gate. |
| G11 | `ScanMetadata.version` / `Report.version` are hardcoded `"1.0.0"`. | `models.py` | Version drift in reports. |
| G12 | References cite RFC 7234 (obsoleted by RFC 9111). | `rules/authentication.py`, `rules/severity.py` | Stale citations in remediation text. |
| G13 | No CI workflow, no lint/type config, no GUI tests, no parser fuzzing. | repo root, `tests/` | Quality relies on discipline. |
| G14 | Batch engine is threads + manual sleep throttle. | `cli.py:batch` | ~5 req/s ceiling; no pooling, no `Retry-After`, no circuit breaker. |
| G15 | No persistence, no history, no watch mode, no API. | — | Every scan is a one-off. |

---

## 2. Top 12 highest-leverage features

If only a dozen things get built, build these:

1. **A1 + A3 + A4 — Authenticated analysis that actually works.** Request headers, cookies, auth profiles, and fix auth detection to read the *request*. Turns two dead rules into the tool's strongest signal.
2. **B1 + B2 + B3 — Freshness, `Vary`, and directive rule families.** Grows the engine from 20 rules to 50+ with real HTTP-caching depth.
3. **B4 + B5 — `Cache-Status` and shared-cache evidence.** Converts "likely cacheable" into "the edge reported a HIT with `ttl=…`" — a step-change in confidence.
4. **C5 — Explainable numeric risk score (0–100).** Enables trending, gating, and ranking.
5. **E1 + E2 — SARIF + JUnit + `--fail-on`.** Drops the tool into any CI pipeline and GitHub code scanning.
6. **F1 — Baseline and regression diff.** "Did this deploy make caching worse?" becomes one command.
7. **G1 + G2 — Remediation snippets and the policy simulator.** From finding to copy-paste fix, per stack.
8. **F2 + F4 — Policy-as-code and suppressions.** Lets teams encode " `/api/**` must be `no-store`" and manage waivers.
9. **D1 — HAR import.** Offline, auth-aware analysis of a browser session — no re-requesting the target.
10. **C1 + C2 — PII/secret and structured body inspection.** Sensitivity assessment that looks at *what* is in the body, with strict redaction.
11. **A10 — Scope lock and SSRF guard.** Safety-critical before any API or non-loopback GUI exists.
12. **H2 + H3 + F7 — API server, GUI v2, history store.** Turns a CLI into a platform.

---

## 3. Feature catalog

### A. Request fidelity and authenticated analysis (10)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **A1** | Custom request headers (`-H/--header`, repeatable) | Unlocks analyzing real endpoints; records `request_headers` on the response model so rules can use request context. | `fetcher.py`, `models.py`, `cli.py` | S | P0 | 1 |
| **A2** | Cookies: `--cookie`, `--cookie-jar` persisted across redirects and batch targets | Session-bearing scans; cookie jar makes multi-page flows consistent. | `fetcher.py`, `cli.py` | M | P1 | 1 |
| **A3** | Auth profiles (`--auth-profile`): YAML/TOML with headers, bearer, basic, cookies; secrets only via `${ENV_VAR}` | Repeatable authenticated scans without putting secrets on the command line; logger redaction extended to profile values. | new `auth.py`, `config.py`, `cli.py` | M | P1 | 1 |
| **A4** | Fix auth detection to use request headers; rewire CCA-040/041 | Makes the RFC 9111 §3.5 authenticated-caching check real for live scans (gap G1). | `models.py`, `context.py`, `rules/authentication.py`, tests | S | P0 | 0 |
| **A5** | Auth differential mode (`--auth-diff`): fetch unauthenticated then authenticated, compare status, body hash, headers | Detects identity-dependent responses that are shared-cacheable, or that look identical across identities. Strongest passive signal for cross-user exposure. | new `probes/auth_diff.py`, `analyzer.py` | L | P1 | 2 |
| **A6** | `--method GET/HEAD` plus HEAD-vs-GET header differential | Exposes the existing HEAD capability; finds headers dropped on HEAD and HEAD responses cached for GET. | `cli.py`, `fetcher.py`, new rule | S | P2 | 1 |
| **A7** | Conditional-request probe (`--probe-conditional`): replay `If-None-Match` / `If-Modified-Since` and analyze the `304` | 304 responses are where `Set-Cookie`, `Cache-Control`, `Vary` and `Expires` silently go missing. | new `probes/conditional.py` | M | P1 | 2 |
| **A8** | Freshness re-check (`--recheck-after N`): a second read-only request after N seconds | Observes `Age` progression and hit/miss transitions; confirms whether a stale copy is actually served. | new `probes/recheck.py` | L | P2 | 3 |
| **A9** | Proxy / vantage points (`--proxy`, `--proxy-list`) with per-vantage comparison | Finds geo- or edge-specific caching differences on your own CDN. | `fetcher.py`, `config.py`, `reporter.py` | M | P2 | 4 |
| **A10** | Scope lock and SSRF guard: `--scope`, `--scope-file`, host allowlist, block loopback/private/link-local/cloud-metadata addresses, re-validate every redirect hop, DNS-rebinding guard, `--max-requests` budget | Safety-critical: prevents the tool (especially GUI/API modes) from being used to reach internal networks, and keeps scans inside the authorized scope. | new `scope.py`, `validators.py`, `fetcher.py`, `webgui.py` | M | P0 | 1 |

### B. Cache semantics and new rule families (15)

New rule IDs are allocated in §4. Every rule ships with positive/negative tests, RFC/CWE references, and a false-positive note.

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **B1** | Freshness and validator rules (CCA-050..059) | Parses `Date`, `Expires`, `Last-Modified`; computes effective TTL; flags `Expires` in the past or malformed, `Expires` vs `max-age` conflict, `Pragma` misuse, `Age` greater than freshness lifetime (stale served), clock skew, weak vs strong `ETag` on partial content, RFC 9111 §4.2.2 heuristic freshness. | `parser.py`, `models.py`, new `rules/freshness.py` | M | P0 | 1 |
| **B2** | `Vary` analysis (CCA-060..069) | Missing `Vary` on negotiated content (`Accept-Encoding`, `Accept-Language`, `Origin`) is a top real-world cache-key bug; `Vary: Authorization`/`Cookie` gets a cache-key note; `Vary: User-Agent` gets a hit-ratio warning; `Vary` on untrusted headers gets an injection-awareness note. | new `rules/vary.py`, `parser.py` | M | P0 | 1 |
| **B3** | Directive coverage (CCA-070..079) | `must-revalidate` / `proxy-revalidate` gaps, `stale-while-revalidate` and `stale-if-error` windows on sensitive content, `private="field"` and `no-cache="field"` handling, `max-age` vs `s-maxage` divergence, `immutable` on mutable endpoints, `no-store` + `public`, duplicate conflicting directives (parser is last-one-wins today), `min-fresh` / `max-stale` / `only-if-cached` awareness. | `rules/cache_control.py`, `parser.py` | L | P1 | 1–2 |
| **B4** | RFC 9211 `Cache-Status` and `Proxy-Status` parsing plus rules (CCA-080..084) | Standardized hit/miss/stale, `ttl`, `collapsed-forwarding` become structured evidence for every other rule. | `parser.py`, `models.py`, new `rules/cache_status.py` | M | P1 | 1 |
| **B5** | Shared-cache evidence (CCA-085..089) | Classifies hit / miss / unknown from `X-Cache`, `CF-Cache-Status`, `X-Varnish`, `Via`, `Age`, `X-Cache-Hits`, `X-Served-By`, `X-Amz-Cf-*`, `X-Azure-Ref`; raises confidence on shared-cache findings. | new `rules/shared_cache.py`, `context.py` | M | P1 | 1 |
| **B6** | Targeted Cache-Control (RFC 9213) and vendor precedence (CCA-090..099) | Explains which header wins at the edge for Cloudflare, Fastly, Akamai, CloudFront, Azure Front Door, Vercel, Netlify; adds `Surrogate-Key`, `X-Cache-Key`, `CF-Edge-Cache`, `CDN-Cache-Control` interactions. | `rules/cdn.py`, new `vendors.py` | M | P1 | 2 |
| **B7** | Conditional / 304 rules (CCA-150..159), depends on A7 | Flags `Set-Cookie` on 304, missing `Cache-Control` on 304, cacheable 304 for sensitive resources, validator mismatch. | new `rules/conditional.py` | S–M | P1 | 2 |
| **B8** | CORS × cache rules (CCA-100..109) | `Access-Control-Allow-Origin: *` or reflected origin on shared-cacheable responses; missing `Vary: Origin`; long `Access-Control-Max-Age` on sensitive preflights. | new `rules/cors.py` | M | P1 | 2 |
| **B9** | Security-header × cache rules (CCA-110..119) | `Clear-Site-Data` on a cacheable logout response, security headers lost on 304, cached error pages missing `X-Frame-Options`/CSP, `Content-Disposition` downloads. | new `rules/security_headers.py` | M | P2 | 2 |
| **B10** | Browser / PWA rules (CCA-120..129) | Service-worker script and manifest cacheability, `Service-Worker-Allowed`, `Clear-Site-Data: "cache"`, back/forward-cache exposure of `no-store`-less sensitive pages. | new `rules/browser.py` | M | P2 | 3 |
| **B11** | Cookie depth (CCA-130..139) | `Set-Cookie` on a shared-cache HIT, cookie `Domain`/`Path` scope vs cache key, `SameSite=None` on cacheable responses, session cookie on 304, cookie lifetime vs cache lifetime mismatch. | `rules/cookies.py` | M | P1 | 2 |
| **B12** | Status-code cacheability (CCA-140..144) | Applies the RFC 9111 §3 heuristically cacheable set (200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501); flags cached 401/403 and user-specific error pages. | new `rules/status.py` | M | P1 | 2 |
| **B13** | Redirect-chain caching (CCA-145..149) | Per-hop policies on 301/302/307/308, long-lived cached redirects with user-specific targets, cross-origin redirect caching, login redirects cached publicly. | new `rules/redirects.py`, `analyzer.py` | S–M | P1 | 2 |
| **B14** | Encoding and range cache correctness | Missing `Vary: Accept-Encoding` on compressible types, `no-transform` gaps, 206/Range caching and `If-Range` validators. | `rules/vary.py`, `rules/freshness.py` | S–M | P2 | 3 |
| **B15** | Reference and taxonomy refresh | Update citations from RFC 7234 to RFC 9111 (authenticated caching is §3.5); tag every rule with CWE-524 / CWE-525 where applicable plus OWASP references; import `__version__` instead of hardcoding. | `rules/severity.py`, `rules/authentication.py`, `models.py` | S | P0 | 0 |

### C. Detection intelligence (8)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **C1** | PII and secret scanner for bodies with strict redaction | Detects emails, phones, card numbers (Luhn), national IDs, JWTs, API keys, cloud keys, private keys; boosts sensitivity and shows **redacted** evidence (e.g. `j***@example.com`, `4111…1111`). | new `body/pii.py`, `scoring.py`, `logger.py` | L | P1 | 2 |
| **C2** | Structured body inspection | JSON key heuristics (`email`, `token`, `balance`, `ssn`), HTML form and password-input detection via BeautifulSoup (already a dependency, currently unused — G7), GraphQL response shapes. | new `body/structured.py`, `scoring.py` | M | P1 | 2 |
| **C3** | Identity-signal headers | `X-User-Id`, `X-Account-Id`, `X-Authenticated-User`, `WWW-Authenticate`, `X-Request-ID`/`X-Correlation-ID` as sensitivity signals. | `scoring.py` | S | P1 | 1 |
| **C4** | Vendor and stack fingerprinting | Identifies CDN/proxy/origin (Cloudflare, Fastly, Akamai, CloudFront, Azure Front Door, Vercel, Netlify, Varnish, Nginx, Apache, IIS) and attaches vendor-specific guidance and header precedence. | new `vendors.py`, `reporter.py` | M | P1 | 2 |
| **C5** | Explainable numeric risk score (0–100) | Severity × confidence × exposure (shared vs private) × freshness window × sensitivity, with the formula and per-factor breakdown shown. Enables ranking, trending and thresholds while keeping the existing labels. | `scoring.py`, `models.py`, `reporter.py` | M | P1 | 1 |
| **C6** | Sensitivity profiles and custom signals | Organization-specific path patterns, keywords and header names via config (`--sensitivity-profile`). | `scoring.py`, `config.py` | S–M | P1 | 1 |
| **C7** | Confidence calibration | Uses cache evidence (B5), auth differential (A5) and body findings (C1/C2) to raise or lower confidence automatically; shows what would raise it. | `scoring.py`, `context.py` | M | P2 | 3 |
| **C8** | "Why" trace for every heuristic | Per-signal weights and the score arithmetic in the report, so no finding is a black box. | `scoring.py`, `reporter.py` | S | P1 | 1 |

### D. Input sources and discovery (8)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **D1** | HAR import (browser DevTools, Chrome/Firefox/Edge) | Offline analysis of a real browsing session, **including request headers** — so auth rules work without touching the target again. | new `inputs/har.py`, `cli.py` | L | P1 | 2 |
| **D2** | Burp Suite / OWASP ZAP / mitmproxy export import | Works from existing pentest captures; no re-scanning. | new `inputs/proxy_exports.py` | M | P2 | 2 |
| **D3** | cURL command and Postman collection import | Paste a `curl` line, get an analysis; import a collection as a batch. | new `inputs/curl_postman.py` | M | P2 | 3 |
| **D4** | OpenAPI / Swagger import | Builds the endpoint inventory, flags auth-sensitive routes, and binds route patterns to policy rules (F2). | new `inputs/openapi.py` | M | P1 | 3 |
| **D5** | Same-origin crawler plus `sitemap.xml` / `robots.txt` discovery | Turns one URL into a scoped, rate-limited batch; scope lock (A10) and content-type filters keep it controlled. | new `discovery/crawler.py`, `cli.py` | L | P1 | 3 |
| **D6** | Sensitive-endpoint wordlist probe (opt-in) | Probes common authenticated paths (`/api/me`, `/account`, `/profile`, `/graphql`, `/debug`) on your own app. | `discovery/wordlist.py` | M | P2 | 3 |
| **D7** | stdin / pipe and directory inputs | Read URL lists from stdin (`batch -`) and analyze a directory of captures (`--responses-dir ./captures`); fits Unix pipelines and CI artifacts. | `cli.py`, `parser.py` | S | P1 | 1 |
| **D8** | Response recorder and replay (`--record-dir`, `replay`) | Saves fetched responses as fixtures for offline re-analysis and regression tests. | `fetcher.py`, `cli.py` | M | P2 | 2 |

### E. Output, reporting and integrations (10)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **E1** | SARIF 2.1.0 output | Uploads to GitHub code scanning; includes rule metadata, CWE tags, fingerprints for dedupe. | new `reporters/sarif.py` | M | P1 | 1 |
| **E2** | JUnit XML, GitHub Actions annotations, `--fail-on`, `--max-findings` | First-class CI gating beyond the current HIGH-only exit code. | new `reporters/junit.py`, `cli.py` | S | P1 | 1 |
| **E3** | NDJSON streaming output | Constant-memory reporting for very large batches; easy to pipe into `jq`. | `reporter.py`, `cli.py` | S | P2 | 2 |
| **E4** | Interactive self-contained HTML report | Client-side filters, search, collapsible evidence, light/dark, print CSS; no external assets. | `reporter.py` | M | P2 | 2 |
| **E5** | Executive and compliance report | Per-domain rollups, trends, top risks, and a compliance **mapping** (PCI DSS, GDPR, HIPAA, SOC 2, OWASP ASVS, NIST). Explicit "mapping, not certification" disclaimer; clause-level mappings must be verified before release. | new `reporters/executive.py` | L | P2 | 3 |
| **E6** | SIEM export (Elastic Common Schema JSON, CEF, syslog) | Feeds SOC pipelines. | new `reporters/siem.py` | M | P3 | 4 |
| **E7** | Issue-tracker export (GitHub Issues via `gh`, Jira/Linear webhooks) | Turns findings into tracked work, deduped by fingerprint. | new `integrations/issues.py` | M | P3 | 4 |
| **E8** | Redaction and data-minimization controls | `--redact`, `--no-evidence`, `--safe-share`, PII hashing; reports safe to paste into tickets. | `reporter.py`, `logger.py` | S | P0 | 1 |
| **E9** | Machine-readable rule catalog | `rules --json`, `rules --markdown`, generated rule docs site; keeps docs and engine in sync (fixes G8). | `rules/registry.py`, `cli.py` | S | P1 | 2 |
| **E10** | Report merge and summary | `report --merge a.json b.json`, `report --summary` for multi-run aggregation. | `cli.py`, `reporter.py` | S | P2 | 2 |

### F. Workflow, baselines, policy and CI/CD (10)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **F1** | Baseline and regression diff | `baseline save`, `diff before.json after.json` → new / fixed / changed findings, risk delta, exit code on regression. Answers "did this deploy make caching worse?". | new `diff.py`, `cli.py` | M | P1 | 1 |
| **F2** | Policy-as-code (`policy.yaml`) | Declare required caching per route pattern (e.g. `/api/**` → `no-store`; `/static/**` → `public, immutable`); violations become findings with stable `POL-###` IDs. | new `policy.py`, `rules/` | L | P1 | 2 |
| **F3** | Compliance packs | Preset policy files for PCI DSS, GDPR, HIPAA, SOC 2, OWASP ASVS; ships as data, not code. | `policies/` | M | P2 | 3 |
| **F4** | Suppressions and waivers | File with rule, target glob, owner, reason, expiry; expired waivers fail the run; `suppressions list` for audit. | new `suppressions.py`, `analyzer.py` | M | P1 | 1 |
| **F5** | Ready-made CI integrations | GitHub Action, GitLab CI template, pre-commit hook, Jenkins/Azure snippets. | `.github/`, `ci/` | M | P1 | 2 |
| **F6** | Watch mode with drift alerts | `watch --interval` re-scans and alerts on policy change or threshold breach via Slack, Discord, Teams, generic webhook, SMTP. | new `watch.py`, `integrations/` | L | P2 | 3 |
| **F7** | Scan history store (SQLite) | `history`, `stats`, trend queries, retention policy; powers GUI trends and watch mode. | new `storage.py` | M | P2 | 3 |
| **F8** | Config file and named profiles | `cca.toml` with profiles; precedence CLI > env > file > defaults. Repeatable runs without long command lines. | `config.py`, `cli.py` | S | P1 | 1 |
| **F9** | Changed-endpoints-only mode | Diffs URL lists or OpenAPI specs so CI scans only what changed. | `cli.py`, `inputs/openapi.py` | S–M | P2 | 3 |
| **F10** | Batch gating and exit codes | `batch` gains `--fail-on` and a non-zero exit on threshold breach (fixes G10). | `cli.py` | S | P0 | 0 |

### G. Remediation and explainability (5)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **G1** | Remediation snippet generator (`fix`) | Per finding, ready-to-paste config for Nginx, Apache, Caddy, IIS, Cloudflare, CloudFront, Fastly, Varnish, Vercel/Next.js, Netlify, Express, Django, Rails, Spring. From finding to fix in one command. | new `remediation/`, `cli.py` | L | P1 | 2 |
| **G2** | Policy simulator (`simulate "public, max-age=600"`) | Shows what browser, shared proxy and CDN will each do: store or not, effective TTL, revalidation, heuristic freshness, stale windows. Doubles as a teaching tool. | new `simulator.py`, `cli.py` | M | P1 | 2 |
| **G3** | `explain CCA-###` and `--why` | Rationale, RFC/CWE/OWASP references, examples, false-positive notes, and the sensitivity score trace. | `cli.py`, `rules/registry.py`, `scoring.py` | M | P1 | 2 |
| **G4** | Fix verification (`verify`) | Re-scan and confirm each finding is resolved; reports regressions; pairs with F1. | `cli.py`, `diff.py` | M | P2 | 3 |
| **G5** | Suggested header per finding in every format | Concrete header lines alongside the prose recommendation. | `rules/severity.py`, `reporter.py` | S | P1 | 2 |

### H. Platform (7)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **H1** | Async batch engine | `httpx.AsyncClient`, connection pooling, adaptive rate limiting, `Retry-After`, circuit breaker; target 5–10× throughput (fixes G14). | new `async_fetcher.py`, `cli.py` | L | P2 | 3 |
| **H2** | REST API server mode | OpenAPI spec, API-key auth, rate limiting, SSRF guard (A10), async jobs; lets other tools and scripts consume it. | new `server/` | L | P2 | 3 |
| **H3** | GUI v2 | Projects, scan history and trends, diff view, filters/search, remediation snippets, rule docs, exports, keyboard shortcuts, light/dark; CSRF protection and auth whenever not bound to loopback. | `webgui.py` | L | P2 | 3 |
| **H4** | Packaging and distribution | Docker image (non-root), single-file binary, Homebrew tap, pipx, SBOM and signed releases. | `Dockerfile`, `packaging/` | M | P2 | 4 |
| **H5** | `doctor` and `selftest` | Environment, TLS, DNS, config and dependency sanity checks; built-in parser/rule self-test. | `cli.py` | S | P2 | 2 |
| **H6** | OpenTelemetry metrics and traces | Observability for server and watch modes. | `server/`, `watch.py` | M | P3 | 4 |
| **H7** | Portable scan bundles (`.cca`) | Archive of responses plus results, optionally encrypted, for sharing and audit. | new `bundle.py` | M | P3 | 4 |

### I. Extensibility and governance (6)

| ID | Feature | Why it makes the tool stronger | Touches | Effort | Pri | Phase |
|---|---|---|---|---|---|---|
| **I1** | Plugin API for third-party rule packs | Entry-point discovery, `plugins list/install`, sandboxed metadata; community rules without forking. | new `plugins.py`, `rules/` | L | P2 | 3 |
| **I2** | Declarative custom rules in YAML | Matchers on path, status, headers, directives, body → severity and message; org-specific checks with no Python. | new `rules/custom.py` | M | P1 | 3 |
| **I3** | Rule lifecycle controls | Enable/disable, severity overrides, deprecation policy, stable IDs, generated registry (fixes G8). | `rules/registry.py`, `rules/__init__.py` | S | P1 | 1 |
| **I4** | Audit trail | Append-only, hash-chained record of who scanned what, when, under which scope; exportable. | new `audit.py` | M | P3 | 4 |
| **I5** | Safety controls | Dry-run/plan mode, global and per-host request budgets, scope enforcement, explicit authorization acknowledgement. | `cli.py`, `scope.py` | M | P1 | 1 |
| **I6** | Quality enablers | Hypothesis fuzzing for parsers, golden corpus of real responses, mutation testing, coverage gate, CI matrix (3.9–3.13 × Linux/macOS/Windows), ruff + mypy, GUI tests (fixes G13). | `tests/`, `.github/workflows/` | M | P1 | 1 |

---

## 4. Rule-ID allocation

Existing IDs stay frozen. New families take the next free ranges:

| Range | Family | Source |
|---|---|---|
| `CCA-050`–`059` | Freshness and validators | B1 |
| `CCA-060`–`069` | `Vary` and cache keys | B2, B14 |
| `CCA-070`–`079` | Directive coverage | B3 |
| `CCA-080`–`089` | `Cache-Status`, shared-cache evidence | B4, B5 |
| `CCA-090`–`099` | Targeted / vendor cache control | B6 |
| `CCA-100`–`109` | CORS × cache | B8 |
| `CCA-110`–`119` | Security headers × cache | B9 |
| `CCA-120`–`129` | Browser / PWA | B10 |
| `CCA-130`–`139` | Cookie depth | B11 |
| `CCA-140`–`149` | Status codes and redirects | B12, B13 |
| `CCA-150`–`159` | Conditional / 304 | B7 |
| `CCA-160`–`169` | Auth differential | A5 |
| `CCA-170`–`179` | Body content (PII, structure) | C1, C2 |
| `POL-###` | Policy-as-code violations (user-defined) | F2 |
| `CUSTOM-###` | YAML custom rules (user-defined) | I2 |

Rules the engine defines but that never fire in a given scan (e.g. CCA-009) keep
their IDs; IDs are never reused or renumbered.

---

## 5. Phased delivery plan

### Phase 0 — v1.0.1 "Correctness" (1 week)

Scope: A4, B15, F10, G11 version fix, remove or use the unused `bs4` dependency (G7).

Exit criteria: auth rules fire correctly in tests for request-bearing inputs;
all citations reference RFC 9111; `batch` gates on HIGH; no dead dependency.

### Phase 1 — v1.1 "Trustworthy results" (4–6 weeks)

Scope: A1, A2, A3, A6, A10, B1, B2, B3 (first half), B4, B5, C3, C5, C6, C8,
D7, E1, E2, E8, F1, F4, F8, G5, I3, I5, I6.

Exit criteria:
* Rule count ≥ 50 (20 today), each with positive and negative tests.
* Authenticated scans work end to end with profiles; secrets never appear in logs or reports.
* SARIF uploads cleanly to GitHub code scanning.
* `diff` and `baseline` usable in CI; `--fail-on` documented.
* Scope lock blocks private and metadata addresses, including via redirects.
* Coverage ≥ 90% on `parser`, `rules`, `scoring`.

### Phase 2 — v1.5 "Coverage and context" (6–8 weeks)

Scope: A5, A7, B3 (second half), B6, B7, B8, B9, B11, B12, B13, C1, C2, C4,
D1, D2, D8, E3, E4, E9, E10, F2, F5, G1, G2, G3, H5.

Exit criteria:
* Rule count ≥ 90.
* HAR import reproduces live findings for the same session.
* PII evidence is redacted in every output format (verified by tests).
* `fix` emits snippets for at least 10 stacks; `simulate` matches expected tier behavior in a test matrix.
* Policy file can express and enforce route-level caching requirements.

### Phase 3 — v2.0 "Platform" (8–10 weeks)

Scope: A8, B10, B14, C7, D3, D4, D5, D6, E5, F3, F6, F7, F9, G4, H1, H2, H3, I1, I2.

Exit criteria:
* API serves scans with auth, rate limits and SSRF guard; OpenAPI published.
* GUI v2 shows history, trends and diffs; safe when bound off-loopback.
* Async engine sustains ≥ 50 req/s on 8 workers against a local fixture server.
* Plugin and YAML rule packs load without engine changes.

### Phase 4 — v2.5 "Ecosystem" (ongoing)

Scope: A9, E6, E7, H4, H6, H7, I4.

Exit criteria: signed releases with SBOM; Docker and binary artifacts; SIEM and
issue-tracker integrations documented with examples.

---

## 6. Architecture changes to make first

These unlock most of the catalog and should land in Phase 1 before the bulk of
the rules:

1. **Request context in the model.** Add `HttpRequest` (method, URL, headers, cookies) and attach it to `HttpResponse` / `AnalysisContext`. Fixes G1 and enables A1–A5, D1.
2. **Rule engine v2.** Rules become registered units with metadata (ID, title, default severity, CWE, references, tags, since, deprecated). Generate `registry.py` output from the rules themselves so docs and engine cannot drift (G8).
3. **Structured evidence.** Replace `evidence: List[str]` with typed evidence items (kind, header, value, redacted flag, source) so redaction (E8) and SARIF (E1) are reliable.
4. **Scoring v2.** Numeric score plus severity, with a per-factor breakdown (C5, C8).
5. **Fetcher protocol.** One interface with sync and async implementations (H1), plus a shared probe layer for A5/A7/A8.
6. **Config layering.** CLI > env > `cca.toml` > defaults, with named profiles (F8).
7. **Renderer registry.** Formats become plugins so SARIF, JUnit, NDJSON, SIEM drop in without touching `analyzer.py`.
8. **Storage.** SQLite for history, baselines, suppressions and audit (F1, F4, F7, I4).

---

## 7. Success metrics

| Area | Today | Target after Phase 2 | Target after Phase 4 |
|---|---|---|---|
| Rules | 20 | 90+ | 120+ incl. policy/custom |
| Caching header fields parsed | 10 | 25+ | 35+ |
| Input formats | 5 | 9+ | 14+ |
| Output formats | 5 | 9 | 12 |
| False-positive rate on a 200-response curated corpus | not measured | < 5% | < 3% |
| Batch throughput (8 workers) | ~5 req/s | ~15 req/s | ≥ 50 req/s |
| Test count / coverage | 70 / not gated | 200+ / ≥ 90% core | 400+ / ≥ 90% overall |
| Findings with RFC + CWE references | 0 | 100% | 100% |

The false-positive corpus should be built from real, authorized captures of
well-configured sites (static assets, public APIs, authenticated dashboards)
with expected outcomes labelled by hand.

---

## 8. Non-goals (keep the identity)

* No active exploitation: cache poisoning, cache deception, request smuggling, auth bypass, credential stuffing.
* No evasion features (header smuggling, fingerprint spoofing to bypass WAFs).
* No scanning without authorization; no default telemetry; no cloud dependency — local-first.
* Not a general web vulnerability scanner; stay the best tool for HTTP caching.

---

## 9. Decisions needed from the maintainer

1. **Scope of "passive."** Are multi-request probes (A5 auth differential, A7 conditional, A8 re-check) acceptable under the passive-only promise? They are read-only `GET`/`HEAD`, but they change the request count and should be opt-in and clearly documented.
2. **Python floor.** Stay on 3.9 or move to 3.10+? Moving simplifies typing and unlocks newer `httpx`/`pydantic` features.
3. **New dependencies.** Proposed: `PyYAML` or `tomli` (policy/config), `hypothesis` (fuzzing), `rich` already present, `uvicorn`/`fastapi` (API, optional), `beautifulsoup4` already declared. Any objections to optional extras (`[api]`, `[fuzz]`)?
4. **GUI direction.** Keep Flask server-rendered, or move to FastAPI plus a small SPA so the API server and GUI share one codebase?
5. **Release cadence.** Semver with stable rule IDs; suggested train: patch monthly, minor quarterly.
6. **Phase 1 cut line.** If only 4 weeks are available, the recommended cut is A1, A3, A4, A10, B1, B2, B4, B5, C5, E1, E2, F1.

---

## 10. First two weeks — quick wins

| Day | Task | Feature |
|---|---|---|
| 1–2 | Request-side headers in the model; fix auth detection; tests | A4 |
| 3 | `-H/--header`, `--cookie`, `--method` flags | A1, A2, A6 |
| 4 | Batch exit code, version import fix, RFC 9111 citations | F10, B15 |
| 5 | `Date`/`Expires`/`Last-Modified` parsing and effective-TTL helper | B1 (part) |
| 6–7 | Freshness rules CCA-050..059 | B1 |
| 8–9 | `Vary` rules CCA-060..069 | B2 |
| 10 | `Cache-Status` and `X-Cache` parsing | B4, B5 |
| 11 | Numeric risk score with breakdown | C5 |
| 12 | SARIF output | E1 |
| 13 | `--fail-on` and JUnit | E2 |
| 14 | Baseline + diff | F1 |

---

*Prepared 2026-12-06 from a review of `cache_analyzer/` at commit `36822ed`.*
