<div align="center">

# 🛡️ Cache-Control Analyzer

### 🔍 Passive HTTP caching security analysis — spot unsafe cache policies before an attacker, an auditor, or an incident does.

**157 rules · 26 CLI commands · 15 report formats · 9 input modes · REST API · Web GUI · Policy-as-Code**

<br>

[![Version](https://img.shields.io/badge/version-2.0.0-blueviolet?style=for-the-badge)](https://github.com/mrdineshpathro-dot/CacheScope/releases)
[![Python](https://img.shields.io/badge/python-3.9%20%7C%203.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB?style=for-the-badge&logo=python&logoColor=white)](pyproject.toml)
[![License](https://img.shields.io/badge/license-MIT-green?style=for-the-badge)](LICENSE)
[![Rules](https://img.shields.io/badge/rules-157-orange?style=for-the-badge)](cache_analyzer/rules)
[![Tests](https://img.shields.io/badge/tests-201%20passing-brightgreen?style=for-the-badge)](tests)
[![Mode](https://img.shields.io/badge/mode-passive%20%7C%20read--only-informational?style=for-the-badge)](#-security-considerations)

<br>

[⚡ Quick Start](#-quick-start) · [✨ What's New](#-whats-new-in-v20) · [🚀 Features](#-features) · [🖥️ CLI](#-cli-reference) · [🧠 Rules](#-rule-engine) · [🌐 GUI & API](#-web-gui--rest-api) · [📜 Policy](#-policy-as-code) · [🗺️ Roadmap](ROADMAP.md)

</div>

---

> [!WARNING]
> **Authorized use only.** This tool performs **passive, read-only analysis** (ordinary `GET`/`HEAD` requests plus header/body inspection). It does **not** attempt exploitation, cache poisoning, cache deception, authentication bypass, credential theft, brute forcing, or any other form of unauthorized access.
> **Only scan systems you own or are explicitly authorized to test.**

---

## 📑 Table of Contents

- [✨ What's New in v2.0](#-whats-new-in-v20)
- [💡 Why Cache Configuration Matters](#-why-cache-configuration-matters)
- [🚀 Features](#-features)
- [⚡ Quick Start](#-quick-start)
- [📥 Input Modes](#-input-modes)
- [🖥️ CLI Reference](#-cli-reference)
- [🧪 Recipes](#-recipes)
- [🔬 Opt-In Probes](#-opt-in-probes)
- [🧠 Rule Engine](#-rule-engine)
- [📊 Severity, Confidence & Scoring](#-severity-confidence--scoring)
- [📤 Output Formats](#-output-formats)
- [🌐 Web GUI & REST API](#-web-gui--rest-api)
- [📜 Policy-as-Code](#-policy-as-code)
- [🗄️ History, Baselines, Audit & Bundles](#️-history-baselines-audit--bundles)
- [🔌 Integrations & Telemetry](#-integrations--telemetry)
- [⚙️ Configuration](#️-configuration)
- [🐳 Docker & CI/CD](#-docker--cicd)
- [🏗️ Project Structure](#️-project-structure)
- [🧪 Testing](#-testing)
- [🛠️ Troubleshooting](#️-troubleshooting)
- [🔒 Security Considerations](#-security-considerations)
- [🗺️ Roadmap](#️-roadmap)
- [📄 License](#-license)
- [👨‍💻 Creator & Support](#-creator--support)

---

## ✨ What's New in v2.0

<table>
<tr><td>🧠</td><td><b>Rule engine v2</b> — <b>157 rules</b> (was 20) across 20 modules: freshness, <code>Vary</code>, CORS, browser/service-worker, cookie depth, redirects, conditional requests, auth differential, body content, and vendor cache status.</td></tr>
<tr><td>🔬</td><td><b>Opt-in probes</b> — auth differential, conditional (304) replay, HEAD-vs-GET comparison, and timed re-check. Still only ordinary <code>GET</code>/<code>HEAD</code> requests.</td></tr>
<tr><td>📥</td><td><b>9 input modes</b> — URL, raw response, headers, JSON, <b>HAR</b>, <b>Burp XML</b>, <b>ZAP JSON</b>, directory of captures, and <b>cURL</b> replay.</td></tr>
<tr><td>📤</td><td><b>15 output formats</b> — adds SARIF, JUnit, NDJSON, ECS, CEF, syslog, GitHub annotations, and executive HTML/Markdown.</td></tr>
<tr><td>🌐</td><td><b>REST API</b> + a rebuilt <b>Flask Web GUI</b> with CSRF protection, scope guard, host guard, API keys, rate limiting, and scan history.</td></tr>
<tr><td>📜</td><td><b>Policy-as-Code</b> — YAML/TOML/JSON policies, declarative custom rules, time-boxed suppressions, sensitivity profiles, and 6 ready-made policy packs (OWASP ASVS, PCI DSS, GDPR, HIPAA, SOC 2, strict baseline).</td></tr>
<tr><td>🔁</td><td><b>Lifecycle tooling</b> — <code>diff</code>, <code>verify</code>, <code>watch</code>, <code>baseline</code>, <code>history</code>, <code>trend</code>, and hash-chained <code>audit</code> trail.</td></tr>
<tr><td>🧰</td><td><b>Helpers</b> — <code>simulate</code> (browser/proxy/CDN tiers), <code>fix</code> (14 stacks), <code>discover</code>, <code>import</code>, <code>doctor</code>, <code>selftest</code>, <code>vantage</code>, encrypted <code>bundle</code>, <code>issues</code> export, and <code>plugins</code>.</td></tr>
<tr><td>🛡️</td><td><b>Safer by default</b> — scope enforcement (<code>warn</code>/<code>strict</code>/<code>allowlist</code>), request budgets, rate limits, redaction, <code>--safe-share</code>, and path-traversal-safe outputs.</td></tr>
</table>

---

## 💡 Why Cache Configuration Matters

A caching policy that is perfect for a static marketing page can be **dangerous** for an authenticated dashboard, an API response, or a password-reset page.

- 🌐 **Shared caches** (CDNs, reverse proxies, corporate proxies) can store a response and replay it to a *different* user when the cache key does not account for identity.
- 📢 **`Cache-Control: public`** on personal data, session details, or internal identifiers can cause **cross-user data exposure**.
- 🤷 **Missing or weak `Cache-Control`** leaves caching to heuristics that differ between browsers, proxies, and CDNs.
- 🎭 **CDN-specific headers** (`Surrogate-Control`, `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`) can silently override the standard policy at the edge.
- 🔐 **RFC 9111 §3.5** restricts how shared caches may reuse responses to `Authorization`-bearing requests — an easy rule to get wrong.

Cache-Control Analyzer finds these mismatches and explains them in plain language, with evidence and a ready-to-paste fix.

---

## 🚀 Features

### 🔎 Analysis

- 🧩 **Correct `Cache-Control` parsing** — directives, parameters, quoted values, duplicates, and malformed input, all handled without raising.
- 🕵️ **Sensitive-content heuristics** — URL patterns, headers, cookies, status codes, content types, request context, and an optional capped body sample combine into a `LOW` / `MEDIUM` / `HIGH` likelihood with confidence and rationale. *Never claims certainty from a URL pattern alone.*
- 🧠 **157 explainable rules** with stable IDs (`CCA-###`), severity, confidence, evidence, affected headers, references (RFC 9111/9211/9213, CWE, OWASP WSTG), and remediation.
- 🍪 **Cookie-aware** — session/auth-like cookies on shared-cacheable responses, `Secure`/`HttpOnly`, domain/path scope, cookie lifetime vs. cache lifetime, and `Set-Cookie` on cache hits.
- 🔐 **Auth-aware** — request-side `Authorization` detection and the RFC 9111 §3.5 shared-cache rule.
- 🌍 **CDN/proxy-aware** — `Surrogate-Control`, `CDN-Cache-Control`, `Cloudflare-CDN-Cache-Control`, `Cache-Status`, `X-Cache`, `CF-Cache-Status`, `Age`, `Via`, and more.
- 🧬 **Body content scanning** (capped) — PII patterns, secrets/tokens, and sensitive structures such as GraphQL envelopes.
- 🧭 **Scope guard** — `warn`, `strict`, or `allowlist` modes plus a global request budget and rate limiting.

### 🛠️ Workflow

- ⚡ **Async batch engine** with worker pool, rate limiting, retries, and per-target error isolation.
- 🔁 **Diff & verify** — compare two reports (new / fixed / changed / regressions) or re-scan against a baseline.
- 👀 **Watch mode** — re-scan on an interval and alert on drift via Slack, Discord, Teams, or a generic webhook.
- 🗄️ **SQLite history** with labels, statistics, and risk-score trends.
- 📦 **Portable bundles** — optionally encrypted `.cca` archives containing a report and its captured responses.
- 🔏 **Hash-chained audit trail** for tamper-evident scan records.
- 🧾 **Issue export** — GitHub Issues, Jira, and Linear (dry run by default).

### 📣 Reporting

- 🎨 **15 output formats** including SARIF (code scanning), JUnit (CI test reports), ECS/CEF/syslog (SIEM), GitHub annotations, and executive summaries.
- 🧽 **Redaction** — `--redact`, `--no-evidence`, and `--safe-share` (redact everything and drop bodies) for tickets and shared reports.
- 🧮 **`--why`** shows the score arithmetic and every sensitivity signal behind a result.
- 🔧 **`fix`** generates copy-paste snippets for **14 stacks**: nginx, Apache, Caddy, IIS, Cloudflare, CloudFront, Fastly, Varnish, Vercel, Netlify, Express, Django, Rails, Spring.

---

## ⚡ Quick Start

### 📦 Install

```bash
git clone https://github.com/mrdineshpathro-dot/CacheScope.git
cd CacheScope

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install -e ".[all]"            # everything (GUI, YAML policies, bundles, telemetry)
# or: pip install -r requirements.txt
```

<details>
<summary>🪟 Windows / 🐍 other install options</summary>

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[all]"
```

| Extra | Installs | Needed for |
|---|---|---|
| `gui` | Flask | `gui`, `serve` |
| `yaml` | PyYAML | YAML policies, profiles, custom rules |
| `bundle` | cryptography | encrypted `bundle create` |
| `otel` | OpenTelemetry API | telemetry spans/metrics |
| `dev` | pytest, hypothesis, Flask, PyYAML, cryptography | running the test suite |
| `all` | all of the above | everything |

</details>

### 🩺 First run

```bash
python main.py doctor              # environment check
python main.py selftest            # built-in parser + rule-engine self-test
python main.py version             # banner, version, authorized-use notice
```

### 🎯 First scan

```bash
# Analyze a live URL you are authorized to test
python main.py analyze https://staging.example.com/account \
  --scope staging.example.com --scope-mode strict

# Analyze a saved response — no network required
python main.py analyze --response examples/raw_response_sensitive.txt

# Batch scan with rate limiting and a SARIF report
python main.py batch urls.txt --scope example.com --workers 8 --rate-limit 5 \
  -f sarif -o output/report.sarif
```

> 💡 When installed with `pip install -e .`, the `cache-analyzer` command is equivalent to `python main.py`.

---

## 📥 Input Modes

| Mode | Flag | Example |
|---|---|---|
| 🌐 Live URL | *(positional)* | `analyze https://example.com/account` |
| 📄 Raw response | `--response` | `analyze --response capture.txt` |
| 🧾 Headers file | `--headers` | `analyze --headers examples/headers_safe.txt` |
| 🧱 JSON fixture | `--json` | `analyze --json examples/response.json` |
| 🌍 HAR export | `--har` | `analyze --har devtools.har` |
| 🟠 Burp Suite XML | `--burp` | `analyze --burp items.xml` |
| 🟣 OWASP ZAP JSON | `--zap` | `analyze --zap messages.json` |
| 📁 Capture directory | `--responses-dir` | `analyze --responses-dir captures/` |
| 🌀 cURL command | `--curl` | `analyze --curl "curl -H 'Accept: application/json' https://example.com/api/me"` |

Need URLs instead of responses? `import` extracts them from HAR, Burp, ZAP, Postman, OpenAPI, or cURL, and `discover` finds them from a sitemap, `robots.txt`, a same-origin crawl, or a built-in sensitive-endpoint wordlist.

---

## 🖥️ CLI Reference

<details open>
<summary><b>📜 All 26 commands</b></summary>

| Command | What it does |
|---|---|
| `analyze` | Analyze a single target (URL, raw response, headers, JSON, HAR, Burp, ZAP, directory, or cURL) |
| `batch` | Analyze many authorized URLs concurrently |
| `discover` | Discover URLs from a base URL (sitemap, `robots.txt`, crawler, wordlist) |
| `import` | Extract URLs from a capture or API description |
| `parse` | Parse and display the directives in a `Cache-Control` value |
| `simulate` | Simulate how a browser, a shared proxy, and a CDN treat a policy |
| `rules` | List every rule with default severity and title |
| `explain` | Explain one rule: rationale, references, remediation, suggested header |
| `report` | Convert, merge, or summarize saved JSON reports |
| `diff` | Compare two reports: new, fixed, changed findings and risk-score deltas |
| `verify` | Re-scan a target and report which baseline findings are resolved, remain, or regressed |
| `fix` | Generate ready-to-paste remediation snippets for a report or a live URL |
| `watch` | Re-scan targets on an interval and alert on drift |
| `serve` | Run the REST API server |
| `gui` | Launch the local web GUI |
| `version` | Show version, authorized-use notice, and creator/support information |
| `doctor` | Check the environment: Python, dependencies, TLS, config, rule registry |
| `selftest` | Run the built-in parser and rule-engine self-test |
| `issues` | Export findings as tracked issues (dry run by default) |
| `vantage` | Compare cache headers for the same URL across proxy vantage points |
| `history` | Inspect the SQLite scan-history store (`list`, `show`, `stats`, `trend`, `prune`) |
| `baseline` | Manage named baselines (`save`, `show`) |
| `policy` | Policy-as-Code helpers (`validate`, `check`, `init`) |
| `config` | Configuration helpers (`show`, `init`) |
| `plugins` | Third-party rule packs (`list`, `load`) |
| `bundle` | Portable, optionally encrypted scan bundles (`create`, `show`) |
| `audit` | Hash-chained audit trail (`list`, `verify`, `export`) |

</details>

### 🎛️ Key `analyze` / `batch` flags

| Flag | Description |
|---|---|
| `--config` / `--profile` | Load `cca.toml` and select a named profile |
| `--scope` / `--scope-file` / `--scope-mode` | Allowed hosts and enforcement: `warn`, `strict`, `allowlist` |
| `--max-requests` | Global request budget for the run (`0` = unlimited) |
| `--timeout` / `--retries` / `--max-redirects` | Network behavior (ceilings: 120 s, 5 retries, 20 redirects) |
| `--method` | `GET` or `HEAD` |
| `-H` / `--cookie` / `--cookie-jar` | Extra request headers and cookies |
| `--auth-profile` / `--bearer-env` | Auth profiles with `${ENV_VAR}` secrets; never put tokens in files |
| `--proxy` | `http`, `https`, `socks5`, or `socks5h` proxy |
| `--no-body` / `--max-body-bytes` | Skip or cap body analysis (default 256 KB, ceiling 10 MB) |
| `--insecure` | Disable TLS verification (**lab/testing only**) |
| `--disable-rule` / `--severity-override` | Tune the engine: `CCA-070=LOW`, globs such as `CCA-1*` |
| `--policy` / `--custom-rules` / `--suppressions` / `--sensitivity-profile` | Policy-as-Code inputs |
| `--auth-diff` / `--probe-conditional` / `--probe-head` / `--recheck-after` | [Opt-in probes](#-opt-in-probes) |
| `-f` / `--format` | [Output format](#-output-formats) |
| `-o` / `--output` | Write the report to a file (path-traversal-safe; plain names go under `output/`) |
| `--redact` / `--no-evidence` / `--safe-share` | Shareable output |
| `--why` | Show score arithmetic and sensitivity signals |
| `--record-dir` | Save every fetched response as a replayable JSON fixture |
| `--history` / `--history-db` / `--label` | Store the scan in SQLite history |
| `--audit` / `--audit-log` | Append a hash-chained audit record |
| `--fail-on` / `--max-findings` | CI gates: exit `3` on severity, exit `4` on finding count |
| `-w` / `--workers` / `--rate-limit` / `--engine` | Batch concurrency (max 32 workers, 50 req/s), `async` or `sync` |
| `-v` / `--verbose` | Debug logging |

### 🚦 Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Error (for example, no target could be analyzed) |
| `2` | Usage error |
| `3` | Severity threshold breached (`--fail-on`), or `HIGH` risk when `--fail-on` is not given |
| `4` | Finding budget exceeded (`--max-findings`) |
| `130` | Interrupted |

---

## 🧪 Recipes

<details>
<summary>🚦 <b>CI gate with SARIF</b></summary>

```bash
python main.py batch urls.txt --scope staging.example.com \
  --rate-limit 2 --fail-on high -f sarif -o output/report.sarif
```

`--fail-on high` makes the command exit `3` when a `HIGH` finding exists, so the pipeline fails. Upload `output/report.sarif` to GitHub code scanning.
</details>

<details>
<summary>🔁 <b>Diff two reports / verify a fix</b></summary>

```bash
python main.py analyze https://staging.example.com/account -f json -o before.json
# ... deploy the fix ...
python main.py analyze https://staging.example.com/account -f json -o after.json

python main.py diff before.json after.json --min-severity MEDIUM --score-delta 10
python main.py verify https://staging.example.com/account --baseline before.json
```

`diff` exits `3` on a regression (`--no-fail-on-regression` to disable).
</details>

<details>
<summary>👀 <b>Watch for drift</b></summary>

```bash
python main.py watch urls.txt --interval 300 --score-delta 10 \
  --alert-channel slack --alert-webhook "$SLACK_WEBHOOK"
```
</details>

<details>
<summary>🧭 <b>Discover and scan</b></summary>

```bash
python main.py discover https://staging.example.com --sitemap --robots --crawl \
  --max-pages 100 --out urls.txt
python main.py batch urls.txt --scope staging.example.com --fail-on high
```
</details>

<details>
<summary>🧮 <b>Simulate a policy before shipping it</b></summary>

```bash
python main.py simulate "public, max-age=600" --last-modified "Wed, 21 Oct 2025 07:28:00 GMT" --authenticated
python main.py parse "public, max-age=60, stale-while-revalidate=600"
```
</details>

<details>
<summary>🔧 <b>Generate a fix for your stack</b></summary>

```bash
python main.py fix output/report.json --stack nginx --min-severity LOW
```
</details>

<details>
<summary>🧾 <b>Share safely / open issues</b></summary>

```bash
python main.py report output/report.json -f markdown --safe-share -o summary.md
python main.py issues output/report.json --tracker github --repo owner/name --min-severity HIGH   # dry run
python main.py issues output/report.json --tracker github --repo owner/name --create             # create
```
</details>

<details>
<summary>🔐 <b>Authenticated scans without leaking secrets</b></summary>

```yaml
# auth.yaml
headers:
  Authorization: "Bearer ${STAGING_TOKEN}"
cookies:
  session: "${STAGING_SESSION}"
```

```bash
export STAGING_TOKEN=... STAGING_SESSION=...
python main.py analyze https://staging.example.com/account \
  --auth-profile auth.yaml --auth-diff --scope staging.example.com
```
</details>

---

## 🔬 Opt-In Probes

Everything below is **disabled by default** and issues only ordinary `GET`/`HEAD` requests against targets you are authorized to test.

| Probe | Flag | What it observes |
|---|---|---|
| 🔐 Auth differential | `--auth-diff` | Compares the unauthenticated and authenticated responses (status, body, cache headers, cookies) |
| 🔁 Conditional replay | `--probe-conditional` | Replays the validator and inspects the `304 Not Modified` headers |
| 📏 HEAD vs GET | `--probe-head` | Compares `HEAD` headers with `GET` headers |
| ⏱️ Re-check | `--recheck-after N` | Re-requests after *N* seconds to observe `Age`/hit transitions |

Probe findings use the `CCA-150`–`CCA-169` and `CCA-180`–`CCA-186` ranges.

---

## 🧠 Rule Engine

**157 rules** live in `cache_analyzer/rules/`, each registered with a stable ID so findings can be tracked across releases.

| Range | Module | Focus |
|---|---|---|
| `CCA-001`–`009` | `sensitive_content.py` | Sensitivity × cache-policy interaction (core) |
| `CCA-010`–`019` | `cache_control.py` | Directive-level correctness |
| `CCA-020`–`029` | `cdn.py` | CDN / shared-cache headers |
| `CCA-030`–`039` | `cookies.py` | Cookie-aware caching risk |
| `CCA-040`–`049` | `authentication.py` | RFC 9111 §3.5 `Authorization` heuristics |
| `CCA-050`–`059` | `freshness.py` | Lifetimes, validators, staleness |
| `CCA-060`–`069` | `vary.py` | `Vary` and cache keys |
| `CCA-070`–`079` | `directives.py` | Directive coverage (`must-revalidate`, conflicts, duplicates) |
| `CCA-080`–`089` | `cache_status.py` | `Cache-Status` and observed hits |
| `CCA-090`–`099` | `targeted.py` | Targeted / vendor cache control |
| `CCA-100`–`109` | `cors.py` | CORS × caching |
| `CCA-110`–`119` | `security_headers.py` | Security headers × caching |
| `CCA-120`–`129` | `browser.py` | Browser cache, back/forward cache, service workers |
| `CCA-130`–`139` | `cookie_depth.py` | Cookie scope, lifetime, and cache interaction |
| `CCA-140`–`149` | `status.py`, `redirects.py` | Status codes and redirect chains |
| `CCA-150`–`159` | `conditional.py` | `304` handling *(probe)* |
| `CCA-160`–`169` | `auth_diff.py` | Auth differential *(probe)* |
| `CCA-170`–`179` | `body_content.py` | Body PII, secrets, structure |
| `CCA-180`–`189` | `probe_rules.py` | HEAD / re-check *(probe)* |
| `POL-###` | `policy.py` | Policy-as-Code violations (yours) |
| `CUSTOM-###` | `policy.py` | Declarative custom rules (yours) |

```bash
python main.py rules                      # list every rule
python main.py rules --category vary      # filter by category
python main.py explain CCA-001            # rationale, references, remediation
python main.py explain 1                  # bare numbers work too
```

> 🧩 **Plugins** — drop a Python module that calls `register_external(...)` and load it with `python main.py plugins load my_rules`.

---

## 📊 Severity, Confidence & Scoring

**Severity** (the overall risk is the highest severity among a target's findings):

| Severity | Typical examples |
|---|---|
| 🔴 `HIGH` | Strong sensitivity indicators on an explicitly `public` response; an authenticated response that permits shared caching; PII or secrets in a shared-cacheable body |
| 🟠 `MEDIUM` | Missing `Cache-Control` on likely-sensitive content; long `max-age` without `private`; `s-maxage` on user-specific content |
| 🟡 `LOW` | Conflicting directives; cookies missing `Secure`/`HttpOnly` in a caching context; CORS headers without `Vary: Origin` |
| 🔵 `INFORMATIONAL` | `no-store` set; short-lived caching; no sensitivity indicators; awareness-only vendor headers |

**Confidence** — `HIGH`, `MEDIUM`, `LOW` — is independent of severity. A `HIGH` severity finding with `MEDIUM` confidence reads as: *"if this response is sensitive, this is serious — but our confidence that it is sensitive is moderate."*

**Risk score (0–100)** — the top finding sets the base (`HIGH` 50, `MEDIUM` 28, `LOW` 12, `INFO` 2) scaled by confidence (`×1.0` / `×0.9` / `×0.75`); additional findings add `5` / `3` / `1` / `0` up to caps of `15` / `12` / `5` / `0`; a sensitivity bonus adds `15` / `8` / `3` / `0`. Ratings: **HIGH ≥ 70**, **MEDIUM ≥ 40**, **LOW ≥ 15**.

The tool avoids absolute language. You will never see *"this is definitely vulnerable"* — instead: *"Potentially sensitive response appears cacheable by shared caches."* Run with `--why` to see the full arithmetic.

---

## 📤 Output Formats

| Format | `-f` | Best for |
|---|---|---|
| 🖥️ Terminal (rich) | `terminal` | Interactive use |
| 📝 Plain text | `text` | Logs and pipes |
| 🧱 JSON | `json` | Automation, re-import (`report`, `diff`, `bundle`) |
| 📊 CSV | `csv` | Spreadsheets |
| 🌐 HTML | `html` | Sharing with stakeholders |
| 📄 Markdown | `markdown` (`md`) | Pull requests and wikis |
| 🛡️ SARIF | `sarif` | GitHub code scanning, IDEs |
| ✅ JUnit XML | `junit` | CI test reports |
| 🔄 NDJSON | `ndjson` | Streaming pipelines |
| 🧬 Elastic ECS | `ecs` | Elasticsearch / SIEM |
| 🚨 CEF | `cef` | ArcSight / SIEM |
| 📡 Syslog | `syslog` | Log collectors |
| 🐙 GitHub annotations | `github` | `::warning` / `::error` workflow annotations |
| 📈 Executive HTML | `executive-html` | Management summary |
| 📈 Executive Markdown | `executive-markdown` | Management summary in a PR |

```bash
python main.py analyze --response capture.txt -f json -o output/report.json
python main.py report output/report.json -f html -o output/report.html
python main.py report output/a.json output/b.json --merge -f markdown
```

---

## 🌐 Web GUI & REST API

### 🖥️ Web GUI

```bash
python main.py gui --host 127.0.0.1 --port 8787
```

- Single-page interface for URL / headers / raw-response analysis, batch scans, parsing, simulation, diffs, fixes, history, and trends.
- One-click export to JSON, HTML, Markdown, CSV, SARIF, JUnit, and executive HTML (the `/api/export/<fmt>` endpoint accepts every renderer).
- 🔒 CSRF token on every mutating request, scope guard on every target, host guard, and an API key when not bound to loopback.

### 🔌 REST API

```bash
python main.py serve --host 127.0.0.1 --port 8788 --api-key-env CCA_API_KEY --rate-limit 60
```

| Method & path | Purpose |
|---|---|
| `GET /api/v1/health` | Version, rule count, engine status |
| `GET /api/v1/rules` · `GET /api/v1/rules/<id>` | Rule catalogue |
| `POST /api/v1/analyze` | Analyze a `url`, a `headers` object, or a `raw_response` |
| `POST /api/v1/scans` | Start an asynchronous batch scan (`urls`, optional `probes`) → `202` + `job_id` |
| `GET /api/v1/scans/<job_id>` | Job status and result |
| `GET /api/v1/history` | Recent scans from the history store |
| `GET /api/v1/openapi.json` | OpenAPI description |
| `GET /api/v1/metrics` | Prometheus metrics |

```bash
curl -H "X-API-Key: $CCA_API_KEY" -H "Content-Type: application/json" \
  -d '{"url": "https://staging.example.com/account"}' \
  http://127.0.0.1:8788/api/v1/analyze
```

The API always enforces **strict scope**, blocks private/loopback targets, and rate-limits per client.

---

## 📜 Policy-as-Code

Turn your organization's caching rules into checks that run alongside the built-in engine.

```yaml
# policy.yaml
name: my-policy
rules:
  - id: POL-001
    name: Authenticated pages must not be stored by shared caches
    paths: ["/account/**", "/profile/**"]
    require_any: ["no-store", "private"]
    forbid: ["public"]
    severity: HIGH
    message: Authenticated pages can contain personal data.
    recommendation: "Return Cache-Control: private, no-store"
```

```bash
python main.py policy validate policies/owasp-asvs.yaml
python main.py policy check policies/owasp-asvs.yaml https://staging.example.com/api/me
python main.py analyze https://staging.example.com/account --policy policies/strict-baseline.yaml
```

### 📚 Shipped policy packs

| Pack | Rules | Focus |
|---|---|---|
| `policies/owasp-asvs.yaml` | 4 | OWASP ASVS / WSTG-ATHN-06 aligned baseline |
| `policies/pci-dss.yaml` | 4 | Cardholder-data endpoints |
| `policies/gdpr.yaml` | 3 | Personal-data endpoints |
| `policies/hipaa.yaml` | 3 | Health-information endpoints |
| `policies/soc2.yaml` | 3 | Confidentiality and change control |
| `policies/strict-baseline.yaml` | 3 | Opinionated "nothing sensitive is shared-cacheable" |

### 🧩 Customize without writing Python

| File | Example | Purpose |
|---|---|---|
| Custom rules | `policies/custom-rules.example.yaml` | Declarative matchers (`path_regex`, `content_type`, `headers_present`, `directives_present`, `body_regex`, `max_age_gt`, …) reported as `CUSTOM-###` |
| Suppressions | `policies/suppressions.example.yaml` | Time-boxed waivers with owner, reason, and expiry; expired entries are ignored and reported |
| Sensitivity profile | `policies/sensitivity.example.yaml` | Extra sensitive paths, body keywords, identity headers, and known-public prefixes |

---

## 🗄️ History, Baselines, Audit & Bundles

```bash
# SQLite history
python main.py analyze https://staging.example.com/account --history --label "pre-release"
python main.py history list
python main.py history stats
python main.py history trend https://staging.example.com/account
python main.py history prune --keep 50

# Named baselines
python main.py baseline save output/report.json --label prod
python main.py baseline show --label prod

# Hash-chained audit trail
python main.py analyze --response capture.txt --audit
python main.py audit list
python main.py audit verify          # detects tampering
python main.py audit export -o output/audit.json

# Portable, optionally encrypted bundle
python main.py bundle create output/report.json -o scan.cca --passphrase-env CCA_BUNDLE_PASS
python main.py bundle show scan.cca --passphrase-env CCA_BUNDLE_PASS
```

---

## 🔌 Integrations & Telemetry

- 🐙 **Issue trackers** — `issues --tracker github|jira|linear` (dry run by default; `--create` to publish).
- 💬 **Chat alerts** — `watch --alert-channel slack|discord|teams|webhook`.
- 📈 **Telemetry** — optional OpenTelemetry spans and metrics plus a Prometheus endpoint (`/api/v1/metrics`).
- 🧪 **JUnit / SARIF / GitHub annotations** — drop straight into CI.

---

## ⚙️ Configuration

Precedence: **CLI flags → `--profile` → `cca.toml` → `CCA_*` environment variables → defaults.**

```bash
python main.py config init          # writes a documented cca.toml
python main.py config show          # effective configuration
```

```toml
[cca]
timeout_seconds = 10.0
workers = 5
rate_limit_per_sec = 5.0
engine = "async"                   # async | sync
scope_mode = "strict"              # warn | strict | allowlist
scope_patterns = ["example.com"]
max_requests = 500

[cca.rules]
disable = ["CCA-057", "CCA-1*"]

[cca.profiles.staging]
scope_patterns = ["staging.example.com"]
rate_limit_per_sec = 2.0
```

<details>
<summary>🌱 <b>Environment variables</b></summary>

| Variable | Default | Purpose |
|---|---|---|
| `CCA_TIMEOUT` | `10` | Request timeout (seconds) |
| `CCA_USER_AGENT` | `CacheControlAnalyzer/2.0` | User-Agent |
| `CCA_FOLLOW_REDIRECTS` / `CCA_MAX_REDIRECTS` | `true` / `5` | Redirect handling |
| `CCA_INSECURE` | `false` | Disable TLS verification (lab only) |
| `CCA_NO_BODY` / `CCA_MAX_BODY_BYTES` | `false` / `262144` | Body handling |
| `CCA_METHOD` | `GET` | `GET` or `HEAD` |
| `CCA_WORKERS` / `CCA_RATE_LIMIT` / `CCA_RETRIES` | `5` / `5` / `2` | Batch engine |
| `CCA_OUTPUT_DIR` / `CCA_LOG_LEVEL` | `output` / `INFO` | Output and logging |
| `CCA_HISTORY_DB` / `CCA_AUDIT_LOG` / `CCA_ACTOR` | — | History, audit trail, actor name |
| `CCA_GUI_SECRET` | — | Flask secret for the GUI |

Copy `.env.example` to `.env` and adjust as needed. Secrets for auth profiles are read from the environment with `${VAR}` syntax — never commit tokens.

</details>

---

## 🐳 Docker & CI/CD

```bash
docker build -t cache-control-analyzer .
docker run --rm cache-control-analyzer analyze --response /app/examples/raw_response_sensitive.txt
docker run --rm -p 8788:8788 -e CCA_API_KEY=secret cache-control-analyzer \
  serve --host 0.0.0.0 --api-key-env CCA_API_KEY
```

The image runs as a non-root user, ships the examples and policy packs, writes reports to `/data`, and health-checks itself with `selftest`.

| File | What it provides |
|---|---|
| `.github/workflows/ci.yml` | Tests on Python 3.9–3.13 (Linux, macOS, Windows), `ruff` lint, policy-pack validation, SARIF artifact |
| `.github/workflows/release.yml` | Builds sdist/wheel and a container image on `v*` tags |
| `ci/gitlab-ci.yml` | GitLab template: self-test, offline scan, JUnit + SARIF artifacts |
| `.pre-commit-config.yaml` | `ruff`, `selftest`, policy validation, and offline analysis of captured responses |

---

## 🏗️ Project Structure

```text
CacheScope/
├── main.py                      # CLI entry point (delegates to cache_analyzer.cli)
├── pyproject.toml               # 2.0.0, extras, pytest + ruff config
├── requirements.txt
├── Dockerfile · .dockerignore
├── ROADMAP.md                   # 79-feature roadmap
├── .github/workflows/           # CI + release
├── ci/gitlab-ci.yml
├── policies/                    # 6 policy packs + 3 examples
├── examples/                    # Sample fixtures (raw response, headers, JSON, URL list)
├── output/                      # Default destination for generated reports
│
├── cache_analyzer/
│   ├── cli.py · cli_extra.py · cli_common.py   # Typer CLI (26 commands)
│   ├── analyzer.py · context.py · scoring.py   # Pipeline, rule context, risk model
│   ├── parser.py · body.py · vendors.py        # Header/body parsing, vendor detection
│   ├── fetcher.py · async_fetcher.py · batch.py · probes.py
│   ├── config.py · scope.py · auth.py · policy.py
│   ├── reporter.py · remediation.py · simulator.py · diff.py
│   ├── storage.py · recorder.py · inputs.py · discovery.py
│   ├── audit.py · bundle.py · watch.py · telemetry.py · integrations.py
│   ├── doctor.py · plugins.py · api.py · webgui.py
│   ├── models.py                # Pydantic models
│   ├── rules/                   # 20 modules, CCA-001 … CCA-186
│   └── utils/                   # validators, http, data, dates, net, redaction, formatting
│
└── tests/                       # 201 tests (parser, rules v1/v2, scoring, fetcher, reporting, diff)
```

---

## 🧪 Testing

```bash
pip install -e ".[dev]"
pytest -q                 # 201 tests
python main.py selftest   # built-in engine self-test
python main.py doctor     # environment diagnostics
```

The suite covers `Cache-Control` parsing (duplicates, quoting, malformed values), every v2 rule family, sensitivity scoring and risk aggregation, safe fetching (mocked redirects, timeouts, body truncation), and all report formats. A randomized audit of 30,000 header/URL/body/probe combinations raises **zero rule exceptions**.

---

## 🛠️ Troubleshooting

| Symptom | Fix |
|---|---|
| `ModuleNotFoundError: No module named 'cache_analyzer'` | Run from the repository root or `pip install -e .` |
| GUI/API fails with an `ImportError` | `pip install "flask>=3,<4"` (or `pip install -e ".[gui]"`) |
| YAML policies fail to load | `pip install "PyYAML>=6,<7"` |
| TLS errors against a lab target | `--insecure` (**lab/testing only**) |
| Timeouts on slow targets | Raise `--timeout` (max 120 s) |
| `analyze` exits with code `3` | A severity threshold was breached — expected for CI gating; use `--fail-on none` to disable |
| "no target could be analyzed" | Every target was out of scope or failed to fetch; check `--scope`, `--scope-mode`, and the warnings above |
| Report written somewhere unexpected | Output paths are sanitized; plain filenames land in `output/` |
| `policy init` / `config init` exits `1` | The target file already exists — delete it or choose another path |

---

## 🔒 Security Considerations

- 🧘 **Passive analysis only** — `GET`/`HEAD` requests; no forms submitted, no brute forcing, no cache poisoning or deception, no exploit traffic.
- 🔐 **TLS verification is on by default**; `--insecure` is opt-in and intended for lab environments.
- 📏 **Bodies are capped** (`--max-body-bytes`, default 256 KB, hard ceiling 10 MB).
- 🎯 **Scope enforcement** — `strict` and `allowlist` modes refuse out-of-scope hosts; the REST API always uses strict scope and blocks private/loopback targets.
- 🧮 **Budgets** — global request budget, rate limiting, and retry caps prevent runaway traffic.
- 🧽 **Redaction** — logs and reports redact `Authorization`, `Cookie`/`Set-Cookie`, API keys, tokens, and password-like values; `--safe-share` redacts everything and drops bodies.
- 📁 **Safe file handling** — output paths are sanitized against path traversal; input parsing never executes file content.
- 🔏 **Tamper-evident audit** — hash-chained records verified by `audit verify`.

---

## 🗺️ Roadmap

The full 79-feature plan that became v2.0 lives in **[ROADMAP.md](ROADMAP.md)**. The project's identity guardrail is unchanged: *defensive, passive, read-only, authorized-use-only*, with multi-request probes opt-in.

---

## 📄 License

Released under the [MIT License](LICENSE).

---

## 👨‍💻 Creator & Support

**Created by Mr Dinesh Pathro**

- ☕ Support: [buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)
- ▶️ YouTube: [@githubhacker](https://youtube.com/@githubhacker?si=RhxMBWbdJx_VYDM3)
- 🐛 Issues: [github.com/mrdineshpathro-dot/CacheScope/issues](https://github.com/mrdineshpathro-dot/CacheScope/issues)

If this tool was useful for your security work, consider supporting its development via the link above. ⭐ Stars are welcome too!

<div align="center">
<sub>Built with ❤️ for defenders. Scan responsibly.</sub>
</div>
