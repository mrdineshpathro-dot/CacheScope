"""
Web GUI v2 for Cache-Control Analyzer.

A small Flask application with a single-page interface:

* Analyze a URL, pasted headers, or a raw response (with optional probes)
* Batch scan with scope lock, workers and rate limit
* Rule catalog with search and per-rule explanation
* Scan history with per-target trend and report viewer
* Diff two reports, remediation snippets, policy simulator
* Export to every supported format

Safety:
* CSRF token on every state-changing request (SameSite=Strict cookie)
* API key required whenever the server is not bound to loopback
* Host-header allowlist (DNS-rebinding protection)
* Strict scope (SSRF guard) on every URL, including redirect hops
* Request budget shared by the whole process

Requires the optional ``flask`` dependency::

    pip install flask
    python -m cache_analyzer.webgui
"""
from __future__ import annotations

import ipaddress
import os
import secrets
from typing import Any, Dict, Optional

from cache_analyzer import AUTHORIZED_USE_NOTICE, __author__, __support_url__, __version__, __youtube_url__
from cache_analyzer.analyzer import analyze_response
from cache_analyzer.batch import ProbeOptions, run_batch
from cache_analyzer.config import AnalyzerConfig, AppConfig
from cache_analyzer.diff import diff_reports, render_diff
from cache_analyzer.fetcher import FetchError
from cache_analyzer.models import HttpRequest, Report, ScanMetadata
from cache_analyzer.parser import parse_cache_control, parse_response_text, response_from_headers_dict
from cache_analyzer.remediation import STACKS, render_fix
from cache_analyzer.reporter import RENDERERS, redact_report, render_report
from cache_analyzer.rules import all_rules, get_rule
from cache_analyzer.scope import Scope, ScopeError
from cache_analyzer.simulator import simulate as run_simulation
from cache_analyzer.utils.http import parse_raw_headers
from cache_analyzer.utils.validators import ValidationError, validate_url

try:
    from flask import Flask, Response, jsonify, request, session
except ImportError as exc:  # pragma: no cover - import guard
    raise ImportError("The optional web GUI requires Flask. Install it with: pip install flask") from exc


EXPORT_MIME = {
    "json": "application/json", "csv": "text/csv", "html": "text/html", "markdown": "text/markdown",
    "md": "text/markdown", "sarif": "application/sarif+json", "junit": "application/xml",
    "ndjson": "application/x-ndjson", "ecs": "application/json", "cef": "text/plain",
    "syslog": "text/plain", "github": "text/plain", "text": "text/plain",
    "executive-html": "text/html", "executive-markdown": "text/markdown",
}


def jsonify_report_summary(report: Report) -> Dict[str, Any]:
    """Compact per-target summary used by the UI."""
    counts = report.counts_by_severity()
    return {
        "targets": len(report.results),
        "findings": report.total_findings(),
        "counts": counts,
        "overall_risk": report.overall_risk.value,
        "overall_score": report.overall_score,
        "results": [
            {
                "target": result.target,
                "status_code": result.response.status_code,
                "risk_level": result.risk_level.value,
                "risk_score": result.risk_score.score,
                "sensitivity": result.sensitivity.level.value,
                "vendor": result.vendor.name,
                "cache_control": result.cache_policy.raw_cache_control,
                "findings": [
                    {
                        "rule_id": finding.rule_id,
                        "severity": finding.severity.value,
                        "confidence": finding.confidence.value,
                        "title": finding.title,
                        "description": finding.description,
                        "evidence": finding.evidence,
                        "recommendation": finding.recommendation,
                        "suggested_header": finding.suggested_header,
                        "references": finding.references,
                        "cwe": finding.cwe,
                        "category": finding.category,
                    }
                    for finding in result.findings
                ],
                "notes": result.notes,
                "probes": [{"name": probe.name, "summary": probe.summary, "error": probe.error} for probe in result.probes],
            }
            for result in report.results
        ],
    }


def _allowed_hosts(bind_host: str) -> set:
    hosts = {"localhost", "127.0.0.1", "::1", "[::1]", bind_host}
    try:
        ipaddress.ip_address(bind_host)
        hosts.add(f"[{bind_host}]")
    except ValueError:
        pass
    return hosts


def create_app(
    config: Optional[AppConfig] = None,
    analyzer_config: Optional[AnalyzerConfig] = None,
    *,
    api_key: Optional[str] = None,
    bind_host: str = "127.0.0.1",
    history: bool = True,
    history_db: Optional[str] = None,
) -> Flask:
    app = Flask(__name__)
    app.secret_key = os.environ.get("CCA_GUI_SECRET") or secrets.token_hex(32)
    app.config.update(
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
    )

    base_config = (config or AppConfig()).clamp()
    if base_config.scope_mode == "warn":
        base_config.scope_mode = "strict"  # a browser-facing surface must never be an SSRF pivot
    analyzer = analyzer_config or AnalyzerConfig()
    allowed_hosts = _allowed_hosts(bind_host)

    store = None
    if history:
        try:
            from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

            store = ScanStore(history_db or DEFAULT_DB_PATH)
        except Exception:  # noqa: BLE001 - history is a convenience, never a hard dependency
            store = None

    def _client_config(payload: Dict[str, Any]) -> AppConfig:
        cfg = AppConfig(
            timeout_seconds=float(payload.get("timeout", base_config.timeout_seconds)),
            insecure=bool(payload.get("insecure", False)),
            workers=int(payload.get("workers", base_config.workers)),
            rate_limit_per_sec=float(payload.get("rate_limit", base_config.rate_limit_per_sec)),
            no_body=bool(payload.get("no_body", False)),
        )
        cfg.scope_mode = base_config.scope_mode
        cfg.scope_patterns = list(base_config.scope_patterns)
        patterns = payload.get("scope") or []
        if isinstance(patterns, str):
            patterns = [p.strip() for p in patterns.split(",") if p.strip()]
        if patterns:
            cfg.scope_patterns = [str(p) for p in patterns]
            cfg.scope_mode = "allowlist"
        cfg.max_requests = base_config.max_requests or 200
        for item in payload.get("headers") or []:
            name, value = str(item.get("name", "")).strip(), str(item.get("value", "")).strip()
            if name:
                cfg.request_headers[name] = value
        for item in payload.get("cookies") or []:
            name, value = str(item.get("name", "")).strip(), str(item.get("value", "")).strip()
            if name:
                cfg.cookies[name] = value
        return cfg.clamp()

    def _probes(payload: Dict[str, Any], cfg: AppConfig) -> ProbeOptions:
        return ProbeOptions(
            auth_diff=bool(payload.get("auth_diff")),
            conditional=bool(payload.get("conditional")),
            head_diff=bool(payload.get("head_diff")),
            recheck_after=float(payload["recheck_after"]) if payload.get("recheck_after") not in (None, "") else None,
            auth_headers=dict(cfg.request_headers),
            auth_cookies=dict(cfg.cookies),
        )

    # ---------------------------------------------------------------- guards
    @app.before_request
    def _guard():
        host = (request.host or "").split(":")[0]
        if host not in allowed_hosts and host != bind_host:
            return jsonify({"error": f"Host '{host}' is not allowed (DNS-rebinding protection)."}), 403
        if request.method in {"POST", "PUT", "DELETE", "PATCH"}:
            token = request.headers.get("X-CSRF-Token", "")
            if not token or not secrets.compare_digest(token, session.get("csrf", "")):
                return jsonify({"error": "Invalid or missing CSRF token. Reload the page."}), 403
        if api_key:
            supplied = request.headers.get("X-API-Key") or request.args.get("api_key") or ""
            if not secrets.compare_digest(supplied, api_key):
                return jsonify({"error": "Invalid or missing API key."}), 401
        return None

    @app.after_request
    def _headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:",
        )
        if request.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # ----------------------------------------------------------------- pages
    @app.get("/")
    def index() -> str:
        return _INDEX_HTML.replace("__VERSION__", __version__).replace("__NOTICE__", AUTHORIZED_USE_NOTICE)

    @app.get("/api/csrf")
    def csrf():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return jsonify({"csrf": session["csrf"], "auth_required": bool(api_key), "scope": base_config.scope_patterns})

    @app.get("/api/rules")
    def rules():
        term = (request.args.get("q") or "").lower()
        items = [
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "category": rule.category,
                "severity": rule.default_severity,
                "description": rule.description,
                "why_it_matters": rule.why_it_matters,
                "recommendation": rule.recommendation,
                "references": list(rule.references),
                "cwe": list(rule.cwe),
                "suggested_header": rule.suggested_header,
                "probe": rule.probe,
            }
            for rule in all_rules()
            if not term or term in rule.rule_id.lower() or term in rule.title.lower() or term in rule.category.lower()
        ]
        return jsonify({"count": len(items), "rules": items})

    @app.get("/api/rules/<rule_id>")
    def rule_detail(rule_id: str):
        rule = get_rule(rule_id.upper())
        if rule is None:
            return jsonify({"error": f"Unknown rule {rule_id}."}), 404
        return jsonify(
            {
                "rule_id": rule.rule_id, "title": rule.title, "category": rule.category,
                "severity": rule.default_severity, "description": rule.description,
                "why_it_matters": rule.why_it_matters, "recommendation": rule.recommendation,
                "references": list(rule.references), "cwe": list(rule.cwe),
                "suggested_header": rule.suggested_header,
            }
        )

    # --------------------------------------------------------------- analyze
    @app.post("/api/analyze")
    def api_analyze():
        payload = request.get_json(force=True, silent=True) or {}
        mode = payload.get("mode", "url")
        try:
            cfg = _client_config(payload)
            if mode == "url":
                url = validate_url((payload.get("url") or "").strip())
                scope = Scope.from_config(cfg)
                scope.check(url, context="gui")
                from cache_analyzer.fetcher import fetch_url, options_from_config

                options = options_from_config(cfg, scope=scope, budget=cfg.request_budget())
                options.no_body = cfg.no_body
                http_response = fetch_url(url, options)
                probe_results = []
                probes = _probes(payload, cfg)
                if probes.enabled:
                    from cache_analyzer.probes import run_probes

                    probe_results = run_probes(
                        url, cfg, http_response, auth_diff=probes.auth_diff, conditional=probes.conditional,
                        head_diff=probes.head_diff, recheck_after=probes.recheck_after,
                        auth_headers=probes.auth_headers, auth_cookies=probes.auth_cookies,
                        scope=scope, budget=cfg.request_budget(),
                    )
                result = analyze_response(
                    http_response,
                    metadata=ScanMetadata(mode="url", timeout_seconds=cfg.timeout_seconds, scope=cfg.scope_mode,
                                          probes=probes.names(), engine="sync"),
                    body_analysis_enabled=not cfg.no_body,
                    config=analyzer,
                    probes=probe_results,
                )
            elif mode == "headers":
                headers = parse_raw_headers((payload.get("raw_text") or "").splitlines())
                http_response = response_from_headers_dict(
                    payload.get("url") or "local://gui-input", headers, source="headers_file",
                    request=HttpRequest(method="GET", url=payload.get("url") or "local://gui-input", headers={}),
                )
                result = analyze_response(http_response, metadata=ScanMetadata(mode="headers_file"), config=analyzer)
            elif mode == "raw":
                http_response = parse_response_text(payload.get("raw_text") or "", url=payload.get("url") or "local://gui-raw")
                result = analyze_response(
                    http_response, metadata=ScanMetadata(mode="raw_response"),
                    body_analysis_enabled=bool(payload.get("body_analysis", True)), config=analyzer,
                )
            else:
                return jsonify({"error": f"Unsupported mode '{mode}'"}), 400
        except ScopeError as exc:
            return jsonify({"error": f"Out of scope: {exc}"}), 403
        except (ValidationError, FetchError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400

        report = Report(results=[result])
        data = jsonify_report_summary(report)
        data["report"] = report.model_dump(mode="json")
        if store is not None:
            try:
                data["scan_id"] = store.save_report(report, label="gui")
            except Exception:  # noqa: BLE001
                pass
        return jsonify(data)

    @app.post("/api/batch")
    def api_batch():
        payload = request.get_json(force=True, silent=True) or {}
        raw_urls = payload.get("urls") or []
        if isinstance(raw_urls, str):
            raw_urls = [line.strip() for line in raw_urls.splitlines() if line.strip()]
        if not raw_urls or len(raw_urls) > 200:
            return jsonify({"error": "Provide between 1 and 200 URLs."}), 400
        try:
            cfg = _client_config(payload)
            scope = Scope.from_config(cfg)
            urls = []
            for raw in raw_urls:
                url = validate_url(str(raw).strip())
                scope.check(url, context="gui")
                urls.append(url)
            outcome = run_batch(urls, cfg, analyzer, probes=_probes(payload, cfg))
        except ScopeError as exc:
            return jsonify({"error": f"Out of scope: {exc}"}), 403
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        report = Report(results=outcome.results)
        data = jsonify_report_summary(report)
        data["report"] = report.model_dump(mode="json")
        data["errors"] = [{"target": t, "error": e} for t, e in outcome.errors]
        if store is not None and outcome.results:
            try:
                data["scan_id"] = store.save_report(report, label="gui-batch")
            except Exception:  # noqa: BLE001
                pass
        return jsonify(data)

    # ---------------------------------------------------------------- extras
    @app.post("/api/export/<fmt>")
    def api_export(fmt: str):
        payload = request.get_json(force=True, silent=True) or {}
        report_dict = payload.get("report")
        if not report_dict:
            return jsonify({"error": "Missing report payload"}), 400
        fmt = fmt.lower()
        if fmt not in RENDERERS:
            return jsonify({"error": f"Unsupported format '{fmt}'"}), 400
        try:
            report = Report.model_validate(report_dict)
            if payload.get("safe_share"):
                report = redact_report(report, redact_evidence=True, drop_bodies=True, redact_urls=True)
            content = render_report(report, fmt)
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": str(exc)}), 400
        return Response(
            content,
            mimetype=EXPORT_MIME.get(fmt, "text/plain"),
            headers={"Content-Disposition": f"attachment; filename=cache-analyzer-report.{fmt}"},
        )

    @app.post("/api/parse")
    def api_parse():
        payload = request.get_json(force=True, silent=True) or {}
        return jsonify({"directives": parse_cache_control(payload.get("value") or "")})

    @app.post("/api/simulate")
    def api_simulate():
        payload = request.get_json(force=True, silent=True) or {}
        result = run_simulation(
            payload.get("cache_control"),
            status=int(payload.get("status", 200)),
            expires=payload.get("expires"),
            last_modified=payload.get("last_modified"),
            age=int(payload["age"]) if payload.get("age") not in (None, "") else None,
            authenticated=bool(payload.get("authenticated")),
        )
        return jsonify(
            {
                "directives": result.directives,
                "freshness_lifetime": result.freshness_lifetime,
                "lifetime_source": result.lifetime_source,
                "tiers": [
                    {"tier": t.tier, "stores": t.stores, "lifetime": t.lifetime, "revalidates": t.revalidates,
                     "may_serve_stale": t.may_serve_stale, "notes": t.notes}
                    for t in result.tiers
                ],
                "notes": result.notes,
                "warnings": result.warnings,
            }
        )

    @app.post("/api/diff")
    def api_diff():
        payload = request.get_json(force=True, silent=True) or {}
        try:
            before = Report.model_validate(payload.get("before") or {})
            after = Report.model_validate(payload.get("after") or {})
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"Invalid report payload: {exc}"}), 400
        result = diff_reports(before, after)
        return jsonify({"summary": result.summary(), "regression": result.has_regression(), "text": render_diff(result, "text"),
                        "markdown": render_diff(result, "markdown")})

    @app.post("/api/fix")
    def api_fix():
        payload = request.get_json(force=True, silent=True) or {}
        stack = payload.get("stack", "nginx")
        if stack not in STACKS:
            return jsonify({"error": f"Unknown stack '{stack}'."}), 400
        try:
            report = Report.model_validate(payload.get("report") or {})
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"Invalid report payload: {exc}"}), 400
        return jsonify({"stack": stack, "snippets": render_fix(report, stack, min_severity=payload.get("min_severity", "LOW"))})

    # --------------------------------------------------------------- history
    @app.get("/api/history")
    def api_history():
        if store is None:
            return jsonify({"enabled": False, "scans": []})
        return jsonify({"enabled": True, "scans": store.list_scans(limit=50)})

    @app.get("/api/history/<int:scan_id>")
    def api_history_detail(scan_id: int):
        if store is None:
            return jsonify({"error": "History is disabled."}), 404
        report = store.get_report(scan_id)
        if report is None:
            return jsonify({"error": f"Scan #{scan_id} not found."}), 404
        data = jsonify_report_summary(report)
        data["report"] = report.model_dump(mode="json")
        return jsonify(data)

    @app.get("/api/trend")
    def api_trend():
        if store is None:
            return jsonify({"enabled": False, "trend": []})
        target = request.args.get("target") or ""
        return jsonify({"enabled": True, "target": target, "trend": store.target_trend(target)})

    return app


def main(
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    api_key: Optional[str] = None,
    config: Optional[AppConfig] = None,
    analyzer_config: Optional[AnalyzerConfig] = None,
    history: bool = True,
    history_db: Optional[str] = None,
    debug: bool = False,
) -> None:
    app = create_app(config, analyzer_config, api_key=api_key, bind_host=host, history=history, history_db=history_db)
    app.run(host=host, port=port, debug=debug)


_INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cache-Control Analyzer</title>
<style>
:root{color-scheme:dark light;--bg:#0f1115;--panel:#1b1e26;--text:#e6e6e6;--muted:#9aa5b1;--accent:#5dade2;--border:#2a2f3a;--high:#e74c3c;--med:#f39c12;--low:#3498db;--info:#7f8c8d}
@media (prefers-color-scheme:light){:root{--bg:#f7f8fa;--panel:#fff;--text:#1c1e21;--muted:#5b6570;--accent:#1f6fb2;--border:#d9dee5}}
*{box-sizing:border-box}
body{margin:0;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;background:var(--bg);color:var(--text)}
header{display:flex;align-items:center;gap:1rem;padding:1rem 1.5rem;border-bottom:1px solid var(--border);position:sticky;top:0;background:var(--bg);z-index:5}
header h1{font-size:1.1rem;margin:0;color:var(--accent)}
header .ver{color:var(--muted);font-size:.85rem}
header .spacer{flex:1}
nav{display:flex;gap:.25rem;padding:0 1.5rem;border-bottom:1px solid var(--border);overflow-x:auto}
nav button{background:none;border:none;color:var(--muted);padding:.75rem 1rem;cursor:pointer;border-bottom:2px solid transparent;font-size:.92rem}
nav button.active{color:var(--accent);border-bottom-color:var(--accent)}
main{padding:1.5rem;max-width:1200px;margin:0 auto}
section{display:none}section.active{display:block}
.card{background:var(--panel);border:1px solid var(--border);border-radius:10px;padding:1rem 1.25rem;margin-bottom:1rem}
.row{display:flex;gap:.75rem;flex-wrap:wrap;align-items:center;margin:.5rem 0}
label{color:var(--muted);font-size:.85rem}
input,select,textarea{background:var(--bg);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.5rem .65rem;font:inherit}
input[type=text],input[type=url],input[type=number]{min-width:180px}
textarea{width:100%;min-height:120px;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:.85rem}
button.primary{background:var(--accent);color:#fff;border:none;border-radius:6px;padding:.55rem 1.1rem;cursor:pointer;font-weight:600}
button.ghost{background:var(--panel);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:.45rem .8rem;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.kpis{display:flex;gap:.75rem;flex-wrap:wrap;margin:1rem 0}
.kpi{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:.7rem 1rem;min-width:110px}
.kpi b{display:block;font-size:1.5rem}.kpi span{color:var(--muted);font-size:.75rem;text-transform:uppercase}
.finding{border-left:4px solid var(--info);background:var(--panel);padding:.75rem 1rem;margin:.5rem 0;border-radius:4px}
.finding.HIGH{border-left-color:var(--high)}.finding.MEDIUM{border-left-color:var(--med)}.finding.LOW{border-left-color:var(--low)}
.badge{display:inline-block;padding:.1rem .55rem;border-radius:999px;font-size:.72rem;font-weight:700;color:#fff;margin-right:.4rem}
.badge.HIGH{background:var(--high)}.badge.MEDIUM{background:var(--med)}.badge.LOW{background:var(--low)}.badge.INFORMATIONAL{background:var(--info)}
pre{white-space:pre-wrap;background:var(--bg);border:1px solid var(--border);padding:.5rem .7rem;border-radius:6px;font-size:.82rem;overflow:auto}
code{background:var(--bg);border:1px solid var(--border);padding:.05rem .3rem;border-radius:4px}
table{width:100%;border-collapse:collapse;font-size:.9rem}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--border)}
th{color:var(--muted);font-size:.78rem;text-transform:uppercase}
.muted{color:var(--muted)}.error{color:var(--high)}.hidden{display:none!important}
details summary{cursor:pointer;color:var(--accent)}
.pill{display:inline-block;border:1px solid var(--border);border-radius:999px;padding:.15rem .6rem;font-size:.75rem;margin-right:.3rem}
footer{padding:1.5rem;color:var(--muted);font-size:.82rem;border-top:1px solid var(--border);margin-top:2rem}
a{color:var(--accent)}
kbd{background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:.05rem .35rem;font-size:.75rem}
</style>
</head>
<body>
<header>
  <h1>Cache-Control Analyzer</h1><span class="ver">v__VERSION__</span>
  <span class="spacer"></span>
  <span class="muted" id="scopeInfo"></span>
  <input type="password" id="apiKey" placeholder="API key (if required)" class="hidden" oninput="saveKey()">
</header>
<nav id="tabs">
  <button class="active" data-tab="analyze">Analyze <kbd>1</kbd></button>
  <button data-tab="batch">Batch <kbd>2</kbd></button>
  <button data-tab="rules">Rules <kbd>3</kbd></button>
  <button data-tab="history">History <kbd>4</kbd></button>
  <button data-tab="diff">Diff <kbd>5</kbd></button>
  <button data-tab="tools">Simulator &amp; Fix <kbd>6</kbd></button>
</nav>
<main>
  <section id="analyze" class="active">
    <div class="card">
      <div class="row">
        <select id="mode" onchange="toggleMode()">
          <option value="url">URL</option><option value="headers">Paste headers</option><option value="raw">Raw response</option>
        </select>
        <input type="url" id="url" placeholder="https://example.com/account" style="flex:1">
        <input type="text" id="scope" placeholder="scope (comma-separated hosts)">
      </div>
      <textarea id="rawText" class="hidden" placeholder="Cache-Control: public, max-age=600&#10;Set-Cookie: session=abc; Path=/"></textarea>
      <div class="row">
        <label><input type="checkbox" id="authDiff"> auth-diff</label>
        <label><input type="checkbox" id="conditional"> conditional</label>
        <label><input type="checkbox" id="headDiff"> HEAD diff</label>
        <label><input type="checkbox" id="noBody"> no body</label>
        <label>timeout <input type="number" id="timeout" value="10" min="1" max="120" style="min-width:80px"></label>
        <button class="primary" id="analyzeBtn" onclick="analyze()">Analyze</button>
        <button class="ghost" onclick="clearReport()">Clear</button>
      </div>
      <details><summary>Request headers &amp; cookies</summary>
        <div id="headerRows"></div>
        <button class="ghost" onclick="addHeaderRow()">+ header</button>
        <button class="ghost" onclick="addCookieRow()">+ cookie</button>
      </details>
      <p class="muted" style="font-size:.8rem">__NOTICE__</p>
    </div>
    <div id="report"></div>
  </section>

  <section id="batch">
    <div class="card">
      <textarea id="batchUrls" placeholder="One authorized URL per line"></textarea>
      <div class="row">
        <label>workers <input type="number" id="workers" value="5" min="1" max="32" style="min-width:80px"></label>
        <label>rate/s <input type="number" id="rateLimit" value="5" min="1" max="50" style="min-width:80px"></label>
        <input type="text" id="batchScope" placeholder="scope (comma-separated hosts)">
        <button class="primary" id="batchBtn" onclick="batch()">Scan</button>
      </div>
    </div>
    <div id="batchReport"></div>
  </section>

  <section id="rules">
    <div class="card">
      <div class="row"><input type="text" id="ruleSearch" placeholder="Search rules (CCA-001, vary, cookie...)" oninput="loadRules()" style="flex:1"><span class="muted" id="ruleCount"></span></div>
      <div id="ruleList"></div>
    </div>
  </section>

  <section id="history">
    <div class="card">
      <div class="row"><button class="ghost" onclick="loadHistory()">Refresh</button><span class="muted">Stored locally in SQLite.</span></div>
      <table id="historyTable"><thead><tr><th>ID</th><th>When</th><th>Targets</th><th>Findings</th><th>HIGH</th><th>Risk</th><th>Score</th><th>Label</th><th></th></tr></thead><tbody></tbody></table>
    </div>
    <div id="historyReport"></div>
  </section>

  <section id="diff">
    <div class="card">
      <div class="row">
        <label>Baseline scan <input type="number" id="diffBefore" placeholder="scan id" style="min-width:100px"></label>
        <label>New scan <input type="number" id="diffAfter" placeholder="scan id" style="min-width:100px"></label>
        <button class="primary" onclick="runDiff()">Compare</button>
      </div>
      <pre id="diffOut" class="hidden"></pre>
    </div>
  </section>

  <section id="tools">
    <div class="card">
      <h3>Policy simulator</h3>
      <div class="row">
        <input type="text" id="simCC" placeholder="public, max-age=600" style="flex:1">
        <label>status <input type="number" id="simStatus" value="200" style="min-width:90px"></label>
        <label><input type="checkbox" id="simAuth"> authenticated</label>
        <button class="primary" onclick="simulate()">Simulate</button>
      </div>
      <div id="simOut"></div>
    </div>
    <div class="card">
      <h3>Remediation snippets</h3>
      <div class="row">
        <select id="stack"></select>
        <button class="primary" onclick="fixSnippets()">Generate for last report</button>
      </div>
      <pre id="fixOut" class="hidden"></pre>
    </div>
  </section>
</main>
<footer>
  Created by __AUTHOR__ &middot; <a href="__SUPPORT__">Support</a> &middot; <a href="__YOUTUBE__">YouTube</a><br>
  Passive, read-only analysis. Findings express likelihoods with explicit confidence; no exploitation is attempted.
</footer>
<script>
let CSRF = "", lastReport = null, authRequired = false;
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));

async function init(){
  const r = await fetch("/api/csrf"); const d = await r.json();
  CSRF = d.csrf; authRequired = d.auth_required;
  if(authRequired){ $("apiKey").classList.remove("hidden"); $("apiKey").value = sessionStorage.getItem("cca_key") || ""; }
  if(d.scope && d.scope.length) { $("scope").value = d.scope.join(","); $("batchScope").value = d.scope.join(","); }
  $("scopeInfo").textContent = "scope: strict";
  document.querySelectorAll("#tabs button").forEach(b => b.onclick = () => showTab(b.dataset.tab));
  document.addEventListener("keydown", e => {
    if(e.target.matches("input,textarea,select")) return;
    const map = {"1":"analyze","2":"batch","3":"rules","4":"history","5":"diff","6":"tools"};
    if(map[e.key]) showTab(map[e.key]);
    if(e.key === "/"){ e.preventDefault(); showTab("rules"); $("ruleSearch").focus(); }
  });
  fetch("/api/rules?x=1").then(()=>{});
  loadRules(); loadHistory();
  const sel = $("stack");
  ["nginx","apache","caddy","iis","cloudflare","cloudfront","fastly","varnish","vercel","netlify","express","django","rails","spring"].forEach(s => sel.add(new Option(s, s)));
  addHeaderRow();
}
function saveKey(){ sessionStorage.setItem("cca_key", $("apiKey").value); }
function showTab(name){
  document.querySelectorAll("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll("main section").forEach(s => s.classList.toggle("active", s.id === name));
}
function toggleMode(){ $("rawText").classList.toggle("hidden", $("mode").value === "url"); $("url").classList.toggle("hidden", $("mode").value !== "url"); }
function addHeaderRow(){
  const row = document.createElement("div"); row.className = "row hdr";
  row.innerHTML = '<input type="text" placeholder="Header name" class="hn"><input type="text" placeholder="value" class="hv" style="flex:1"><button class="ghost" onclick="this.parentNode.remove()">x</button>';
  $("headerRows").appendChild(row);
}
function addCookieRow(){
  const row = document.createElement("div"); row.className = "row ck";
  row.innerHTML = '<input type="text" placeholder="Cookie name" class="cn"><input type="text" placeholder="value" class="cv" style="flex:1"><button class="ghost" onclick="this.parentNode.remove()">x</button>';
  $("headerRows").appendChild(row);
}
async function post(path, body){
  const headers = {"Content-Type":"application/json","X-CSRF-Token":CSRF};
  const key = sessionStorage.getItem("cca_key"); if(key) headers["X-API-Key"] = key;
  const r = await fetch(path, {method:"POST", headers, body:JSON.stringify(body)});
  const data = await r.json().catch(() => ({error:"Invalid server response"}));
  if(!r.ok) throw new Error(data.error || ("HTTP " + r.status));
  return data;
}
function payload(extra){
  const headers = [...document.querySelectorAll(".hdr")].map(r => ({name:r.querySelector(".hn").value, value:r.querySelector(".hv").value})).filter(h => h.name);
  const cookies = [...document.querySelectorAll(".ck")].map(r => ({name:r.querySelector(".cn").value, value:r.querySelector(".cv").value})).filter(c => c.name);
  return Object.assign({timeout:Number($("timeout").value), scope:$("scope").value, headers, cookies,
    auth_diff:$("authDiff").checked, conditional:$("conditional").checked, head_diff:$("headDiff").checked, no_body:$("noBody").checked}, extra || {});
}
async function analyze(){
  $("analyzeBtn").disabled = true; $("report").innerHTML = '<p class="muted">Analyzing...</p>';
  try{
    const mode = $("mode").value;
    const body = payload({mode, url:$("url").value, raw_text:$("rawText").value, body_analysis:true});
    const data = await post("/api/analyze", body);
    lastReport = data.report; renderReport(data, $("report"));
  }catch(e){ $("report").innerHTML = '<p class="error"></p>'; $("report").querySelector("p").textContent = e.message; }
  finally{ $("analyzeBtn").disabled = false; }
}
async function batch(){
  $("batchBtn").disabled = true; $("batchReport").innerHTML = '<p class="muted">Scanning...</p>';
  try{
    const data = await post("/api/batch", {urls:$("batchUrls").value, workers:Number($("workers").value), rate_limit:Number($("rateLimit").value), scope:$("batchScope").value});
    lastReport = data.report; renderReport(data, $("batchReport"));
    if(data.errors && data.errors.length){ const p=document.createElement("pre"); p.textContent = data.errors.map(e => e.target + ": " + e.error).join("\n"); $("batchReport").prepend(p); }
  }catch(e){ $("batchReport").innerHTML = '<p class="error"></p>'; $("batchReport").querySelector("p").textContent = e.message; }
  finally{ $("batchBtn").disabled = false; }
}
function clearReport(){ $("report").innerHTML = ""; lastReport = null; }
function renderReport(data, el){
  const c = data.counts;
  let html = `<div class="kpis">
    <div class="kpi"><b>${data.targets}</b><span>targets</span></div>
    <div class="kpi"><b>${data.findings}</b><span>findings</span></div>
    <div class="kpi"><b style="color:var(--high)">${c.HIGH}</b><span>high</span></div>
    <div class="kpi"><b style="color:var(--med)">${c.MEDIUM}</b><span>medium</span></div>
    <div class="kpi"><b style="color:var(--low)">${c.LOW}</b><span>low</span></div>
    <div class="kpi"><b>${data.overall_score}</b><span>max score</span></div>
    <div class="kpi"><b>${esc(data.overall_risk)}</b><span>risk</span></div></div>`;
  html += `<div class="row">${["json","html","markdown","csv","sarif","junit","executive-html"].map(f => `<button class="ghost" onclick="exportReport('${f}')">Export ${f}</button>`).join("")}</div>`;
  data.results.forEach(r => {
    html += `<div class="card"><h3>${esc(r.target)} <span class="muted">(${r.status_code})</span></h3>
      <p><span class="pill">risk ${esc(r.risk_level)} / ${r.risk_score}</span><span class="pill">sensitivity ${esc(r.sensitivity)}</span>
      <span class="pill">vendor ${esc(r.vendor)}</span><span class="pill">Cache-Control: ${esc(r.cache_control || "(missing)")}</span></p>`;
    r.probes.forEach(p => { html += `<p class="muted">probe ${esc(p.name)}: ${esc(p.summary || p.error || "")}</p>`; });
    if(!r.findings.length) html += "<p class='muted'>No findings.</p>";
    r.findings.forEach(f => {
      html += `<div class="finding ${f.severity}"><span class="badge ${f.severity}">${f.severity}</span><b>${esc(f.rule_id)}</b> &mdash; ${esc(f.title)}
        <span class="muted">(${esc(f.confidence)} confidence)</span><p>${esc(f.description)}</p>`;
      if(f.evidence && f.evidence.length) html += `<details><summary>Evidence</summary><pre>${esc(f.evidence.join("\n"))}</pre></details>`;
      if(f.suggested_header) html += `<p><b>Suggested header:</b> <code>${esc(f.suggested_header)}</code></p>`;
      if(f.recommendation) html += `<p><b>Recommendation:</b> ${esc(f.recommendation)}</p>`;
      if(f.references && f.references.length) html += `<p class="muted">${f.references.map(x => `<a href="${esc(x)}">${esc(x)}</a>`).join(" &middot; ")}</p>`;
      html += "</div>";
    });
    (r.notes || []).forEach(n => { html += `<p class="muted">Note: ${esc(n)}</p>`; });
    html += "</div>";
  });
  el.innerHTML = html;
}
async function exportReport(fmt){
  if(!lastReport) return alert("Run an analysis first.");
  const headers = {"Content-Type":"application/json","X-CSRF-Token":CSRF};
  const key = sessionStorage.getItem("cca_key"); if(key) headers["X-API-Key"] = key;
  const r = await fetch("/api/export/" + fmt, {method:"POST", headers, body:JSON.stringify({report:lastReport, safe_share:true})});
  if(!r.ok) return alert("Export failed: " + r.status);
  const blob = await r.blob(); const a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = "cache-analyzer-report." + fmt; a.click();
}
async function loadRules(){
  const q = encodeURIComponent($("ruleSearch").value || "");
  const r = await fetch("/api/rules?q=" + q); const d = await r.json();
  $("ruleCount").textContent = d.count + " rules";
  $("ruleList").innerHTML = d.rules.map(x => `<details class="finding ${x.severity}"><summary><span class="badge ${x.severity}">${x.severity}</span><b>${esc(x.rule_id)}</b> &mdash; ${esc(x.title)} <span class="muted">[${esc(x.category)}]</span></summary>
    <p>${esc(x.description)}</p>${x.why_it_matters ? `<p><b>Why:</b> ${esc(x.why_it_matters)}</p>` : ""}
    ${x.recommendation ? `<p><b>Fix:</b> ${esc(x.recommendation)}</p>` : ""}
    ${x.suggested_header ? `<p><b>Header:</b> <code>${esc(x.suggested_header)}</code></p>` : ""}
    ${x.cwe.length ? `<p class="muted">${esc(x.cwe.join(", "))}</p>` : ""}
    ${x.references.map(u => `<a href="${esc(u)}">${esc(u)}</a>`).join(" &middot; ")}</details>`).join("");
}
async function loadHistory(){
  const r = await fetch("/api/history"); const d = await r.json();
  const tb = $("historyTable").querySelector("tbody");
  if(!d.enabled){ tb.innerHTML = '<tr><td colspan="9" class="muted">History is disabled.</td></tr>'; return; }
  tb.innerHTML = d.scans.map(s => `<tr><td>${s.id}</td><td>${new Date(s.created_at*1000).toISOString().replace("T"," ").slice(0,19)}</td><td>${s.targets}</td><td>${s.findings}</td><td>${s.high}</td><td>${esc(s.overall_risk)}</td><td>${s.max_score}</td><td>${esc(s.label||"")}</td>
    <td><button class="ghost" onclick="showScan(${s.id})">View</button></td></tr>`).join("") || '<tr><td colspan="9" class="muted">No scans yet.</td></tr>';
}
async function showScan(id){
  const r = await fetch("/api/history/" + id); const d = await r.json();
  if(!r.ok) return alert(d.error);
  lastReport = d.report; renderReport(d, $("historyReport"));
  $("diffAfter").value = id;
}
async function runDiff(){
  try{
    const [b, a] = await Promise.all([fetch("/api/history/" + $("diffBefore").value).then(r => r.json()), fetch("/api/history/" + $("diffAfter").value).then(r => r.json())]);
    if(b.error || a.error) throw new Error(b.error || a.error);
    const d = await post("/api/diff", {before:b.report, after:a.report});
    $("diffOut").classList.remove("hidden");
    $("diffOut").textContent = (d.regression ? "REGRESSION\n" : "No regression\n") + d.text;
  }catch(e){ $("diffOut").classList.remove("hidden"); $("diffOut").textContent = e.message; }
}
async function simulate(){
  try{
    const d = await post("/api/simulate", {cache_control:$("simCC").value, status:Number($("simStatus").value), authenticated:$("simAuth").checked});
    $("simOut").innerHTML = `<table><tr><th>Tier</th><th>Stores</th><th>Lifetime</th><th>Revalidates</th><th>May serve stale</th></tr>` +
      d.tiers.map(t => `<tr><td>${esc(t.tier)}</td><td>${t.stores ? "yes" : "no"}</td><td>${t.lifetime ?? "-"}s</td><td>${t.revalidates ? "yes" : "no"}</td><td>${t.may_serve_stale ? "yes" : "no"}</td></tr>`).join("") +
      `</table><p class="muted">Freshness: ${d.freshness_lifetime ?? "-"}s (${esc(d.lifetime_source)})</p>` +
      [...d.tiers.flatMap(t => t.notes.map(n => `[${t.tier}] ${n}`)), ...d.notes, ...d.warnings.map(w => "! " + w)].map(n => `<p class="muted">${esc(n)}</p>`).join("");
  }catch(e){ $("simOut").innerHTML = '<p class="error"></p>'; $("simOut").querySelector("p").textContent = e.message; }
}
async function fixSnippets(){
  if(!lastReport) return alert("Run an analysis first.");
  try{
    const d = await post("/api/fix", {report:lastReport, stack:$("stack").value});
    $("fixOut").classList.remove("hidden"); $("fixOut").textContent = d.snippets;
  }catch(e){ $("fixOut").classList.remove("hidden"); $("fixOut").textContent = e.message; }
}
init();
</script>
</body>
</html>
""".replace("__AUTHOR__", __author__).replace("__SUPPORT__", __support_url__).replace("__YOUTUBE__", __youtube_url__)


if __name__ == "__main__":  # pragma: no cover
    main()
