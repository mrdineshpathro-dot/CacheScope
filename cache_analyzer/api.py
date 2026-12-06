"""
REST API server mode.

A small Flask application that exposes the analyzer over HTTP for other
tools and scripts:

* ``GET  /api/v1/health``            liveness and version
* ``GET  /api/v1/rules``             rule catalog (filter by category/severity)
* ``GET  /api/v1/rules/<rule_id>``   single rule metadata
* ``POST /api/v1/analyze``           analyze a URL, raw response, or headers
* ``POST /api/v1/scans``             start an asynchronous batch scan
* ``GET  /api/v1/scans/<job_id>``    job status and result
* ``GET  /api/v1/history``           recent scans from the history store
* ``GET  /api/v1/openapi.json``      OpenAPI 3.1 description
* ``GET  /api/v1/metrics``           Prometheus metrics

Safety: an API key is required whenever the server is not bound to
loopback; every URL is checked against a strict scope (SSRF guard) and
a per-client rate limit is enforced.
"""
from __future__ import annotations

import ipaddress
import secrets
import threading
import time
import uuid
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.analyzer import analyze_response
from cache_analyzer.batch import ProbeOptions, run_batch
from cache_analyzer.config import AnalyzerConfig, AppConfig
from cache_analyzer.logger import get_logger
from cache_analyzer.models import HttpRequest, Report, ScanMetadata
from cache_analyzer.parser import parse_response_text, response_from_headers_dict
from cache_analyzer.rules import all_rules, get_rule
from cache_analyzer.scope import Scope, ScopeError
from cache_analyzer.telemetry import increment, observe, prometheus_text
from cache_analyzer.utils.validators import ValidationError, validate_url

logger = get_logger()

API_PREFIX = "/api/v1"
MAX_BODY = 1 * 1024 * 1024


class RateLimiter:
    """Sliding-window rate limiter keyed by client identity."""

    def __init__(self, per_minute: int = 60):
        self.per_minute = max(1, per_minute)
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            window = self._hits.setdefault(key, deque())
            while window and now - window[0] > 60.0:
                window.popleft()
            if len(window) >= self.per_minute:
                return False
            window.append(now)
            return True


class JobStore:
    def __init__(self, max_workers: int = 2):
        from concurrent.futures import ThreadPoolExecutor

        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    def submit(self, fn, *args, **kwargs) -> str:
        job_id = uuid.uuid4().hex
        with self._lock:
            self._jobs[job_id] = {"id": job_id, "status": "queued", "created_at": time.time()}
        self._executor.submit(self._run, job_id, fn, args, kwargs)
        return job_id

    def _run(self, job_id: str, fn, args, kwargs) -> None:
        with self._lock:
            self._jobs[job_id]["status"] = "running"
            self._jobs[job_id]["started_at"] = time.time()
        try:
            result = fn(*args, **kwargs)
            with self._lock:
                self._jobs[job_id].update({"status": "completed", "result": result, "finished_at": time.time()})
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                self._jobs[job_id].update({"status": "failed", "error": str(exc), "finished_at": time.time()})

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [{k: v for k, v in job.items() if k != "result"} for job in self._jobs.values()]


def _is_loopback(remote_addr: str) -> bool:
    try:
        return ipaddress.ip_address(remote_addr).is_loopback
    except ValueError:
        return remote_addr in {"localhost", ""}


def _openapi_spec() -> Dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Cache-Control Analyzer API",
            "version": __version__,
            "description": "Passive, read-only HTTP caching analysis. Authorized targets only.",
        },
        "components": {
            "securitySchemes": {"ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"}},
            "schemas": {
                "AnalyzeRequest": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string", "format": "uri"},
                        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
                        "status_code": {"type": "integer", "default": 200},
                        "body": {"type": "string"},
                        "raw_response": {"type": "string"},
                        "request_headers": {"type": "object", "additionalProperties": {"type": "string"}},
                        "body_analysis": {"type": "boolean", "default": True},
                    },
                },
                "ScanRequest": {
                    "type": "object",
                    "required": ["urls"],
                    "properties": {
                        "urls": {"type": "array", "items": {"type": "string", "format": "uri"}, "maxItems": 500},
                        "probes": {"type": "object"},
                    },
                },
            },
        },
        "security": [{"ApiKeyAuth": []}],
        "paths": {
            f"{API_PREFIX}/health": {"get": {"summary": "Liveness and version", "responses": {"200": {"description": "OK"}}}},
            f"{API_PREFIX}/rules": {"get": {"summary": "Rule catalog", "responses": {"200": {"description": "OK"}}}},
            f"{API_PREFIX}/rules/{{rule_id}}": {"get": {"summary": "Single rule", "responses": {"200": {"description": "OK"}, "404": {"description": "Not found"}}}},
            f"{API_PREFIX}/analyze": {
                "post": {
                    "summary": "Analyze a URL or captured response",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AnalyzeRequest"}}}},
                    "responses": {"200": {"description": "Analysis result"}, "400": {"description": "Invalid request"}, "403": {"description": "Out of scope"}},
                }
            },
            f"{API_PREFIX}/scans": {
                "post": {
                    "summary": "Start an asynchronous batch scan",
                    "requestBody": {"required": True, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ScanRequest"}}}},
                    "responses": {"202": {"description": "Job accepted"}},
                }
            },
            f"{API_PREFIX}/scans/{{job_id}}": {"get": {"summary": "Job status", "responses": {"200": {"description": "OK"}, "404": {"description": "Not found"}}}},
            f"{API_PREFIX}/history": {"get": {"summary": "Recent scans", "responses": {"200": {"description": "OK"}}}},
            f"{API_PREFIX}/metrics": {"get": {"summary": "Prometheus metrics", "responses": {"200": {"description": "OK"}}}},
        },
    }


def create_app(
    config: Optional[AppConfig] = None,
    analyzer_config: Optional[AnalyzerConfig] = None,
    *,
    api_key: Optional[str] = None,
    rate_limit_per_minute: int = 60,
    history=None,
    bind_host: str = "127.0.0.1",
):
    """Create the Flask application. Requires ``flask``."""
    from flask import Flask, Response, jsonify, request

    config = (config or AppConfig()).clamp()
    if config.scope_mode == "warn":
        config.scope_mode = "strict"  # API mode must never be an SSRF pivot
    scope = Scope.from_config(config)
    limiter = RateLimiter(rate_limit_per_minute)
    jobs = JobStore(max_workers=max(1, min(config.workers, 4)))
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY
    app.config["JSON_SORT_KEYS"] = False

    def client_key() -> str:
        return request.headers.get("X-API-Key") or (request.headers.get("Authorization", "").removeprefix("Bearer ").strip()) or request.remote_addr or "unknown"

    @app.before_request
    def _guard():
        if not request.path.startswith(API_PREFIX) or request.path.endswith("/health"):
            return None
        increment("cca_api_requests_total", labels={"path": request.path})
        remote = request.remote_addr or ""
        if api_key:
            supplied = request.headers.get("X-API-Key") or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
            if not supplied or not secrets.compare_digest(supplied, api_key):
                return jsonify({"error": "unauthorized", "detail": "Provide a valid X-API-Key header."}), 401
        elif not _is_loopback(remote) and bind_host not in {"127.0.0.1", "localhost", "::1"}:
            return jsonify({"error": "forbidden", "detail": "An API key is required when not bound to loopback."}), 403
        if not limiter.allow(client_key()):
            return jsonify({"error": "rate_limited", "detail": f"Limit is {limiter.per_minute} requests/minute."}), 429
        return None

    @app.after_request
    def _headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.get(f"{API_PREFIX}/health")
    def health():
        return jsonify({"status": "ok", "version": __version__, "scope_mode": config.scope_mode, "rules": len(all_rules())})

    @app.get(f"{API_PREFIX}/rules")
    def rules():
        category = request.args.get("category")
        severity = request.args.get("severity")
        items = [
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "category": rule.category,
                "severity": rule.default_severity,
                "confidence": rule.default_confidence,
                "description": rule.description,
                "cwe": list(rule.cwe),
                "references": list(rule.references),
                "tags": list(rule.tags),
                "suggested_header": rule.suggested_header,
                "deprecated": rule.deprecated,
            }
            for rule in all_rules()
            if (not category or rule.category == category) and (not severity or rule.default_severity == severity.upper())
        ]
        return jsonify({"count": len(items), "rules": items})

    @app.get(f"{API_PREFIX}/rules/<rule_id>")
    def rule_detail(rule_id: str):
        rule = get_rule(rule_id.upper())
        if rule is None:
            return jsonify({"error": "not_found", "detail": f"Unknown rule {rule_id}."}), 404
        return jsonify(
            {
                "rule_id": rule.rule_id,
                "title": rule.title,
                "category": rule.category,
                "severity": rule.default_severity,
                "description": rule.description,
                "why_it_matters": rule.why_it_matters,
                "recommendation": rule.recommendation,
                "affected_headers": list(rule.affected_headers),
                "cwe": list(rule.cwe),
                "references": list(rule.references),
                "tags": list(rule.tags),
                "suggested_header": rule.suggested_header,
            }
        )

    @app.post(f"{API_PREFIX}/analyze")
    def analyze():
        payload = request.get_json(silent=True) or {}
        started = time.monotonic()
        try:
            body_analysis = bool(payload.get("body_analysis", True))
            if payload.get("raw_response"):
                url = payload.get("url") or "https://captured.invalid/"
                response = parse_response_text(str(payload["raw_response"]), url=url, source="api")
                mode = "raw_response"
            elif payload.get("url") and not payload.get("headers"):
                url = validate_url(str(payload["url"]))
                scope.check(url, context="api")
                from cache_analyzer.fetcher import fetch_url, options_from_config

                options = options_from_config(config, scope=scope, budget=config.request_budget())
                options.no_body = not body_analysis
                response = fetch_url(url, options)
                mode = "url"
            elif payload.get("headers"):
                url = str(payload.get("url") or "https://captured.invalid/")
                scope.check(url, context="api")
                response = response_from_headers_dict(
                    url,
                    {str(k): str(v) for k, v in dict(payload["headers"]).items()},
                    status_code=int(payload.get("status_code", 200)),
                    body=payload.get("body"),
                    source="api",
                    request=HttpRequest(
                        method="GET",
                        url=url,
                        headers={str(k): str(v) for k, v in dict(payload.get("request_headers") or {}).items()},
                    ),
                )
                mode = "headers"
            else:
                return jsonify({"error": "bad_request", "detail": "Provide url, headers, or raw_response."}), 400

            result = analyze_response(
                response,
                metadata=ScanMetadata(mode=mode, body_analysis_enabled=body_analysis),
                body_analysis_enabled=body_analysis,
                config=analyzer_config,
            )
            observe("cca_analyze_duration_seconds", time.monotonic() - started)
            increment("cca_analyze_total", labels={"mode": mode})
            return jsonify(result.model_dump(mode="json"))
        except ScopeError as exc:
            return jsonify({"error": "out_of_scope", "detail": str(exc)}), 403
        except (ValidationError, ValueError) as exc:
            return jsonify({"error": "bad_request", "detail": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001
            logger.warning("API analyze failed: %s", exc)
            return jsonify({"error": "analysis_failed", "detail": str(exc)}), 502

    @app.post(f"{API_PREFIX}/scans")
    def start_scan():
        payload = request.get_json(silent=True) or {}
        urls = payload.get("urls")
        if not isinstance(urls, list) or not urls:
            return jsonify({"error": "bad_request", "detail": "'urls' must be a non-empty list."}), 400
        if len(urls) > 500:
            return jsonify({"error": "bad_request", "detail": "At most 500 URLs per scan."}), 400
        try:
            for url in urls:
                scope.check(validate_url(str(url)), context="api")
        except ScopeError as exc:
            return jsonify({"error": "out_of_scope", "detail": str(exc)}), 403
        except ValidationError as exc:
            return jsonify({"error": "bad_request", "detail": str(exc)}), 400

        probe_payload = payload.get("probes") or {}
        probes = ProbeOptions(
            auth_diff=bool(probe_payload.get("auth_diff")),
            conditional=bool(probe_payload.get("conditional")),
            head_diff=bool(probe_payload.get("head_diff")),
            recheck_after=probe_payload.get("recheck_after"),
        )

        def run() -> Dict[str, Any]:
            outcome = run_batch([str(u) for u in urls], config, analyzer_config, probes=probes)
            report = Report(results=outcome.results)
            if history is not None:
                try:
                    history.save_report(report, label="api")
                except Exception:  # noqa: BLE001
                    logger.debug("history save failed", exc_info=True)
            return {
                "report": report.model_dump(mode="json"),
                "errors": [{"target": t, "error": e} for t, e in outcome.errors],
            }

        job_id = jobs.submit(run)
        return jsonify({"job_id": job_id, "status": "queued"}), 202

    @app.get(f"{API_PREFIX}/scans/<job_id>")
    def scan_status(job_id: str):
        job = jobs.get(job_id)
        if job is None:
            return jsonify({"error": "not_found", "detail": f"Unknown job {job_id}."}), 404
        return jsonify(job)

    @app.get(f"{API_PREFIX}/history")
    def history_list():
        if history is None:
            return jsonify({"enabled": False, "scans": []})
        return jsonify({"enabled": True, "scans": history.list_scans(limit=int(request.args.get("limit", 20)))})

    @app.get(f"{API_PREFIX}/openapi.json")
    def openapi():
        return jsonify(_openapi_spec())

    @app.get(f"{API_PREFIX}/metrics")
    def metrics():
        return Response(prometheus_text(), mimetype="text/plain; version=0.0.4")

    return app


def main(host: str = "127.0.0.1", port: int = 8788, api_key: Optional[str] = None, debug: bool = False) -> None:
    app = create_app(api_key=api_key, bind_host=host)
    app.run(host=host, port=port, debug=debug)
