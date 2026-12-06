"""
Batch orchestration: fetch many targets (async or threaded) and analyze
each response, with rate limiting, retries, optional probes and
progress callbacks.
"""
from __future__ import annotations

import concurrent.futures
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from cache_analyzer.analyzer import analyze_response
from cache_analyzer.config import AnalyzerConfig, AppConfig
from cache_analyzer.fetcher import CookieJar, FetchError, fetch_url, options_from_config
from cache_analyzer.models import AnalysisResult, HttpResponse, ProbeResult, ScanMetadata
from cache_analyzer.probes import run_probes
from cache_analyzer.scope import RequestBudget, Scope
from cache_analyzer.utils.validators import ValidationError

ProgressCallback = Callable[[int, int, str, Optional[str]], None]


@dataclass
class BatchOutcome:
    results: List[AnalysisResult] = field(default_factory=list)
    errors: List[Tuple[str, str]] = field(default_factory=list)
    interrupted: bool = False

    @property
    def total(self) -> int:
        return len(self.results) + len(self.errors)


@dataclass
class ProbeOptions:
    auth_diff: bool = False
    conditional: bool = False
    head_diff: bool = False
    recheck_after: Optional[float] = None
    auth_headers: Dict[str, str] = field(default_factory=dict)
    auth_cookies: Dict[str, str] = field(default_factory=dict)

    @property
    def enabled(self) -> bool:
        return bool(self.auth_diff or self.conditional or self.head_diff or self.recheck_after is not None)

    def names(self) -> List[str]:
        names = []
        if self.auth_diff:
            names.append("auth_diff")
        if self.conditional:
            names.append("conditional")
        if self.head_diff:
            names.append("head_diff")
        if self.recheck_after is not None:
            names.append("recheck")
        return names


def _analyze(
    url: str,
    response: HttpResponse,
    config: AppConfig,
    analyzer_config: AnalyzerConfig,
    probes: ProbeOptions,
    scope: Scope,
    budget: RequestBudget,
    cookie_jar: Optional[CookieJar],
) -> AnalysisResult:
    probe_results: List[ProbeResult] = []
    if probes.enabled:
        probe_results = run_probes(
            url,
            config,
            response,
            auth_diff=probes.auth_diff,
            conditional=probes.conditional,
            head_diff=probes.head_diff,
            recheck_after=probes.recheck_after,
            auth_headers=probes.auth_headers,
            auth_cookies=probes.auth_cookies,
            scope=scope,
            budget=budget,
            cookie_jar=cookie_jar,
        )
    metadata = ScanMetadata(
        mode="url",
        insecure_tls=config.insecure,
        followed_redirects=config.follow_redirects,
        max_redirects=config.max_redirects,
        timeout_seconds=config.timeout_seconds,
        user_agent=config.user_agent,
        max_body_bytes=config.max_body_bytes,
        engine=config.engine,
        probes=probes.names(),
        scope=config.scope_mode,
        auth_profile=config.auth_profile,
    )
    return analyze_response(
        response,
        metadata=metadata,
        body_analysis_enabled=not config.no_body,
        config=analyzer_config,
        probes=probe_results,
    )


def run_batch(
    urls: List[str],
    config: AppConfig,
    analyzer_config: Optional[AnalyzerConfig] = None,
    *,
    probes: Optional[ProbeOptions] = None,
    progress: Optional[ProgressCallback] = None,
    cookie_jar: Optional[CookieJar] = None,
) -> BatchOutcome:
    """Fetch and analyze ``urls``. Results are returned in input order."""
    analyzer_config = analyzer_config or AnalyzerConfig()
    probes = probes or ProbeOptions()
    scope = Scope.from_config(config)
    budget = config.request_budget()
    outcome = BatchOutcome()
    total = len(urls)
    completed = 0
    lock = threading.Lock()

    def report(url: str, error: Optional[str]) -> None:
        nonlocal completed
        with lock:
            completed += 1
            current = completed
        if progress is not None:
            progress(current, total, url, error)

    if config.engine == "async" and not probes.enabled:
        from cache_analyzer.async_fetcher import run_fetch_many

        options = options_from_config(config, scope=scope, budget=budget, cookie_jar=cookie_jar)
        try:
            fetch_outcomes = run_fetch_many(
                urls,
                options,
                workers=config.workers,
                rate_limit=config.rate_limit_per_sec,
            )
        except KeyboardInterrupt:
            outcome.interrupted = True
            return outcome
        for url, response, error in fetch_outcomes:
            if response is None:
                outcome.errors.append((url, error or "unknown error"))
                report(url, error)
                continue
            try:
                outcome.results.append(
                    _analyze(url, response, config, analyzer_config, probes, scope, budget, cookie_jar)
                )
                report(url, None)
            except Exception as exc:  # noqa: BLE001
                outcome.errors.append((url, f"analysis failed: {exc}"))
                report(url, str(exc))
        return outcome

    # --- threaded engine (also used when per-target probes are enabled) ---
    min_interval = 1.0 / config.rate_limit_per_sec
    last_request = [0.0]
    rate_lock = threading.Lock()

    def throttled() -> None:
        with rate_lock:
            now = time.monotonic()
            wait = min_interval - (now - last_request[0])
            if wait > 0:
                time.sleep(wait)
            last_request[0] = time.monotonic()

    def worker(url: str):
        throttled()
        options = options_from_config(config, scope=scope, budget=budget, cookie_jar=cookie_jar)
        response = fetch_url(url, options)
        return _analyze(url, response, config, analyzer_config, probes, scope, budget, cookie_jar)

    results_by_index: Dict[int, AnalysisResult] = {}
    errors_by_index: Dict[int, str] = {}
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=config.workers) as executor:
            future_to_index = {executor.submit(worker, url): index for index, url in enumerate(urls)}
            for future in concurrent.futures.as_completed(future_to_index):
                index = future_to_index[future]
                url = urls[index]
                try:
                    results_by_index[index] = future.result()
                    report(url, None)
                except (FetchError, ValidationError) as exc:
                    errors_by_index[index] = str(exc)
                    report(url, str(exc))
                except Exception as exc:  # noqa: BLE001
                    errors_by_index[index] = f"{type(exc).__name__}: {exc}"
                    report(url, errors_by_index[index])
    except KeyboardInterrupt:
        outcome.interrupted = True

    for index, url in enumerate(urls):
        if index in results_by_index:
            outcome.results.append(results_by_index[index])
        elif index in errors_by_index:
            outcome.errors.append((url, errors_by_index[index]))
    return outcome


def analyze_responses(
    responses: List[HttpResponse],
    analyzer_config: Optional[AnalyzerConfig] = None,
    *,
    body_analysis_enabled: bool = True,
    mode: str = "offline",
) -> BatchOutcome:
    """Analyze already-captured responses (HAR, proxy exports, recordings)."""
    outcome = BatchOutcome()
    for response in responses:
        try:
            metadata = ScanMetadata(mode=mode, body_analysis_enabled=body_analysis_enabled)
            outcome.results.append(
                analyze_response(
                    response,
                    metadata=metadata,
                    body_analysis_enabled=body_analysis_enabled,
                    config=analyzer_config,
                )
            )
        except Exception as exc:  # noqa: BLE001
            outcome.errors.append((response.url, f"analysis failed: {exc}"))
    return outcome
