"""
Watch mode with drift alerts.

Re-scans a set of targets on an interval, diffs each run against the
previous one, stores history, and sends alerts when a regression or a
policy change is detected.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from cache_analyzer.batch import BatchOutcome, ProbeOptions, run_batch
from cache_analyzer.config import AnalyzerConfig, AppConfig
from cache_analyzer.diff import ReportDiff, diff_reports
from cache_analyzer.integrations import Alert, alert_from_diff, notify
from cache_analyzer.logger import get_logger
from cache_analyzer.models import Report

logger = get_logger()


@dataclass
class WatchOptions:
    interval_seconds: float = 300.0
    iterations: Optional[int] = None  # None = until interrupted
    score_delta: int = 10
    alert_channel: Optional[str] = None
    alert_webhook: Optional[str] = None
    alert_headers: Dict[str, str] = field(default_factory=dict)
    on_regression: Optional[Callable[[ReportDiff, Report], None]] = None


@dataclass
class WatchRun:
    iteration: int
    report: Report
    diff: Optional[ReportDiff]
    alerts: List[Alert] = field(default_factory=list)
    errors: List[tuple] = field(default_factory=list)


def watch(
    urls: List[str],
    config: AppConfig,
    analyzer_config: Optional[AnalyzerConfig] = None,
    options: Optional[WatchOptions] = None,
    *,
    probes: Optional[ProbeOptions] = None,
    history=None,
    audit=None,
    progress: Optional[Callable[[int, int, str, Optional[str]], None]] = None,
) -> List[WatchRun]:
    """Run watch mode. Returns the list of completed runs."""
    options = options or WatchOptions()
    runs: List[WatchRun] = []
    previous: Optional[Report] = None
    iteration = 0

    try:
        while options.iterations is None or iteration < options.iterations:
            iteration += 1
            outcome: BatchOutcome = run_batch(
                urls, config, analyzer_config, probes=probes, progress=progress
            )
            report = Report(results=outcome.results)
            diff = diff_reports(previous, report) if previous is not None else None
            alerts = alert_from_diff(diff) if diff is not None else []
            alerts = [alert for alert in alerts if alert.severity in ("HIGH", "MEDIUM")]

            if history is not None:
                try:
                    history.save_report(report, label=f"watch #{iteration}")
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Could not store watch run: %s", exc)
            if audit is not None:
                try:
                    audit.append("watch", urls, scope={"mode": config.scope_mode, "patterns": config.scope_patterns},
                                 details={"iteration": iteration, "findings": report.total_findings()})
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Could not append audit record: %s", exc)

            if alerts and options.alert_channel and options.alert_webhook:
                notify(options.alert_channel, options.alert_webhook, alerts, options.alert_headers)

            run = WatchRun(iteration=iteration, report=report, diff=diff, alerts=alerts, errors=list(outcome.errors))
            runs.append(run)
            if diff is not None and diff.has_regression(score_delta=options.score_delta) and options.on_regression:
                options.on_regression(diff, report)

            previous = report
            if options.iterations is not None and iteration >= options.iterations:
                break
            time.sleep(max(options.interval_seconds, 1.0))
    except KeyboardInterrupt:
        logger.info("Watch mode interrupted; returning %d completed run(s).", len(runs))
    return runs


def summarize_runs(runs: List[WatchRun]) -> str:
    lines = [f"Watch completed: {len(runs)} run(s)"]
    for run in runs:
        counts = run.report.counts_by_severity()
        line = (
            f"  run {run.iteration}: targets={len(run.report.results)} findings={run.report.total_findings()} "
            f"HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} max_score={run.report.overall_score}"
        )
        if run.diff is not None:
            line += f" | new={len(run.diff.new)} fixed={len(run.diff.fixed)} changed={len(run.diff.changed)}"
        lines.append(line)
        for url, error in run.errors:
            lines.append(f"    error: {url}: {error}")
    return "\n".join(lines)
