"""
Workflow, governance and platform commands.

These are mounted onto the main Typer application by :func:`register`.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

import typer

from cache_analyzer import AUTHORIZED_USE_NOTICE
from cache_analyzer.batch import ProbeOptions, run_batch
from cache_analyzer.cli_common import (
    AuditLogOpt,
    AuditOpt,
    ConfigOpt,
    CookieJarOpt,
    CookieOpt,
    EngineOpt,
    FollowOpt,
    HeaderOpt,
    HistoryDbOpt,
    InsecureOpt,
    MaxBodyOpt,
    MaxRedirectsOpt,
    MaxRequestsOpt,
    MethodOpt,
    NoBodyOpt,
    OutputOpt,
    PolicyOpt,
    ProfileOpt,
    ProxyOpt,
    RateLimitOpt,
    RetriesOpt,
    ScopeFileOpt,
    ScopeModeOpt,
    ScopeOpt,
    TimeoutOpt,
    UserAgentOpt,
    VerboseOpt,
    WorkersOpt,
    build_configs,
    die,
    note,
    read_url_list,
    validate_urls,
    warn,
    write_output,
)
from cache_analyzer.logger import get_logger
from cache_analyzer.models import Report

SAMPLE_CONFIG = """\
# Cache-Control Analyzer configuration (cca.toml)
# Precedence: CLI flags > --profile > this file > CCA_* environment variables > defaults.

[cca]
timeout_seconds = 10.0
workers = 5
rate_limit_per_sec = 5.0
engine = "async"
scope_mode = "strict"          # warn | strict | allowlist
scope_patterns = ["example.com"]
max_requests = 500
no_body = false
output_dir = "output"

[cca.rules]
disable = []                   # e.g. ["CCA-057", "CCA-1*"]
# severity = { "CCA-070" = "LOW" }

# [cca.policy]
# file = "policies/owasp-asvs.yaml"
# suppressions = "suppressions.yaml"

# [cca.profiles.staging]
# scope_patterns = ["staging.example.com"]
# rate_limit_per_sec = 2.0
# request_headers = { "X-Tenant" = "acme" }

# [cca.profiles.production]
# scope_patterns = ["example.com"]
# rate_limit_per_sec = 10.0
"""

SAMPLE_POLICY = """\
# Policy-as-code: required caching per route pattern.
# Violations are reported as POL-### findings.
rules:
  - id: POL-001
    name: API responses must not be stored
    paths: ["/api/**"]
    require: ["no-store"]
    severity: HIGH
    message: API responses can contain personal data and must never be stored by any cache.
    recommendation: "Return Cache-Control: no-store on every /api/** response."

  - id: POL-002
    name: Account pages are private
    paths: ["/account/**", "/profile/**", "/billing/**"]
    require_any: ["no-store", "private"]
    forbid: ["public"]
    severity: HIGH

  - id: POL-003
    name: Static assets must be immutable and long-lived
    paths: ["/static/**", "/assets/**"]
    require: ["public", "immutable"]
    severity: LOW

  - id: POL-004
    name: HTML pages must revalidate
    paths: ["/**"]
    methods: ["GET"]
    require_any: ["no-cache", "must-revalidate", "no-store"]
    max_age: 600
    severity: MEDIUM
"""


def _load_report(path: str) -> Report:
    try:
        from cache_analyzer.utils.validators import validate_file_path

        validate_file_path(path)
        return Report.model_validate_json(Path(path).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        die(f"reading report {path}: {exc}")


def _live_report(urls: List[str], config, analyzer, jar, probes: ProbeOptions) -> Report:
    for url in urls:
        from cache_analyzer.utils.validators import is_private_host

        if is_private_host(url):
            warn(f"Warning: '{url}' resolves to a private/loopback-looking host.")
    outcome = run_batch(urls, config, analyzer, probes=probes, cookie_jar=jar)
    for url, error in outcome.errors:
        warn(f"Warning: failed to analyze {url}: {error}")
    return Report(results=outcome.results)


def register(app: typer.Typer) -> None:  # noqa: C901 - one function registers many commands
    """Attach the workflow commands to ``app``."""

    # ------------------------------------------------------------------ diff
    @app.command()
    def diff(
        before: str = typer.Argument(..., help="Baseline JSON report."),
        after: str = typer.Argument(..., help="New JSON report."),
        fmt: str = typer.Option("text", "--format", "-f", help="text | json | markdown."),
        output: OutputOpt = None,
        include_unchanged: bool = typer.Option(False, "--include-unchanged", help="List unchanged findings too."),
        min_severity: str = typer.Option("MEDIUM", "--min-severity", help="Severity that counts as a regression."),
        score_delta: int = typer.Option(10, "--score-delta", help="Risk-score increase that counts as a regression."),
        fail_on_regression: bool = typer.Option(True, "--fail-on-regression/--no-fail-on-regression", help="Exit 3 on regression."),
    ) -> None:
        """Compare two reports: new, fixed and changed findings plus risk-score deltas."""
        from cache_analyzer.diff import diff_reports, render_diff
        from cache_analyzer.models import Severity

        try:
            threshold = Severity(min_severity.upper().replace("INFO", "INFORMATIONAL"))
        except ValueError:
            die(f"invalid --min-severity '{min_severity}'.", code=2)
        result = diff_reports(_load_report(before), _load_report(after), include_unchanged=include_unchanged)
        write_output(render_diff(result, fmt), output)
        if fail_on_regression and result.has_regression(min_severity=threshold, score_delta=score_delta):
            warn("Regression detected.")
            raise typer.Exit(code=3)

    # ------------------------------------------------------------------- fix
    @app.command()
    def fix(
        source: str = typer.Argument(..., help="A JSON report, or a URL to analyze live."),
        stack: str = typer.Option("nginx", "--stack", help="nginx|apache|caddy|iis|cloudflare|cloudfront|fastly|varnish|vercel|netlify|express|django|rails|spring."),
        min_severity: str = typer.Option("LOW", "--min-severity", help="Lowest severity to include."),
        output: OutputOpt = None,
        config_file: ConfigOpt = None,
        profile: ProfileOpt = None,
        timeout: TimeoutOpt = None,
        scope: ScopeOpt = None,
        scope_mode: ScopeModeOpt = None,
        insecure: InsecureOpt = None,
        verbose: VerboseOpt = False,
    ) -> None:
        """Generate ready-to-paste remediation snippets for a report or a live URL."""
        from cache_analyzer.remediation import STACKS, render_fix

        if stack not in STACKS:
            die(f"unknown stack '{stack}'. Available: {', '.join(STACKS)}", code=2)
        if source.startswith(("http://", "https://")):
            get_logger("DEBUG" if verbose else "INFO")
            config, analyzer, jar = build_configs(
                config_file=config_file, profile=profile, timeout=timeout, scope=scope,
                scope_mode=scope_mode, insecure=insecure, verbose=verbose,
            )
            typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
            report = _live_report(validate_urls([source]), config, analyzer, jar, ProbeOptions())
        else:
            report = _load_report(source)
        write_output(render_fix(report, stack, min_severity=min_severity), output)

    # ---------------------------------------------------------------- verify
    @app.command()
    def verify(
        url: str = typer.Argument(..., help="URL to re-scan."),
        baseline: str = typer.Option(..., "--baseline", help="JSON report from before the fix."),
        fmt: str = typer.Option("text", "--format", "-f", help="text | json | markdown."),
        output: OutputOpt = None,
        config_file: ConfigOpt = None,
        profile: ProfileOpt = None,
        timeout: TimeoutOpt = None,
        user_agent: UserAgentOpt = None,
        follow_redirects: FollowOpt = None,
        max_redirects: MaxRedirectsOpt = None,
        insecure: InsecureOpt = None,
        no_body: NoBodyOpt = None,
        max_body_bytes: MaxBodyOpt = None,
        method: MethodOpt = None,
        header: HeaderOpt = None,
        cookie: CookieOpt = None,
        cookie_jar: CookieJarOpt = None,
        proxy: ProxyOpt = None,
        scope: ScopeOpt = None,
        scope_file: ScopeFileOpt = None,
        scope_mode: ScopeModeOpt = None,
        max_requests: MaxRequestsOpt = None,
        policy: PolicyOpt = None,
        verbose: VerboseOpt = False,
    ) -> None:
        """Re-scan a target and report which baseline findings are resolved, remain, or regressed."""
        from cache_analyzer.diff import diff_reports, render_diff

        get_logger("DEBUG" if verbose else "INFO")
        config, analyzer, jar = build_configs(
            config_file=config_file, profile=profile, timeout=timeout, user_agent=user_agent,
            follow_redirects=follow_redirects, max_redirects=max_redirects, insecure=insecure, verbose=verbose,
            no_body=no_body, max_body_bytes=max_body_bytes, method=method, headers=header, cookies=cookie,
            cookie_jar=cookie_jar, proxy=proxy, scope=scope, scope_file=scope_file, scope_mode=scope_mode,
            max_requests=max_requests, policy=policy,
        )
        typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
        before = _load_report(baseline)
        after = _live_report(validate_urls([url]), config, analyzer, jar, ProbeOptions())
        result = diff_reports(before, after)
        write_output(render_diff(result, fmt), output)
        typer.echo(
            f"\nResolved: {len(result.fixed)}  Remaining: {result.unchanged_count + len(result.changed)}  "
            f"New: {len(result.new)}"
        )
        if result.has_regression():
            warn("Regression detected: new or worsened findings.")
            raise typer.Exit(code=3)

    # ----------------------------------------------------------------- watch
    @app.command()
    def watch(
        urls_file: str = typer.Argument(..., help="Text file with one authorized URL per line, or '-' for stdin."),
        interval: float = typer.Option(300.0, "--interval", help="Seconds between runs."),
        iterations: Optional[int] = typer.Option(None, "--iterations", help="Stop after N runs (default: until interrupted)."),
        score_delta: int = typer.Option(10, "--score-delta", help="Risk-score increase that triggers an alert."),
        alert_channel: Optional[str] = typer.Option(None, "--alert-channel", help="slack | discord | teams | webhook."),
        alert_webhook: Optional[str] = typer.Option(None, "--alert-webhook", help="Webhook URL for alerts."),
        alert_header: Optional[List[str]] = typer.Option(None, "--alert-header", help="Extra webhook header 'Name: value'."),
        config_file: ConfigOpt = None,
        profile: ProfileOpt = None,
        timeout: TimeoutOpt = None,
        user_agent: UserAgentOpt = None,
        follow_redirects: FollowOpt = None,
        max_redirects: MaxRedirectsOpt = None,
        insecure: InsecureOpt = None,
        no_body: NoBodyOpt = None,
        max_body_bytes: MaxBodyOpt = None,
        header: HeaderOpt = None,
        cookie: CookieOpt = None,
        cookie_jar: CookieJarOpt = None,
        proxy: ProxyOpt = None,
        scope: ScopeOpt = None,
        scope_file: ScopeFileOpt = None,
        scope_mode: ScopeModeOpt = None,
        max_requests: MaxRequestsOpt = None,
        workers: WorkersOpt = None,
        rate_limit: RateLimitOpt = None,
        retries: RetriesOpt = None,
        engine: EngineOpt = None,
        policy: PolicyOpt = None,
        history: bool = typer.Option(True, "--history/--no-history", help="Store every run in the history database."),
        history_db: HistoryDbOpt = None,
        audit: AuditOpt = False,
        audit_log: AuditLogOpt = None,
        verbose: VerboseOpt = False,
    ) -> None:
        """Re-scan targets on an interval and alert on drift."""
        from cache_analyzer.utils.validators import parse_header_arg
        from cache_analyzer.watch import WatchOptions, summarize_runs
        from cache_analyzer.watch import watch as run_watch

        get_logger("DEBUG" if verbose else "INFO")
        if alert_channel and not alert_webhook:
            die("--alert-webhook is required with --alert-channel.", code=2)
        config, analyzer, jar = build_configs(
            config_file=config_file, profile=profile, timeout=timeout, user_agent=user_agent,
            follow_redirects=follow_redirects, max_redirects=max_redirects, insecure=insecure, verbose=verbose,
            no_body=no_body, max_body_bytes=max_body_bytes, headers=header, cookies=cookie, cookie_jar=cookie_jar,
            proxy=proxy, scope=scope, scope_file=scope_file, scope_mode=scope_mode, max_requests=max_requests,
            workers=workers, rate_limit=rate_limit, retries=retries, engine=engine, policy=policy,
        )
        urls = validate_urls(read_url_list(urls_file))
        typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)

        store = None
        if history:
            from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

            store = ScanStore(history_db or DEFAULT_DB_PATH)
        audit_log_obj = None
        if audit:
            from cache_analyzer.audit import DEFAULT_AUDIT_PATH, AuditLog

            audit_log_obj = AuditLog(audit_log or DEFAULT_AUDIT_PATH)
        headers = dict(parse_header_arg(raw) for raw in (alert_header or []))
        options = WatchOptions(
            interval_seconds=interval,
            iterations=iterations,
            score_delta=score_delta,
            alert_channel=alert_channel,
            alert_webhook=alert_webhook,
            alert_headers=headers,
            on_regression=lambda diff, _report: typer.secho(
                f"Regression: {len(diff.new)} new, {len(diff.changed)} changed finding(s).", fg=typer.colors.RED, err=True
            ),
        )
        runs = run_watch(
            urls, config, analyzer, options, history=store, audit=audit_log_obj,
            progress=lambda current, total, url, error: typer.secho(f"[{current}/{total}] {url}{' -- ' + error if error else ''}", err=True),
        )
        typer.echo(summarize_runs(runs))
        if store is not None:
            store.close()

    # --------------------------------------------------------------- history
    history_app = typer.Typer(help="Inspect the SQLite scan-history store.", no_args_is_help=True)

    @history_app.command("list")
    def history_list(
        limit: int = typer.Option(20, "--limit", help="Number of scans to show."),
        db: HistoryDbOpt = None,
        fmt: str = typer.Option("table", "--format", "-f", help="table | json."),
    ) -> None:
        """List recent scans."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore, render_history

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            typer.echo(render_history(store.list_scans(limit), fmt))

    @history_app.command("show")
    def history_show(
        scan_id: int = typer.Argument(..., help="Scan ID from 'history list'."),
        db: HistoryDbOpt = None,
        fmt: str = typer.Option("terminal", "--format", "-f", help="Any report format."),
        output: OutputOpt = None,
    ) -> None:
        """Show one stored scan."""
        from cache_analyzer.cli_common import emit
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            report = store.get_report(scan_id)
        if report is None:
            die(f"scan #{scan_id} not found.")
        emit(report, fmt, output)

    @history_app.command("stats")
    def history_stats(db: HistoryDbOpt = None) -> None:
        """Show aggregate statistics."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            typer.echo(json.dumps(store.stats(), indent=2, default=str))

    @history_app.command("trend")
    def history_trend(
        target: str = typer.Argument(..., help="Target URL to trend."),
        limit: int = typer.Option(30, "--limit"),
        db: HistoryDbOpt = None,
    ) -> None:
        """Show the risk-score trend for one target."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            rows = store.target_trend(target, limit)
        if not rows:
            note("No history for this target.")
            return
        typer.echo(f"{'When (UTC)':<20} {'Risk':<14} {'Score':>5} {'Findings':>8}  Cache-Control")
        import time as _time

        for row in rows:
            when = _time.strftime("%Y-%m-%d %H:%M:%S", _time.gmtime(row["created_at"]))
            typer.echo(f"{when:<20} {row['risk_level']:<14} {row['risk_score']:>5} {row['findings']:>8}  {row['cache_control'] or '-'}")

    @history_app.command("prune")
    def history_prune(keep: int = typer.Option(100, "--keep", help="Number of newest scans to keep."), db: HistoryDbOpt = None) -> None:
        """Delete old scans, keeping the newest ``--keep``."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            deleted = store.prune(keep)
        typer.echo(f"Deleted {deleted} scan(s).")

    app.add_typer(history_app, name="history")

    # -------------------------------------------------------------- baseline
    baseline_app = typer.Typer(help="Manage named baselines for regression diffing.", no_args_is_help=True)

    @baseline_app.command("save")
    def baseline_save(
        report_path: str = typer.Argument(..., help="JSON report to store as the baseline."),
        label: str = typer.Option("baseline", "--label", help="Baseline label."),
        db: HistoryDbOpt = None,
    ) -> None:
        """Store a report as the named baseline."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            scan_id = store.save_report(_load_report(report_path), label=label)
        typer.echo(f"Baseline '{label}' stored as scan #{scan_id}.")

    @baseline_app.command("show")
    def baseline_show(label: str = typer.Option("baseline", "--label"), db: HistoryDbOpt = None) -> None:
        """Show the newest scan stored under a baseline label."""
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        with ScanStore(db or DEFAULT_DB_PATH) as store:
            rows = [row for row in store.list_scans(limit=200) if row.get("label") == label]
        if not rows:
            die(f"no baseline labelled '{label}'.")
        typer.echo(json.dumps(rows[0], indent=2, default=str))

    app.add_typer(baseline_app, name="baseline")

    # ---------------------------------------------------------------- import
    @app.command("import")
    def import_capture(
        path: str = typer.Argument(..., help="HAR / Burp XML / ZAP JSON / Postman / OpenAPI file, or a curl command file."),
        kind: str = typer.Option("auto", "--kind", help="auto | har | burp | zap | postman | openapi | curl."),
        out: Optional[str] = typer.Option(None, "--out", help="Write the extracted URL list to this file."),
        record_dir: Optional[str] = typer.Option(None, "--record-dir", help="Save extracted responses as replayable fixtures."),
        include: Optional[str] = typer.Option(None, "--include", help="Only keep URLs matching this regex."),
        exclude: Optional[str] = typer.Option(None, "--exclude", help="Drop URLs matching this regex."),
    ) -> None:
        """Import a capture or API description and print (or save) the URLs it contains."""
        import re

        from cache_analyzer import inputs as inputs_mod

        if kind == "auto":
            lower = path.lower()
            if lower.endswith(".har"):
                kind = "har"
            elif lower.endswith(".xml"):
                kind = "burp"
            elif lower.endswith((".yaml", ".yml")):
                kind = "openapi"
            elif lower.endswith(".json"):
                head = Path(path).read_text(encoding="utf-8", errors="replace")[:2000]
                kind = "zap" if '"site"' in head and '"messages"' in head else ("postman" if '"item"' in head else "openapi")
            else:
                kind = "curl"

        urls: List[str] = []
        responses = []
        try:
            if kind == "har":
                responses = inputs_mod.har_entries(path)
                urls = [response.url for response in responses]
            elif kind == "burp":
                responses = inputs_mod.burp_items(path)
                urls = [response.url for response in responses]
            elif kind == "zap":
                responses = inputs_mod.zap_messages(path)
                urls = [response.url for response in responses]
            elif kind == "postman":
                urls = [spec.url for spec in inputs_mod.postman_requests(path)]
            elif kind == "openapi":
                endpoints = inputs_mod.openapi_endpoints(path)
                urls = [endpoint.url for endpoint in endpoints]
                for endpoint in endpoints:
                    typer.secho(
                        f"  {endpoint.method:<5} {endpoint.url}  {'[secured]' if endpoint.secured else ''}"
                        f"{'  [sensitive-looking]' if endpoint.looks_sensitive else ''}",
                        err=True,
                    )
            elif kind == "curl":
                text = Path(path).read_text(encoding="utf-8") if Path(path).is_file() else path
                for line in text.splitlines():
                    if line.strip().lower().startswith("curl"):
                        urls.append(inputs_mod.parse_curl(line).url)
            else:
                die(f"unknown --kind '{kind}'.", code=2)
        except Exception as exc:  # noqa: BLE001
            die(str(exc))

        if include:
            urls = [url for url in urls if re.search(include, url, re.I)]
        if exclude:
            urls = [url for url in urls if not re.search(exclude, url, re.I)]
        urls = list(dict.fromkeys(urls))

        if record_dir and responses:
            from cache_analyzer.recorder import record_response

            for response in responses:
                record_response(response, record_dir)
            note(f"Recorded {len(responses)} response(s) to {record_dir}.")

        if out:
            Path(out).write_text("\n".join(urls) + "\n", encoding="utf-8")
            note(f"Wrote {len(urls)} URL(s) to {out}")
        else:
            for url in urls:
                typer.echo(url)
        typer.secho(f"{len(urls)} URL(s) extracted.", err=True)

    # ---------------------------------------------------------------- policy
    policy_app = typer.Typer(help="Policy-as-code helpers.", no_args_is_help=True)

    @policy_app.command("validate")
    def policy_validate(path: str = typer.Argument(..., help="Policy file to validate.")) -> None:
        """Validate a policy file and list its rules."""
        from cache_analyzer.policy import PolicySet

        try:
            policy = PolicySet.from_file(path)
        except Exception as exc:  # noqa: BLE001
            die(str(exc), code=2)
        typer.echo(f"{path}: {len(policy.rules)} rule(s) OK")
        for rule in policy.rules:
            typer.echo(f"  {rule.rule_id:<10} {rule.severity.value:<14} {rule.name}  paths={rule.paths or ['*']}")

    @policy_app.command("check")
    def policy_check(
        path: str = typer.Argument(..., help="Policy file."),
        url: str = typer.Argument(..., help="URL to test against the policy."),
        cache_control: str = typer.Option("", "--cache-control", help="Cache-Control value to test (default: missing header)."),
    ) -> None:
        """Evaluate a policy against a synthetic response."""
        from cache_analyzer.analyzer import analyze_response
        from cache_analyzer.config import AnalyzerConfig
        from cache_analyzer.models import HttpResponse
        from cache_analyzer.policy import PolicySet

        try:
            policy = PolicySet.from_file(path)
        except Exception as exc:  # noqa: BLE001
            die(str(exc), code=2)
        headers = {"Cache-Control": cache_control} if cache_control else {}
        result = analyze_response(HttpResponse(url=url, status_code=200, headers=headers), config=AnalyzerConfig(policy=policy))
        violations = [finding for finding in result.findings if finding.category == "policy"]
        if not violations:
            typer.echo("Policy satisfied: no violations.")
            return
        for finding in violations:
            typer.echo(f"[{finding.severity.value}] {finding.rule_id}: {finding.title}")
            for line in finding.evidence:
                typer.echo(f"    {line}")
        raise typer.Exit(code=3)

    @policy_app.command("init")
    def policy_init(path: str = typer.Option("policy.yaml", "--path", help="Where to write the starter policy.")) -> None:
        """Write a starter policy file."""
        if Path(path).exists():
            die(f"{path} already exists.")
        Path(path).write_text(SAMPLE_POLICY, encoding="utf-8")
        typer.echo(f"Wrote {path}")

    app.add_typer(policy_app, name="policy")

    # ---------------------------------------------------------------- config
    config_app = typer.Typer(help="Configuration file helpers.", no_args_is_help=True)

    @config_app.command("show")
    def config_show(
        config_file: ConfigOpt = None,
        profile: ProfileOpt = None,
        as_json: bool = typer.Option(False, "--json", help="Emit JSON."),
    ) -> None:
        """Show the effective configuration."""
        import dataclasses

        config, analyzer, _ = build_configs(config_file=config_file, profile=profile)
        payload = dataclasses.asdict(config)
        payload["disabled_rules"] = sorted(analyzer.disabled_rules)
        payload["severity_overrides"] = analyzer.severity_overrides
        payload["policy_rules"] = len(analyzer.policy.rules) if analyzer.policy else 0
        payload["custom_rules"] = len(analyzer.custom_rules.rules) if analyzer.custom_rules else 0
        payload["suppressions"] = len(analyzer.suppressions.entries) if analyzer.suppressions else 0
        if as_json:
            typer.echo(json.dumps(payload, indent=2, default=str))
            return
        for key, value in payload.items():
            typer.echo(f"{key:<22} {value}")

    @config_app.command("init")
    def config_init(path: str = typer.Option("cca.toml", "--path", help="Where to write the sample config.")) -> None:
        """Write a documented starter cca.toml."""
        if Path(path).exists():
            die(f"{path} already exists.")
        Path(path).write_text(SAMPLE_CONFIG, encoding="utf-8")
        typer.echo(f"Wrote {path}")

    app.add_typer(config_app, name="config")

    # ------------------------------------------------------- doctor/selftest
    @app.command()
    def doctor(
        config_file: ConfigOpt = None,
        as_json: bool = typer.Option(False, "--json", help="Emit JSON."),
    ) -> None:
        """Check the environment: Python, dependencies, TLS, config, rule registry."""
        from cache_analyzer.doctor import run_doctor

        report = run_doctor(config_file)
        if as_json:
            typer.echo(json.dumps(report.as_dict(), indent=2))
        else:
            typer.echo(report.render())
        if not report.ok:
            raise typer.Exit(code=1)

    @app.command()
    def selftest(as_json: bool = typer.Option(False, "--json", help="Emit JSON.")) -> None:
        """Run the built-in parser and rule-engine self-test."""
        from cache_analyzer.doctor import render_selftest, run_selftest

        result = run_selftest()
        typer.echo(json.dumps(result, indent=2) if as_json else render_selftest(result))
        if not result["ok"]:
            raise typer.Exit(code=1)

    # --------------------------------------------------------------- plugins
    plugins_app = typer.Typer(help="Third-party rule packs.", no_args_is_help=True)

    @plugins_app.command("list")
    def plugins_list() -> None:
        """List installed rule plugins."""
        from cache_analyzer.plugins import discover

        found = discover()
        if not found:
            typer.echo("No rule plugins installed.")
            return
        for plugin in found:
            typer.echo(f"{plugin.name:<24} {plugin.version:<10} {plugin.value}")

    @plugins_app.command("load")
    def plugins_load(name: Optional[str] = typer.Argument(None, help="Plugin name (default: all).")) -> None:
        """Import plugin modules and register their rules."""
        from cache_analyzer.plugins import load

        try:
            results = load(name)
        except ValueError as exc:
            die(str(exc), code=2)
        for plugin in results:
            status = "loaded" if plugin.loaded else f"FAILED: {plugin.error}"
            typer.echo(f"{plugin.name}: {status}")
        from cache_analyzer.rules import all_rules

        typer.echo(f"Rule registry now has {len(all_rules())} rule(s).")

    app.add_typer(plugins_app, name="plugins")

    # ---------------------------------------------------------------- bundle
    bundle_app = typer.Typer(help="Portable, optionally encrypted scan bundles.", no_args_is_help=True)

    @bundle_app.command("create")
    def bundle_create(
        report_path: str = typer.Argument(..., help="JSON report to bundle."),
        out: str = typer.Option(..., "--out", "-o", help="Bundle path (.cca)."),
        passphrase_env: Optional[str] = typer.Option(None, "--passphrase-env", help="Environment variable holding the passphrase."),
        label: str = typer.Option("", "--label", help="Label stored in the manifest."),
        include_responses: bool = typer.Option(False, "--include-responses", help="Include full response bodies."),
    ) -> None:
        """Create a .cca bundle from a report."""
        from cache_analyzer.bundle import create_bundle

        report = _load_report(report_path)
        passphrase = os.environ.get(passphrase_env) if passphrase_env else None
        if passphrase_env and not passphrase:
            die(f"environment variable '{passphrase_env}' is not set.", code=2)
        responses = [result.response for result in report.results] if include_responses else []
        try:
            create_bundle(out, report, responses=responses, passphrase=passphrase, label=label)
        except ImportError as exc:
            die(f"encryption requires 'cryptography': {exc}")
        except Exception as exc:  # noqa: BLE001
            die(str(exc))
        typer.echo(f"Wrote {out}")

    @bundle_app.command("show")
    def bundle_show(
        path: str = typer.Argument(..., help="Bundle path."),
        passphrase_env: Optional[str] = typer.Option(None, "--passphrase-env", help="Environment variable holding the passphrase."),
        extract: Optional[str] = typer.Option(None, "--extract-report", help="Write the embedded report.json to this path."),
    ) -> None:
        """Inspect (and optionally extract) a bundle."""
        from cache_analyzer.bundle import bundle_summary, read_bundle

        passphrase = os.environ.get(passphrase_env) if passphrase_env else None
        try:
            data = read_bundle(path, passphrase)
        except Exception as exc:  # noqa: BLE001
            die(str(exc))
        typer.echo(bundle_summary(path, passphrase))
        if extract:
            Path(extract).write_text(data["report"].model_dump_json(indent=2), encoding="utf-8")
            typer.echo(f"Extracted report to {extract}")

    app.add_typer(bundle_app, name="bundle")

    # ---------------------------------------------------------------- issues
    @app.command()
    def issues(
        report_path: str = typer.Argument(..., help="JSON report to export."),
        tracker: str = typer.Option("github", "--tracker", help="github | jira | linear."),
        min_severity: str = typer.Option("HIGH", "--min-severity", help="Lowest severity to export."),
        repo: Optional[str] = typer.Option(None, "--repo", help="GitHub repository (owner/name)."),
        webhook: Optional[str] = typer.Option(None, "--webhook", help="Jira/Linear webhook URL."),
        project: Optional[str] = typer.Option(None, "--project", help="Jira project key."),
        team: Optional[str] = typer.Option(None, "--team", help="Linear team ID."),
        label: Optional[List[str]] = typer.Option(None, "--label", help="GitHub label (repeatable)."),
        create: bool = typer.Option(False, "--create", help="Actually create issues (default: dry run)."),
        limit: int = typer.Option(20, "--limit", help="Maximum issues to create."),
    ) -> None:
        """Export findings as tracked issues (dry run by default)."""
        from cache_analyzer import integrations

        report = _load_report(report_path)
        try:
            if tracker == "github":
                if not repo:
                    die("--repo is required for the GitHub tracker.", code=2)
                planned = integrations.export_github_issues(
                    report, repo, min_severity=min_severity, labels=label, dry_run=not create, limit=limit
                )
                for issue in planned:
                    typer.echo(f"- {issue['title']}" + (f" -> {issue['url']}" if issue.get("url") else ""))
                typer.echo(f"{len(planned)} issue(s) {'created' if create else 'planned (dry run)'}.")
            elif tracker == "jira":
                if not webhook or not project:
                    die("--webhook and --project are required for the Jira tracker.", code=2)
                ok = integrations.export_jira_webhook(webhook, report, project, min_severity=min_severity)
                typer.echo("Sent to Jira webhook." if ok else "Jira webhook delivery failed.")
                if not ok:
                    raise typer.Exit(code=1)
            elif tracker == "linear":
                if not webhook or not team:
                    die("--webhook and --team are required for the Linear tracker.", code=2)
                ok = integrations.export_linear_webhook(webhook, report, team, min_severity=min_severity)
                typer.echo("Sent to Linear webhook." if ok else "Linear webhook delivery failed.")
                if not ok:
                    raise typer.Exit(code=1)
            else:
                die(f"unknown tracker '{tracker}'.", code=2)
        except RuntimeError as exc:
            die(str(exc))

    # ----------------------------------------------------------------- audit
    audit_app = typer.Typer(help="Hash-chained audit trail.", no_args_is_help=True)

    @audit_app.command("list")
    def audit_list(log: AuditLogOpt = None, limit: int = typer.Option(50, "--limit")) -> None:
        """List audit records."""
        from cache_analyzer.audit import DEFAULT_AUDIT_PATH, AuditLog

        entries = AuditLog(log or DEFAULT_AUDIT_PATH).entries()[-limit:]
        if not entries:
            typer.echo("No audit records.")
            return
        for entry in entries:
            typer.echo(
                f"{entry['index']:>5}  {entry['timestamp']}  {entry['actor']:<16} {entry['action']:<14} "
                f"targets={len(entry['targets'])}  {entry['hash'][:12]}"
            )

    @audit_app.command("verify")
    def audit_verify(log: AuditLogOpt = None) -> None:
        """Verify the audit hash chain."""
        from cache_analyzer.audit import DEFAULT_AUDIT_PATH, AuditLog

        result = AuditLog(log or DEFAULT_AUDIT_PATH).verify()
        typer.echo(json.dumps(result, indent=2))
        if not result["ok"]:
            raise typer.Exit(code=1)

    @audit_app.command("export")
    def audit_export(log: AuditLogOpt = None, output: OutputOpt = None) -> None:
        """Export the audit trail as JSON."""
        from cache_analyzer.audit import DEFAULT_AUDIT_PATH, AuditLog

        write_output(AuditLog(log or DEFAULT_AUDIT_PATH).export(), output)

    app.add_typer(audit_app, name="audit")

    # --------------------------------------------------------------- vantage
    @app.command()
    def vantage(
        url: str = typer.Argument(..., help="URL to fetch from each vantage point."),
        proxy_list: List[str] = typer.Option(..., "--proxy", help="Vantage as 'name=proxy-url' (repeatable). Use 'direct=' for no proxy."),
        timeout: TimeoutOpt = None,
        user_agent: UserAgentOpt = None,
        insecure: InsecureOpt = None,
        scope: ScopeOpt = None,
        scope_mode: ScopeModeOpt = None,
        verbose: VerboseOpt = False,
    ) -> None:
        """Compare cache headers for the same URL across proxy vantage points."""
        from cache_analyzer.fetcher import FetchError, fetch_url, options_from_config
        from cache_analyzer.utils.validators import ValidationError, validate_url

        get_logger("DEBUG" if verbose else "INFO")
        config, _, _ = build_configs(timeout=timeout, user_agent=user_agent, insecure=insecure, scope=scope, scope_mode=scope_mode, verbose=verbose)
        try:
            target = validate_url(url)
        except ValidationError as exc:
            die(str(exc), code=2)
        typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)

        from cache_analyzer.scope import RequestBudget, Scope

        active_scope = Scope.from_config(config)
        budget = RequestBudget(config.max_requests)
        rows = []
        for entry in proxy_list:
            name, _, proxy = entry.partition("=")
            name, proxy = name.strip() or proxy, proxy.strip()
            options = options_from_config(config, scope=active_scope, budget=budget, proxy=proxy or None, vantage=name)
            try:
                response = fetch_url(target, options)
            except (FetchError, ValidationError) as exc:
                warn(f"{name}: {exc}")
                continue
            rows.append(
                {
                    "vantage": name,
                    "status": response.status_code,
                    "cache-control": response.get_header("cache-control") or "-",
                    "age": response.get_header("age") or "-",
                    "vary": response.get_header("vary") or "-",
                    "cache-status": response.get_header("cache-status") or response.get_header("x-cache") or "-",
                    "server": response.server or "-",
                }
            )
        if not rows:
            die("no vantage point returned a response.")
        headers = list(rows[0].keys())
        widths = {key: max(len(key), *(len(str(row[key])) for row in rows)) for key in headers}
        typer.echo("  ".join(key.ljust(widths[key]) for key in headers))
        typer.echo("  ".join("-" * widths[key] for key in headers))
        for row in rows:
            typer.echo("  ".join(str(row[key]).ljust(widths[key]) for key in headers))
        distinct = {tuple(row[key] for key in headers[1:]) for row in rows}
        if len(distinct) > 1:
            warn("Cache behaviour differs across vantage points.")
            raise typer.Exit(code=3)
        note(f"All {len(rows)} vantage points agree.")
