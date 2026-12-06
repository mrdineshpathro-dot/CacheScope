"""
Command-line interface for Cache-Control Analyzer, built with Typer.

Core commands:
    analyze    Analyze one target (URL, raw response, headers, JSON, HAR, Burp, ZAP, cURL).
    batch      Analyze many authorized URLs concurrently (async or threaded engine).
    discover   Turn one URL into a scoped URL list (sitemap, robots, crawler, wordlist).
    parse      Parse a raw Cache-Control header value.
    simulate   Explain what each cache tier will do with a policy.
    rules      List the rule catalog (table, JSON or Markdown).
    explain    Show the rationale, references and remediation for one rule.
    report     Convert, merge or summarize saved JSON reports.
    serve      Run the REST API server.
    gui        Run the local web GUI.
    version    Show version and branding/support information.

Workflow commands (see ``cli_extra``): diff, fix, verify, watch, history,
baseline, import, policy, config, doctor, selftest, plugins, bundle,
issues, audit, vantage.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional

import typer

from cache_analyzer import (
    AUTHORIZED_USE_NOTICE,
    BANNER,
    FOOTER_TEXT,
    __support_url__,
    __title__,
    __version__,
    __youtube_url__,
)
from cache_analyzer.batch import BatchOutcome, ProbeOptions, run_batch
from cache_analyzer.cli_common import (
    AuditLogOpt,
    AuditOpt,
    AuthDiffOpt,
    AuthProfileOpt,
    BearerEnvOpt,
    ConditionalOpt,
    ConfigOpt,
    CookieJarOpt,
    CookieOpt,
    CustomRulesOpt,
    DisableRuleOpt,
    EngineOpt,
    FailOnOpt,
    FollowOpt,
    FormatOpt,
    HeaderOpt,
    HeadProbeOpt,
    HistoryDbOpt,
    HistoryOpt,
    InsecureOpt,
    LabelOpt,
    MaxBodyOpt,
    MaxFindingsOpt,
    MaxRedirectsOpt,
    MaxRequestsOpt,
    MethodOpt,
    NoBodyOpt,
    NoEvidenceOpt,
    OutputOpt,
    PolicyOpt,
    ProfileOpt,
    ProxyOpt,
    RateLimitOpt,
    RecheckOpt,
    RecordDirOpt,
    RedactOpt,
    RetriesOpt,
    SafeShareOpt,
    ScopeFileOpt,
    ScopeModeOpt,
    ScopeOpt,
    SensitivityOpt,
    SeverityOverrideOpt,
    SuppressionsOpt,
    TimeoutOpt,
    UserAgentOpt,
    VerboseOpt,
    WhyOpt,
    WorkersOpt,
    analyze_offline,
    build_configs,
    die,
    emit,
    exit_code,
    note,
    persist_side_effects,
    probe_options,
    read_url_list,
    record_responses,
    validate_urls,
    warn,
    write_output,
)
from cache_analyzer.logger import get_logger
from cache_analyzer.models import Report
from cache_analyzer.parser import (
    parse_cache_control,
    parse_headers_file,
    parse_json_response_file,
    parse_raw_response_file,
)
from cache_analyzer.reporter import SUPPORTED_FORMATS, render_summary
from cache_analyzer.rules import all_rules, get_rule
from cache_analyzer.utils.validators import ValidationError, is_private_host, validate_file_path, validate_url

app = typer.Typer(
    name="cache-analyzer",
    help=f"{__title__} -- passive HTTP caching security analysis. {AUTHORIZED_USE_NOTICE}",
    add_completion=False,
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        _print_version()
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """Cache-Control Analyzer -- passive HTTP caching security analysis."""


def _print_version() -> None:
    typer.echo(BANNER)
    typer.echo(f"{__title__} v{__version__}")
    typer.echo(AUTHORIZED_USE_NOTICE)
    typer.echo("")
    typer.echo(FOOTER_TEXT)
    typer.echo(f"YouTube URL: {__youtube_url__}")
    typer.echo(f"Support URL: {__support_url__}")


def _warn_if_private(url: str) -> None:
    if is_private_host(url):
        warn(
            f"Warning: '{url}' resolves to a private/loopback-looking host. "
            "Ensure you are authorized to test this target."
        )


def _progress(current: int, total: int, url: str, error: Optional[str]) -> None:
    suffix = f" -- {error}" if error else ""
    typer.secho(f"[{current}/{total}] {url}{suffix}", err=True)


def _run_live(
    urls: List[str],
    config,
    analyzer,
    jar,
    probes: ProbeOptions,
    record_dir: Optional[str],
    show_progress: bool,
) -> BatchOutcome:
    for url in urls:
        _warn_if_private(url)
    return run_batch(
        urls,
        config,
        analyzer,
        probes=probes,
        progress=_progress if show_progress else None,
        cookie_jar=jar,
    )


def _finish_live(
    outcome: BatchOutcome,
    fmt: str,
    output: Optional[str],
    *,
    redact: bool,
    no_evidence: bool,
    safe_share: bool,
    why: bool,
    fail_on: Optional[str],
    max_findings: Optional[int],
    legacy_high: bool,
    config,
    analyzer,
    jar,
    record_dir: Optional[str],
    history: bool,
    history_db: Optional[str],
    label: Optional[str],
    audit: bool,
    audit_log: Optional[str],
    action: str,
) -> None:
    for url, error in outcome.errors:
        warn(f"Warning: failed to analyze {url}: {error}")
    if not outcome.results and outcome.errors:
        die("no target could be analyzed (see the warnings above).")
    report = Report(results=outcome.results)
    emit(report, fmt, output, redact=redact, no_evidence=no_evidence, safe_share=safe_share, why=why)
    record_responses([result.response for result in outcome.results], record_dir)
    persist_side_effects(
        report,
        history=history,
        history_db=history_db,
        label=label,
        audit=audit,
        audit_log=audit_log,
        config=config,
        targets=[result.target for result in outcome.results],
        jar=jar,
        action=action,
    )
    if outcome.interrupted:
        warn("Interrupted by user -- reporting partial results.")
        raise typer.Exit(code=130)
    raise typer.Exit(code=exit_code(report, fail_on, max_findings, legacy_high=legacy_high))


# ---------------------------------------------------------------------------
# analyze
# ---------------------------------------------------------------------------

@app.command()
def analyze(
    url: Optional[str] = typer.Argument(None, help="Target URL to analyze (requires authorization)."),
    response: Optional[str] = typer.Option(None, "--response", help="Path to a raw saved HTTP response file."),
    headers: Optional[str] = typer.Option(None, "--headers", help="Path to a plain-text headers file."),
    json_input: Optional[str] = typer.Option(None, "--json", help="Path to a JSON response description or recorded fixture."),
    har: Optional[str] = typer.Option(None, "--har", help="Path to a HAR file (browser DevTools export)."),
    burp: Optional[str] = typer.Option(None, "--burp", help="Path to a Burp Suite XML item export."),
    zap: Optional[str] = typer.Option(None, "--zap", help="Path to an OWASP ZAP JSON message export."),
    responses_dir: Optional[str] = typer.Option(None, "--responses-dir", help="Directory of recorded/raw responses."),
    curl: Optional[str] = typer.Option(None, "--curl", help="A 'curl' command line to replay (GET/HEAD only)."),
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
    auth_profile: AuthProfileOpt = None,
    bearer_env: BearerEnvOpt = None,
    proxy: ProxyOpt = None,
    scope: ScopeOpt = None,
    scope_file: ScopeFileOpt = None,
    scope_mode: ScopeModeOpt = None,
    max_requests: MaxRequestsOpt = None,
    retries: RetriesOpt = None,
    disable_rule: DisableRuleOpt = None,
    severity_override: SeverityOverrideOpt = None,
    policy: PolicyOpt = None,
    custom_rules: CustomRulesOpt = None,
    suppressions: SuppressionsOpt = None,
    sensitivity_profile: SensitivityOpt = None,
    auth_diff: AuthDiffOpt = False,
    probe_conditional: ConditionalOpt = False,
    probe_head: HeadProbeOpt = False,
    recheck_after: RecheckOpt = None,
    fmt: FormatOpt = "terminal",
    output: OutputOpt = None,
    redact: RedactOpt = False,
    no_evidence: NoEvidenceOpt = False,
    safe_share: SafeShareOpt = False,
    why: WhyOpt = False,
    record_dir: RecordDirOpt = None,
    history: HistoryOpt = False,
    history_db: HistoryDbOpt = None,
    label: LabelOpt = None,
    audit: AuditOpt = False,
    audit_log: AuditLogOpt = None,
    fail_on: FailOnOpt = None,
    max_findings: MaxFindingsOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Analyze a single target: URL, raw response, headers, JSON, HAR, Burp, ZAP, directory, or cURL."""
    get_logger("DEBUG" if verbose else "INFO")
    offline_modes = (response, headers, json_input, har, burp, zap, responses_dir)
    modes_provided = sum(bool(x) for x in (url, curl, *offline_modes))
    if modes_provided == 0:
        die("provide a URL or one of --response/--headers/--json/--har/--burp/--zap/--responses-dir/--curl.", code=2)
    if modes_provided > 1:
        die("provide only one input mode at a time.", code=2)

    typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
    config, analyzer, jar = build_configs(
        config_file=config_file, profile=profile, timeout=timeout, user_agent=user_agent,
        follow_redirects=follow_redirects, max_redirects=max_redirects, insecure=insecure, verbose=verbose,
        no_body=no_body, max_body_bytes=max_body_bytes, method=method, headers=header, cookies=cookie,
        cookie_jar=cookie_jar, auth_profile=auth_profile, bearer_env=bearer_env, proxy=proxy,
        scope=scope, scope_file=scope_file, scope_mode=scope_mode, max_requests=max_requests, retries=retries,
        disable_rule=disable_rule, severity_override=severity_override, policy=policy, custom_rules=custom_rules,
        suppressions=suppressions, sensitivity_profile=sensitivity_profile,
    )

    if url or curl:
        target = url
        if curl:
            from cache_analyzer.inputs import InputError, parse_curl

            try:
                spec = parse_curl(curl)
            except InputError as exc:
                die(str(exc), code=2)
            target = spec.url
            config.request_headers.update(spec.headers)
            config.cookies.update(spec.cookies)
            config.method = spec.method
            config.follow_redirects = spec.follow_redirects
        try:
            target = validate_url(target or "")
        except ValidationError as exc:
            die(str(exc), code=2)
        probes = probe_options(config, auth_diff, probe_conditional, probe_head, recheck_after)
        outcome = _run_live([target], config, analyzer, jar, probes, record_dir, show_progress=False)
        _finish_live(
            outcome, fmt, output, redact=redact, no_evidence=no_evidence, safe_share=safe_share, why=why,
            fail_on=fail_on, max_findings=max_findings, legacy_high=True, config=config, analyzer=analyzer,
            jar=jar, record_dir=record_dir, history=history, history_db=history_db, label=label,
            audit=audit, audit_log=audit_log, action="analyze",
        )

    # --- offline inputs ---
    try:
        if response:
            responses, mode = [parse_raw_response_file(response)], "raw_response"
        elif headers:
            responses, mode = [parse_headers_file(headers)], "headers_file"
        elif json_input:
            responses, mode = [parse_json_response_file(json_input)], "json"
        elif har:
            from cache_analyzer.inputs import har_entries

            responses, mode = har_entries(har), "har"
        elif burp:
            from cache_analyzer.inputs import burp_items

            responses, mode = burp_items(burp), "burp"
        elif zap:
            from cache_analyzer.inputs import zap_messages

            responses, mode = zap_messages(zap), "zap"
        else:
            from cache_analyzer.inputs import load_responses_from_directory

            responses, mode = load_responses_from_directory(responses_dir or ""), "directory"
    except (ValidationError, ValueError, OSError) as exc:
        die(str(exc))

    if not responses:
        die("no responses found in the input.", code=2)

    results = analyze_offline(responses, config, analyzer, mode)
    report = Report(results=results)
    emit(report, fmt, output, redact=redact, no_evidence=no_evidence, safe_share=safe_share, why=why)
    record_responses(responses, record_dir)
    persist_side_effects(
        report, history=history, history_db=history_db, label=label, audit=audit, audit_log=audit_log,
        config=config, jar=jar, action=f"analyze:{mode}",
    )
    raise typer.Exit(code=exit_code(report, fail_on, max_findings, legacy_high=True))


# ---------------------------------------------------------------------------
# batch
# ---------------------------------------------------------------------------

@app.command()
def batch(
    urls_file: str = typer.Argument(..., help="Text file with one authorized URL per line, or '-' for stdin."),
    changed_from: Optional[str] = typer.Option(None, "--changed-from", help="Previous URL list; scan only URLs that are new in the current list."),
    openapi: Optional[str] = typer.Option(None, "--openapi", help="Derive URLs from an OpenAPI/Swagger document instead of the file."),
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
    auth_profile: AuthProfileOpt = None,
    bearer_env: BearerEnvOpt = None,
    proxy: ProxyOpt = None,
    scope: ScopeOpt = None,
    scope_file: ScopeFileOpt = None,
    scope_mode: ScopeModeOpt = None,
    max_requests: MaxRequestsOpt = None,
    workers: WorkersOpt = None,
    rate_limit: RateLimitOpt = None,
    retries: RetriesOpt = None,
    engine: EngineOpt = None,
    disable_rule: DisableRuleOpt = None,
    severity_override: SeverityOverrideOpt = None,
    policy: PolicyOpt = None,
    custom_rules: CustomRulesOpt = None,
    suppressions: SuppressionsOpt = None,
    sensitivity_profile: SensitivityOpt = None,
    auth_diff: AuthDiffOpt = False,
    probe_conditional: ConditionalOpt = False,
    probe_head: HeadProbeOpt = False,
    recheck_after: RecheckOpt = None,
    fmt: FormatOpt = "terminal",
    output: OutputOpt = None,
    redact: RedactOpt = False,
    no_evidence: NoEvidenceOpt = False,
    safe_share: SafeShareOpt = False,
    why: WhyOpt = False,
    record_dir: RecordDirOpt = None,
    history: HistoryOpt = False,
    history_db: HistoryDbOpt = None,
    label: LabelOpt = None,
    audit: AuditOpt = False,
    audit_log: AuditLogOpt = None,
    fail_on: FailOnOpt = None,
    max_findings: MaxFindingsOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Analyze multiple authorized URLs concurrently."""
    get_logger("DEBUG" if verbose else "INFO")
    config, analyzer, jar = build_configs(
        config_file=config_file, profile=profile, timeout=timeout, user_agent=user_agent,
        follow_redirects=follow_redirects, max_redirects=max_redirects, insecure=insecure, verbose=verbose,
        no_body=no_body, max_body_bytes=max_body_bytes, method=method, headers=header, cookies=cookie,
        cookie_jar=cookie_jar, auth_profile=auth_profile, bearer_env=bearer_env, proxy=proxy,
        scope=scope, scope_file=scope_file, scope_mode=scope_mode, max_requests=max_requests,
        workers=workers, rate_limit=rate_limit, retries=retries, engine=engine,
        disable_rule=disable_rule, severity_override=severity_override, policy=policy, custom_rules=custom_rules,
        suppressions=suppressions, sensitivity_profile=sensitivity_profile,
    )

    if openapi:
        from cache_analyzer.inputs import openapi_endpoints

        try:
            urls = [endpoint.url for endpoint in openapi_endpoints(openapi)]
        except (ValidationError, ValueError) as exc:
            die(str(exc))
        if not urls:
            die("no GET/HEAD endpoints found in the OpenAPI document.")
    else:
        urls = read_url_list(urls_file)
    urls = validate_urls(urls)

    if changed_from:
        previous = set(read_url_list(changed_from))
        urls = [url for url in urls if url not in previous]
        if not urls:
            note("No changed endpoints: nothing to scan.")
            raise typer.Exit(code=0)

    typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
    probes = probe_options(config, auth_diff, probe_conditional, probe_head, recheck_after)
    outcome = _run_live(urls, config, analyzer, jar, probes, record_dir, show_progress=True)
    _finish_live(
        outcome, fmt, output, redact=redact, no_evidence=no_evidence, safe_share=safe_share, why=why,
        fail_on=fail_on, max_findings=max_findings, legacy_high=False, config=config, analyzer=analyzer,
        jar=jar, record_dir=record_dir, history=history, history_db=history_db, label=label,
        audit=audit, audit_log=audit_log, action="batch",
    )


# ---------------------------------------------------------------------------
# discover
# ---------------------------------------------------------------------------

@app.command()
def discover(
    url: str = typer.Argument(..., help="Base URL to discover from (requires authorization)."),
    sitemap: bool = typer.Option(False, "--sitemap", help="Read /sitemap.xml (and one level of sitemap indexes)."),
    robots: bool = typer.Option(False, "--robots", help="Read robots.txt sitemaps and Disallow paths."),
    crawl: bool = typer.Option(False, "--crawl", help="Breadth-first same-origin crawl."),
    wordlist: bool = typer.Option(False, "--wordlist", help="Probe the built-in sensitive-endpoint wordlist."),
    max_pages: int = typer.Option(50, "--max-pages", help="Maximum URLs to return."),
    max_depth: int = typer.Option(2, "--max-depth", help="Maximum crawl depth."),
    include: Optional[str] = typer.Option(None, "--include", help="Only keep URLs matching this regex."),
    exclude: Optional[str] = typer.Option(None, "--exclude", help="Drop URLs matching this regex."),
    analyze_now: bool = typer.Option(False, "--analyze", help="Analyze every discovered URL immediately."),
    out: Optional[str] = typer.Option(None, "--out", help="Write the discovered URL list to this file."),
    config_file: ConfigOpt = None,
    profile: ProfileOpt = None,
    timeout: TimeoutOpt = None,
    user_agent: UserAgentOpt = None,
    follow_redirects: FollowOpt = None,
    max_redirects: MaxRedirectsOpt = None,
    insecure: InsecureOpt = None,
    max_body_bytes: MaxBodyOpt = None,
    header: HeaderOpt = None,
    cookie: CookieOpt = None,
    auth_profile: AuthProfileOpt = None,
    bearer_env: BearerEnvOpt = None,
    proxy: ProxyOpt = None,
    scope: ScopeOpt = None,
    scope_file: ScopeFileOpt = None,
    scope_mode: ScopeModeOpt = None,
    max_requests: MaxRequestsOpt = None,
    rate_limit: RateLimitOpt = None,
    retries: RetriesOpt = None,
    workers: WorkersOpt = None,
    engine: EngineOpt = None,
    fmt: FormatOpt = "terminal",
    output: OutputOpt = None,
    fail_on: FailOnOpt = None,
    max_findings: MaxFindingsOpt = None,
    verbose: VerboseOpt = False,
) -> None:
    """Discover URLs from a base URL (sitemap, robots.txt, crawler, wordlist)."""
    get_logger("DEBUG" if verbose else "INFO")
    if not any((sitemap, robots, crawl, wordlist)):
        die("choose at least one of --sitemap/--robots/--crawl/--wordlist.", code=2)
    try:
        base = validate_url(url)
    except ValidationError as exc:
        die(str(exc), code=2)

    config, analyzer, jar = build_configs(
        config_file=config_file, profile=profile, timeout=timeout, user_agent=user_agent,
        follow_redirects=follow_redirects, max_redirects=max_redirects, insecure=insecure, verbose=verbose,
        max_body_bytes=max_body_bytes, headers=header, cookies=cookie, auth_profile=auth_profile,
        bearer_env=bearer_env, proxy=proxy, scope=scope, scope_file=scope_file, scope_mode=scope_mode,
        max_requests=max_requests, rate_limit=rate_limit, retries=retries, workers=workers, engine=engine,
    )
    typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)

    from cache_analyzer import discovery
    from cache_analyzer.scope import RequestBudget, Scope

    active_scope = Scope.from_config(config)
    budget = RequestBudget(config.max_requests)
    discovered: List[str] = []

    if sitemap:
        discovered.extend(discovery.discover_from_sitemap(base, config, scope=active_scope, budget=budget, max_urls=max_pages))
    if robots:
        try:
            response = discovery._fetch_text(base.rstrip("/") + "/robots.txt", config, active_scope, budget)
            parsed = discovery.parse_robots(response.body or "", base)
            for sitemap_url in parsed["sitemaps"]:
                discovered.extend(discovery.discover_from_sitemap(sitemap_url.rsplit("/", 1)[0] or base, config, scope=active_scope, budget=budget, max_urls=max_pages))
            discovered.extend(base.rstrip("/") + path for path in parsed["disallow"])
        except Exception as exc:  # noqa: BLE001
            warn(f"robots.txt discovery failed: {exc}")
    if crawl:
        discovered.extend(
            discovery.crawl(
                base, config, max_pages=max_pages, max_depth=max_depth, include=include, exclude=exclude,
                scope=active_scope, budget=budget,
                progress=lambda count, found: typer.secho(f"[crawl {count}] {found}", err=True),
            )
        )
    if wordlist:
        discovered.extend(discovery.wordlist_urls(base))

    import re

    seen = set()
    urls = []
    for candidate in discovered:
        if candidate in seen or not candidate.startswith(("http://", "https://")):
            continue
        if include and not re.search(include, candidate, re.I):
            continue
        if exclude and re.search(exclude, candidate, re.I):
            continue
        seen.add(candidate)
        urls.append(candidate)
        if len(urls) >= max_pages:
            break

    if not urls:
        die("no URLs discovered.", code=1)

    if out:
        Path(out).write_text("\n".join(urls) + "\n", encoding="utf-8")
        note(f"Wrote {len(urls)} URL(s) to {out}")
    if not analyze_now:
        for candidate in urls:
            typer.echo(candidate)
        raise typer.Exit(code=0)

    urls = validate_urls(urls)
    outcome = _run_live(urls, config, analyzer, jar, ProbeOptions(), None, show_progress=True)
    _finish_live(
        outcome, fmt, output, redact=False, no_evidence=False, safe_share=False, why=False,
        fail_on=fail_on, max_findings=max_findings, legacy_high=False, config=config, analyzer=analyzer,
        jar=jar, record_dir=None, history=False, history_db=None, label=None, audit=False, audit_log=None,
        action="discover",
    )


# ---------------------------------------------------------------------------
# parse / simulate / rules / explain
# ---------------------------------------------------------------------------

@app.command()
def parse(
    value: str = typer.Argument(..., help="Raw Cache-Control header value to parse, e.g. 'public, max-age=600'."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Parse and display the directives within a Cache-Control header value."""
    directives = parse_cache_control(value)
    if as_json:
        typer.echo(json.dumps(directives, indent=2))
        return
    if not directives:
        typer.echo("No directives parsed.")
        raise typer.Exit(code=0)
    typer.echo(f"Parsed {len(directives)} directive(s):\n")
    for name, param in directives.items():
        typer.echo(f"  {name}" if param is None else f"  {name} = {param}")


@app.command()
def simulate(
    cache_control: Optional[str] = typer.Argument(None, help="Cache-Control value, e.g. 'public, max-age=600'."),
    status: int = typer.Option(200, "--status", help="Response status code."),
    expires: Optional[str] = typer.Option(None, "--expires", help="Expires header value."),
    last_modified: Optional[str] = typer.Option(None, "--last-modified", help="Last-Modified header value."),
    date: Optional[str] = typer.Option(None, "--date", help="Date header value."),
    age: Optional[int] = typer.Option(None, "--age", help="Age header value in seconds."),
    authenticated: bool = typer.Option(False, "--authenticated", help="The request carried Authorization."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Simulate how a browser, a shared proxy and a CDN will treat a policy."""
    from cache_analyzer.simulator import render_simulation
    from cache_analyzer.simulator import simulate as run_simulation

    result = run_simulation(
        cache_control, status=status, expires=expires, last_modified=last_modified, date=date,
        age=age, authenticated=authenticated,
    )
    if as_json:
        payload = {
            "cache_control": result.cache_control,
            "directives": result.directives,
            "freshness_lifetime": result.freshness_lifetime,
            "lifetime_source": result.lifetime_source,
            "tiers": [
                {
                    "tier": tier.tier,
                    "stores": tier.stores,
                    "lifetime": tier.lifetime,
                    "lifetime_source": tier.lifetime_source,
                    "revalidates": tier.revalidates,
                    "may_serve_stale": tier.may_serve_stale,
                    "notes": tier.notes,
                }
                for tier in result.tiers
            ],
            "notes": result.notes,
            "warnings": result.warnings,
        }
        typer.echo(json.dumps(payload, indent=2))
        return
    typer.echo(render_simulation(result))


def _rule_dict(rule) -> dict:
    return {
        "rule_id": rule.rule_id,
        "title": rule.title,
        "category": rule.category,
        "severity": rule.default_severity,
        "confidence": rule.default_confidence,
        "description": rule.description,
        "why_it_matters": rule.why_it_matters,
        "recommendation": rule.recommendation,
        "affected_headers": list(rule.affected_headers),
        "cwe": list(rule.cwe),
        "references": list(rule.references),
        "tags": list(rule.tags),
        "suggested_header": rule.suggested_header,
        "probe": rule.probe,
        "since": rule.since,
        "deprecated": rule.deprecated,
        "replacement": rule.replacement,
    }


@app.command()
def rules(
    category: Optional[str] = typer.Option(None, "--category", help="Filter by category."),
    severity: Optional[str] = typer.Option(None, "--severity", help="Filter by default severity."),
    as_json: bool = typer.Option(False, "--json", help="Emit the machine-readable catalog."),
    markdown: bool = typer.Option(False, "--markdown", help="Emit a Markdown table."),
) -> None:
    """List all rules known to the engine, with default severity and title."""
    catalog = [
        rule
        for rule in all_rules()
        if (not category or rule.category == category.lower())
        and (not severity or rule.default_severity == severity.upper())
    ]
    if as_json:
        typer.echo(json.dumps({"count": len(catalog), "rules": [_rule_dict(rule) for rule in catalog]}, indent=2))
        return
    if markdown:
        lines = ["| Rule ID | Severity | Category | Title | CWE |", "|---|---|---|---|---|"]
        for rule in catalog:
            lines.append(f"| {rule.rule_id} | {rule.default_severity} | {rule.category} | {rule.title} | {', '.join(rule.cwe)} |")
        typer.echo("\n".join(lines))
        return
    typer.echo(f"{'Rule ID':<10} {'Severity':<14} {'Category':<18} Title")
    typer.echo("-" * 100)
    for rule in catalog:
        typer.echo(f"{rule.rule_id:<10} {rule.default_severity:<14} {rule.category:<18} {rule.title}")
    typer.echo(f"\n{len(catalog)} rule(s).")


@app.command()
def explain(
    rule_id: str = typer.Argument(..., help="Rule ID, e.g. CCA-001."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Explain one rule: rationale, references, remediation and suggested header."""
    rule = get_rule(rule_id.upper())
    if rule is None:
        die(f"unknown rule '{rule_id}'. Run 'rules' to list the catalog.", code=2)
    if as_json:
        typer.echo(json.dumps(_rule_dict(rule), indent=2))
        return
    typer.echo(f"{rule.rule_id} -- {rule.title}")
    typer.echo(f"Category   : {rule.category}")
    typer.echo(f"Severity   : {rule.default_severity} (confidence {rule.default_confidence})")
    if rule.probe:
        typer.echo(f"Probe      : requires the '{rule.probe}' probe")
    if rule.deprecated:
        typer.echo(f"Deprecated : yes{(' -> use ' + rule.replacement) if rule.replacement else ''}")
    typer.echo("")
    typer.echo(rule.description)
    if rule.why_it_matters:
        typer.echo("")
        typer.echo(f"Why it matters:\n  {rule.why_it_matters}")
    if rule.affected_headers:
        typer.echo(f"\nAffected headers: {', '.join(rule.affected_headers)}")
    if rule.suggested_header:
        typer.echo(f"Suggested header: {rule.suggested_header}")
    if rule.recommendation:
        typer.echo(f"\nRecommendation:\n  {rule.recommendation}")
    if rule.cwe:
        typer.echo(f"\nCWE: {', '.join(rule.cwe)}")
    if rule.references:
        typer.echo("References:")
        for reference in rule.references:
            typer.echo(f"  - {reference}")


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

@app.command()
def report(
    inputs: List[str] = typer.Argument(..., help="One or more JSON reports previously produced by analyze/batch."),
    fmt: str = typer.Option("html", "--format", "-f", help=f"Target output format: {', '.join(SUPPORTED_FORMATS)}."),
    output: OutputOpt = None,
    merge: bool = typer.Option(False, "--merge", help="Merge all inputs into one report (default when several inputs are given)."),
    summary: bool = typer.Option(False, "--summary", help="Print a compact JSON summary instead of a full report."),
    redact: RedactOpt = False,
    no_evidence: NoEvidenceOpt = False,
    safe_share: SafeShareOpt = False,
) -> None:
    """Convert, merge or summarize previously saved JSON analysis reports."""
    results = []
    for path in inputs:
        try:
            validate_file_path(path)
            report_obj = Report.model_validate_json(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            die(f"reading report {path}: {exc}")
        results.extend(report_obj.results)
    merged = Report(results=results)

    if summary:
        write_output(json.dumps(render_summary(merged), indent=2), output)
        return
    emit(merged, fmt, output, redact=redact, no_evidence=no_evidence, safe_share=safe_share)


# ---------------------------------------------------------------------------
# servers
# ---------------------------------------------------------------------------

@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", "--host", help="Host/interface to bind the API server to."),
    port: int = typer.Option(8788, "--port", help="Port to serve the API on."),
    api_key: Optional[str] = typer.Option(None, "--api-key", help="API key (required when not bound to loopback)."),
    api_key_env: Optional[str] = typer.Option(None, "--api-key-env", help="Environment variable holding the API key."),
    rate_limit: int = typer.Option(60, "--rate-limit", help="Requests per minute per client."),
    scope: ScopeOpt = None,
    history: bool = typer.Option(False, "--history", help="Store API scans in the history database."),
    history_db: HistoryDbOpt = None,
    debug: bool = typer.Option(False, "--debug", help="Enable Flask debug mode (development only)."),
) -> None:
    """Run the REST API server (requires 'pip install flask')."""
    try:
        from cache_analyzer.api import create_app
    except ImportError as exc:
        die(str(exc))
    key = api_key or (os.environ.get(api_key_env) if api_key_env else None)
    if host not in {"127.0.0.1", "localhost", "::1"} and not key:
        die("an API key is required when binding to a non-loopback host (--api-key or --api-key-env).", code=2)
    config, analyzer, _ = build_configs(scope=scope)
    store = None
    if history:
        from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

        store = ScanStore(history_db or DEFAULT_DB_PATH)
    typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
    typer.echo(f"Starting Cache-Control Analyzer API on http://{host}:{port}{'' if key else ' (loopback only, no API key)'}")
    create_app(config, analyzer, api_key=key, rate_limit_per_minute=rate_limit, history=store, bind_host=host).run(
        host=host, port=port, debug=debug
    )


@app.command()
def gui(
    host: str = typer.Option("127.0.0.1", "--host", help="Host/interface to bind the GUI server to."),
    port: int = typer.Option(8787, "--port", help="Port to serve the GUI on."),
    api_key: Optional[str] = typer.Option(None, "--api-key", help="API key (required when not bound to loopback)."),
    api_key_env: Optional[str] = typer.Option(None, "--api-key-env", help="Environment variable holding the API key."),
    scope: ScopeOpt = None,
    history: bool = typer.Option(True, "--history/--no-history", help="Enable the scan-history database."),
    history_db: HistoryDbOpt = None,
) -> None:
    """Launch the optional local web-based GUI (requires 'pip install flask')."""
    try:
        from cache_analyzer.webgui import main as run_gui
    except ImportError as exc:
        die(str(exc))
    key = api_key or (os.environ.get(api_key_env) if api_key_env else None)
    if host not in {"127.0.0.1", "localhost", "::1"} and not key:
        die("an API key is required when binding to a non-loopback host (--api-key or --api-key-env).", code=2)
    config, analyzer, _ = build_configs(scope=scope)
    typer.secho(AUTHORIZED_USE_NOTICE, fg=typer.colors.YELLOW, err=True)
    typer.echo(f"Starting Cache-Control Analyzer GUI on http://{host}:{port}")
    run_gui(host=host, port=port, api_key=key, config=config, analyzer_config=analyzer, history=history, history_db=history_db)


@app.command()
def version() -> None:
    """Show version, authorized-use notice, and creator/support information."""
    _print_version()


# ---------------------------------------------------------------------------
# Workflow commands (kept in cli_extra to keep this module readable)
# ---------------------------------------------------------------------------

from cache_analyzer import cli_extra  # noqa: E402

cli_extra.register(app)


if __name__ == "__main__":
    app()
