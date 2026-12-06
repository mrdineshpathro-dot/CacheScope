"""
Shared CLI plumbing: option aliases, configuration building, output and
exit-code policy.

Kept separate from the command definitions so every command gets the
same precedence rules (CLI > profile > config file > env > defaults)
and the same safety clamps.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Dict, List, Optional, Tuple

import typer

from cache_analyzer.analyzer import analyze_response
from cache_analyzer.auth import AuthProfile
from cache_analyzer.batch import ProbeOptions
from cache_analyzer.config import (
    AnalyzerConfig,
    AppConfig,
    analyzer_config_from_file,
    apply_config_file,
    load_config_file,
)
from cache_analyzer.fetcher import CookieJar
from cache_analyzer.models import AnalysisResult, HttpResponse, Report, ScanMetadata, Severity
from cache_analyzer.policy import CustomRuleSet, PolicySet, SuppressionSet
from cache_analyzer.reporter import SUPPORTED_FORMATS, redact_report, render_report, render_terminal
from cache_analyzer.scoring import SensitivityProfile
from cache_analyzer.utils.data import DataError
from cache_analyzer.utils.validators import (
    ValidationError,
    parse_cookie_arg,
    parse_header_arg,
    safe_output_path,
    validate_file_path,
    validate_proxy_url,
)

# ---------------------------------------------------------------------------
# Option aliases (Annotated) -- shared by every network command
# ---------------------------------------------------------------------------

ConfigOpt = Annotated[Optional[str], typer.Option("--config", help="Path to cca.toml (default: search upwards).")]
ProfileOpt = Annotated[Optional[str], typer.Option("--profile", help="Named profile from the config file.")]
TimeoutOpt = Annotated[Optional[float], typer.Option("--timeout", help="Request timeout in seconds (max 120).")]
UserAgentOpt = Annotated[Optional[str], typer.Option("--user-agent", help="User-Agent header to send.")]
FollowOpt = Annotated[Optional[bool], typer.Option("--follow-redirects/--no-follow-redirects", help="Follow HTTP redirects.")]
MaxRedirectsOpt = Annotated[Optional[int], typer.Option("--max-redirects", help="Maximum redirects to follow (max 20).")]
InsecureOpt = Annotated[Optional[bool], typer.Option("--insecure/--verify-tls", help="Disable TLS verification (lab/testing only).")]
NoBodyOpt = Annotated[Optional[bool], typer.Option("--no-body/--body", help="Skip downloading and analyzing the response body.")]
MaxBodyOpt = Annotated[Optional[int], typer.Option("--max-body-bytes", help="Maximum body bytes to read (max 10 MB).")]
MethodOpt = Annotated[Optional[str], typer.Option("--method", help="HTTP method: GET or HEAD.")]
HeaderOpt = Annotated[Optional[List[str]], typer.Option("--header", "-H", help="Extra request header 'Name: value' (repeatable).")]
CookieOpt = Annotated[Optional[List[str]], typer.Option("--cookie", help="Request cookie 'name=value' (repeatable).")]
CookieJarOpt = Annotated[Optional[str], typer.Option("--cookie-jar", help="JSON cookie jar file; updated after the scan.")]
AuthProfileOpt = Annotated[Optional[str], typer.Option("--auth-profile", help="Auth profile (YAML/TOML/JSON) with ${ENV_VAR} secrets.")]
BearerEnvOpt = Annotated[Optional[str], typer.Option("--bearer-env", help="Environment variable holding a bearer token.")]
ProxyOpt = Annotated[Optional[str], typer.Option("--proxy", help="Proxy URL (http/https/socks5).")]
ScopeOpt = Annotated[Optional[List[str]], typer.Option("--scope", help="Allowed host pattern, e.g. 'example.com' or '*.example.com' (repeatable).")]
ScopeFileOpt = Annotated[Optional[str], typer.Option("--scope-file", help="File with one allowed host pattern per line.")]
ScopeModeOpt = Annotated[Optional[str], typer.Option("--scope-mode", help="warn | strict | allowlist.")]
MaxRequestsOpt = Annotated[Optional[int], typer.Option("--max-requests", help="Global request budget for this run (0 = unlimited).")]
WorkersOpt = Annotated[Optional[int], typer.Option("--workers", "-w", help="Concurrent workers (max 32).")]
RateLimitOpt = Annotated[Optional[float], typer.Option("--rate-limit", help="Maximum requests per second across all workers (max 50).")]
RetriesOpt = Annotated[Optional[int], typer.Option("--retries", help="Retries for transient network errors (max 5).")]
EngineOpt = Annotated[Optional[str], typer.Option("--engine", help="async | sync.")]

DisableRuleOpt = Annotated[Optional[List[str]], typer.Option("--disable-rule", help="Disable a rule ID or glob (repeatable).")]
SeverityOverrideOpt = Annotated[Optional[List[str]], typer.Option("--severity-override", help="Override severity, e.g. CCA-070=LOW (repeatable).")]
PolicyOpt = Annotated[Optional[str], typer.Option("--policy", help="Policy-as-code file (YAML/TOML/JSON).")]
CustomRulesOpt = Annotated[Optional[str], typer.Option("--custom-rules", help="Declarative custom rules file.")]
SuppressionsOpt = Annotated[Optional[str], typer.Option("--suppressions", help="Waiver/suppression file.")]
SensitivityOpt = Annotated[Optional[str], typer.Option("--sensitivity-profile", help="Custom sensitivity profile file.")]

AuthDiffOpt = Annotated[bool, typer.Option("--auth-diff", help="Probe: compare unauthenticated vs authenticated responses.")]
ConditionalOpt = Annotated[bool, typer.Option("--probe-conditional", help="Probe: replay the validator and inspect the 304.")]
HeadProbeOpt = Annotated[bool, typer.Option("--probe-head", help="Probe: compare HEAD headers with GET headers.")]
RecheckOpt = Annotated[Optional[float], typer.Option("--recheck-after", help="Probe: re-request after N seconds to observe Age/hit transitions.")]

FormatOpt = Annotated[str, typer.Option("--format", "-f", help=f"Output format: {', '.join(SUPPORTED_FORMATS)}.")]
OutputOpt = Annotated[Optional[str], typer.Option("--output", "-o", help="Write the report to this file instead of stdout.")]
RedactOpt = Annotated[bool, typer.Option("--redact", help="Redact sensitive values in evidence, headers and URLs.")]
NoEvidenceOpt = Annotated[bool, typer.Option("--no-evidence", help="Omit evidence lines entirely.")]
SafeShareOpt = Annotated[bool, typer.Option("--safe-share", help="Redact everything and drop bodies (safe for tickets).")]
WhyOpt = Annotated[bool, typer.Option("--why", help="Show the score arithmetic and sensitivity signals (terminal format).")]
VerboseOpt = Annotated[bool, typer.Option("--verbose", "-v", help="Enable debug logging.")]
RecordDirOpt = Annotated[Optional[str], typer.Option("--record-dir", help="Save every fetched response as a replayable JSON fixture.")]
HistoryOpt = Annotated[bool, typer.Option("--history", help="Store this scan in the SQLite history database.")]
HistoryDbOpt = Annotated[Optional[str], typer.Option("--history-db", "--db", help="History database path (default: output/history.db).")]
LabelOpt = Annotated[Optional[str], typer.Option("--label", help="Label stored with the scan in history.")]
AuditOpt = Annotated[bool, typer.Option("--audit", help="Append a hash-chained audit record for this scan.")]
AuditLogOpt = Annotated[Optional[str], typer.Option("--audit-log", help="Audit log path (default: output/audit.jsonl).")]
FailOnOpt = Annotated[Optional[str], typer.Option("--fail-on", help="Exit 3 when a finding at or above this severity exists: high|medium|low|info|none.")]
MaxFindingsOpt = Annotated[Optional[int], typer.Option("--max-findings", help="Exit 4 when the total number of findings exceeds this value.")]

SEVERITY_ORDER = {"high": 4, "medium": 3, "low": 2, "info": 1, "informational": 1, "none": 0}


def die(message: str, code: int = 1) -> None:
    """Print an error and exit."""
    typer.secho(f"Error: {message}", fg=typer.colors.RED, err=True)
    raise typer.Exit(code=code)


def warn(message: str) -> None:
    typer.secho(message, fg=typer.colors.YELLOW, err=True)


def note(message: str) -> None:
    typer.secho(message, fg=typer.colors.CYAN, err=True)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def build_configs(
    *,
    config_file: Optional[str] = None,
    profile: Optional[str] = None,
    timeout: Optional[float] = None,
    user_agent: Optional[str] = None,
    follow_redirects: Optional[bool] = None,
    max_redirects: Optional[int] = None,
    insecure: Optional[bool] = None,
    verbose: bool = False,
    no_body: Optional[bool] = None,
    max_body_bytes: Optional[int] = None,
    method: Optional[str] = None,
    headers: Optional[List[str]] = None,
    cookies: Optional[List[str]] = None,
    cookie_jar: Optional[str] = None,
    auth_profile: Optional[str] = None,
    bearer_env: Optional[str] = None,
    proxy: Optional[str] = None,
    scope: Optional[List[str]] = None,
    scope_file: Optional[str] = None,
    scope_mode: Optional[str] = None,
    max_requests: Optional[int] = None,
    workers: Optional[int] = None,
    rate_limit: Optional[float] = None,
    retries: Optional[int] = None,
    engine: Optional[str] = None,
    disable_rule: Optional[List[str]] = None,
    severity_override: Optional[List[str]] = None,
    policy: Optional[str] = None,
    custom_rules: Optional[str] = None,
    suppressions: Optional[str] = None,
    sensitivity_profile: Optional[str] = None,
) -> Tuple[AppConfig, AnalyzerConfig, Optional[CookieJar]]:
    """Build the effective AppConfig/AnalyzerConfig and cookie jar."""
    try:
        file_data = load_config_file(config_file)
    except (DataError, ValidationError, ValueError) as exc:
        die(f"config file: {exc}", code=2)

    config = AppConfig(verbose=verbose)
    try:
        apply_config_file(config, file_data, profile)
    except ValueError as exc:
        die(str(exc), code=2)

    # --- CLI overrides (only when explicitly supplied) ---
    for key, value in (
        ("timeout_seconds", timeout),
        ("user_agent", user_agent),
        ("follow_redirects", follow_redirects),
        ("max_redirects", max_redirects),
        ("insecure", insecure),
        ("no_body", no_body),
        ("max_body_bytes", max_body_bytes),
        ("method", method),
        ("workers", workers),
        ("rate_limit_per_sec", rate_limit),
        ("retries", retries),
        ("engine", engine),
        ("max_requests", max_requests),
        ("scope_mode", scope_mode),
    ):
        if value is not None:
            setattr(config, key, value)
    config.verbose = verbose
    if proxy:
        try:
            config.proxy = validate_proxy_url(proxy)
        except ValidationError as exc:
            die(str(exc), code=2)
    if scope:
        config.scope_patterns = list(scope)
        if config.scope_mode == "warn" and not scope_mode:
            config.scope_mode = "allowlist"
    if scope_file:
        config.scope_file = scope_file
        if config.scope_mode == "warn" and not scope_mode:
            config.scope_mode = "allowlist"
    config.clamp()

    # --- credentials ---
    merged_headers: Dict[str, str] = {}
    merged_cookies: Dict[str, str] = {}
    if auth_profile:
        try:
            AuthProfile.from_file(auth_profile).apply(merged_headers, merged_cookies)
        except (DataError, ValidationError) as exc:
            die(f"auth profile: {exc}", code=2)
    if bearer_env:
        token = os.environ.get(bearer_env)
        if not token:
            die(f"environment variable '{bearer_env}' is not set.", code=2)
        merged_headers.setdefault("Authorization", f"Bearer {token}")
    try:
        for raw in headers or []:
            name, value = parse_header_arg(raw)
            merged_headers[name] = value
        for raw in cookies or []:
            name, value = parse_cookie_arg(raw)
            merged_cookies[name] = value
    except ValidationError as exc:
        die(str(exc), code=2)
    config.request_headers.update(merged_headers)
    config.cookies.update(merged_cookies)
    config.auth_profile = auth_profile

    jar: Optional[CookieJar] = None
    if cookie_jar:
        try:
            jar = CookieJar.load(cookie_jar)
        except ValidationError as exc:
            die(str(exc), code=2)
    config.cookie_jar_path = cookie_jar

    # --- analyzer config ---
    try:
        analyzer = analyzer_config_from_file(file_data, profile)
    except (DataError, ValidationError, ValueError) as exc:
        die(f"analyzer config: {exc}", code=2)
    for rule_id in disable_rule or []:
        analyzer.disabled_rules.add(rule_id.upper())
    for override in severity_override or []:
        if "=" not in override:
            die(f"invalid --severity-override '{override}' (expected CCA-001=LOW).", code=2)
        rule_id, _, severity = override.partition("=")
        try:
            Severity(severity.strip().upper().replace("INFO", "INFORMATIONAL"))
        except ValueError:
            die(f"invalid severity '{severity}' in --severity-override.", code=2)
        analyzer.severity_overrides[rule_id.strip().upper()] = severity.strip().upper()
    try:
        if policy:
            analyzer.policy = PolicySet.from_file(policy)
        if custom_rules:
            analyzer.custom_rules = CustomRuleSet.from_file(custom_rules)
        if suppressions:
            analyzer.suppressions = SuppressionSet.from_file(suppressions)
        if sensitivity_profile:
            from cache_analyzer.utils.data import as_dict, load_structured

            analyzer.sensitivity_profile = SensitivityProfile.from_dict(as_dict(load_structured(sensitivity_profile), "sensitivity profile"))
    except (DataError, ValidationError, ValueError) as exc:
        die(str(exc), code=2)

    return config, analyzer, jar


def probe_options(config: AppConfig, auth_diff: bool, conditional: bool, head: bool, recheck_after: Optional[float]) -> ProbeOptions:
    """Build probe options; credentials come from the request configuration."""
    return ProbeOptions(
        auth_diff=auth_diff,
        conditional=conditional,
        head_diff=head,
        recheck_after=recheck_after,
        auth_headers=dict(config.request_headers),
        auth_cookies=dict(config.cookies),
    )


def scan_metadata(config: AppConfig, mode: str, probes: Optional[ProbeOptions] = None) -> ScanMetadata:
    return ScanMetadata(
        mode=mode,
        insecure_tls=config.insecure,
        followed_redirects=config.follow_redirects,
        max_redirects=config.max_redirects,
        timeout_seconds=config.timeout_seconds,
        user_agent=config.user_agent,
        max_body_bytes=config.max_body_bytes,
        body_analysis_enabled=not config.no_body,
        engine=config.engine,
        probes=probes.names() if probes else [],
        scope=config.scope_mode,
        auth_profile=config.auth_profile,
    )


def analyze_offline(
    responses: List[HttpResponse],
    config: AppConfig,
    analyzer_config: AnalyzerConfig,
    mode: str,
) -> List[AnalysisResult]:
    results: List[AnalysisResult] = []
    for response in responses:
        results.append(
            analyze_response(
                response,
                metadata=scan_metadata(config, mode),
                body_analysis_enabled=not config.no_body,
                config=analyzer_config,
            )
        )
    return results


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def apply_redaction(report: Report, redact: bool, no_evidence: bool, safe_share: bool) -> Report:
    if safe_share:
        return redact_report(report, redact_evidence=True, drop_bodies=True, drop_evidence=no_evidence, redact_urls=True)
    if redact or no_evidence:
        return redact_report(report, redact_evidence=redact, drop_bodies=False, drop_evidence=no_evidence, redact_urls=redact)
    return report


def write_output(content: str, output: Optional[str]) -> None:
    if output:
        path = safe_output_path(output)
        Path(path).write_text(content, encoding="utf-8")
        typer.echo(f"Report written to: {path}")
    else:
        typer.echo(content)


def emit(
    report: Report,
    fmt: str,
    output: Optional[str] = None,
    *,
    redact: bool = False,
    no_evidence: bool = False,
    safe_share: bool = False,
    why: bool = False,
) -> None:
    """Render a report in ``fmt``. Terminal format ignores ``output``."""
    fmt = fmt.lower()
    if fmt not in SUPPORTED_FORMATS:
        die(f"unsupported format '{fmt}'. Available: {', '.join(SUPPORTED_FORMATS)}", code=2)
    report = apply_redaction(report, redact, no_evidence, safe_share)
    if fmt == "terminal":
        render_terminal(report, show_why=why)
        if output:
            warn("Note: terminal format cannot be written to a file; use --format json/html/csv/markdown/sarif.")
        return
    write_output(render_report(report, fmt), output)


def exit_code(
    report: Report,
    fail_on: Optional[str],
    max_findings: Optional[int],
    *,
    legacy_high: bool = False,
) -> int:
    """CI gating: 3 = severity threshold breached, 4 = finding budget exceeded."""
    if max_findings is not None and report.total_findings() > max_findings:
        return 4
    if fail_on:
        key = fail_on.lower()
        if key not in SEVERITY_ORDER:
            die(f"invalid --fail-on '{fail_on}'. Use high|medium|low|info|none.", code=2)
        threshold = SEVERITY_ORDER[key]
        if threshold and any(
            SEVERITY_ORDER.get(f.severity.value.lower(), 0) >= threshold
            for result in report.results
            for f in result.findings
        ):
            return 3
        return 0
    if legacy_high and any(result.risk_level.value == "HIGH" for result in report.results):
        return 3
    return 0


# ---------------------------------------------------------------------------
# Persistence side effects (history, audit, cookie jar, recorder)
# ---------------------------------------------------------------------------

def persist_side_effects(
    report: Report,
    *,
    history: bool = False,
    history_db: Optional[str] = None,
    label: Optional[str] = None,
    audit: bool = False,
    audit_log: Optional[str] = None,
    config: Optional[AppConfig] = None,
    targets: Optional[List[str]] = None,
    jar: Optional[CookieJar] = None,
    action: str = "scan",
) -> None:
    if history:
        try:
            from cache_analyzer.storage import DEFAULT_DB_PATH, ScanStore

            with ScanStore(history_db or DEFAULT_DB_PATH) as store:
                scan_id = store.save_report(report, label=label or "")
            note(f"Stored in history as scan #{scan_id}.")
        except Exception as exc:  # noqa: BLE001 - persistence must never break a scan
            warn(f"Could not store history: {exc}")
    if audit:
        try:
            from cache_analyzer.audit import DEFAULT_AUDIT_PATH, AuditLog

            log = AuditLog(audit_log or DEFAULT_AUDIT_PATH)
            log.append(
                action,
                targets or [result.target for result in report.results],
                scope={"mode": getattr(config, "scope_mode", "warn"), "patterns": getattr(config, "scope_patterns", [])},
                details={"findings": report.total_findings(), "overall_risk": report.overall_risk.value, "label": label or ""},
            )
        except Exception as exc:  # noqa: BLE001
            warn(f"Could not append audit record: {exc}")
    if jar is not None and config is not None and config.cookie_jar_path:
        try:
            jar.save(config.cookie_jar_path)
        except Exception as exc:  # noqa: BLE001
            warn(f"Could not save cookie jar: {exc}")


def record_responses(responses: List[HttpResponse], record_dir: Optional[str]) -> None:
    if not record_dir:
        return
    from cache_analyzer.recorder import record_response

    for response in responses:
        try:
            record_response(response, record_dir)
        except Exception as exc:  # noqa: BLE001
            warn(f"Could not record {response.url}: {exc}")


def read_url_list(path: str) -> List[str]:
    """Read URLs from a file, or stdin when ``path`` is ``-``."""
    import sys

    if path == "-":
        lines = sys.stdin.read().splitlines()
    else:
        try:
            validate_file_path(path)
            lines = Path(path).read_text(encoding="utf-8").splitlines()
        except (OSError, ValidationError) as exc:
            die(str(exc))
    urls = [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
    if not urls:
        die("no URLs found in input.")
    return urls


def validate_urls(urls: List[str]) -> List[str]:
    from cache_analyzer.utils.validators import validate_url

    clean: List[str] = []
    for url in urls:
        try:
            clean.append(validate_url(url))
        except ValidationError as exc:
            die(f"invalid URL '{url}': {exc}")
    return clean
