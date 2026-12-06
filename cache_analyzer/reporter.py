"""
Report generation for Cache-Control Analyzer.

Renderers are registered in :data:`RENDERERS`; adding a format means
adding one function. Supported formats:

terminal, text, json, csv, html, markdown, sarif, junit, ndjson, ecs,
cef, syslog, github, executive-html, executive-markdown
"""
from __future__ import annotations

import csv
import html as html_lib
import io
import json
import socket
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from cache_analyzer import FOOTER_TEXT, __author__, __support_url__, __version__, __youtube_url__
from cache_analyzer.models import AnalysisResult, Finding, Report
from cache_analyzer.rules import all_rules
from cache_analyzer.utils.formatting import (
    SEVERITY_HTML_COLORS,
    escape_html,
    human_bytes,
    human_seconds,
    score_html_color,
    truncate,
)
from cache_analyzer.utils.redaction import redact_headers, redact_text, redact_url

SUPPORTED_FORMATS = (
    "terminal", "text", "json", "csv", "html", "markdown", "sarif", "junit", "ndjson",
    "ecs", "cef", "syslog", "github", "executive-html", "executive-markdown",
)

_SEVERITY_ORDER = ("HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
_SARIF_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFORMATIONAL": "note"}
_SECURITY_SEVERITY = {"HIGH": "9.0", "MEDIUM": "6.0", "LOW": "3.0", "INFORMATIONAL": "1.0"}
_CEF_SEVERITY = {"HIGH": 10, "MEDIUM": 7, "LOW": 4, "INFORMATIONAL": 1}
_ECS_SEVERITY = {"HIGH": 90, "MEDIUM": 60, "LOW": 30, "INFORMATIONAL": 10}


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

def redact_report(report: Report, *, redact_evidence: bool = True, drop_bodies: bool = True,
                  drop_evidence: bool = False, redact_urls: bool = True) -> Report:
    """Return a redacted deep copy of ``report`` that is safe to share."""
    clone = report.model_copy(deep=True)
    for result in clone.results:
        if redact_urls:
            result.target = redact_url(result.target)
            result.response.url = redact_url(result.response.url)
            if result.response.final_url:
                result.response.final_url = redact_url(result.response.final_url)
        result.response.headers = redact_headers(result.response.headers)
        if result.response.request is not None:
            result.response.request.headers = redact_headers(result.response.request.headers)
            result.response.request.url = redact_url(result.response.request.url)
        if drop_bodies:
            result.response.body = None
            for probe in result.probes:
                for response in probe.responses:
                    response.body = None
        for finding in result.findings + result.suppressed_findings:
            if drop_evidence:
                finding.evidence = []
            elif redact_evidence:
                finding.evidence = [redact_text(line) for line in finding.evidence]
    return clone


# ---------------------------------------------------------------------------
# Terminal output
# ---------------------------------------------------------------------------

def render_terminal(report: Report, console=None, show_why: bool = False) -> None:
    """Render a report to the terminal using `rich` for nice formatting."""
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    console = console or Console()

    console.print(Panel.fit(f"[bold]CACHE-CONTROL ANALYZER[/bold] v{__version__}", border_style="bright_blue"))

    for result in report.results:
        _render_single_result_terminal(console, result, show_why=show_why)
        console.print()

    counts = report.counts_by_severity()
    summary = Table(title="Overall Summary", show_header=True, header_style="bold")
    summary.add_column("Targets")
    summary.add_column("Findings")
    summary.add_column("HIGH", style="red")
    summary.add_column("MEDIUM", style="yellow")
    summary.add_column("LOW", style="cyan")
    summary.add_column("INFO", style="grey62")
    summary.add_column("Max score")
    summary.add_row(
        str(len(report.results)),
        str(report.total_findings()),
        str(counts["HIGH"]),
        str(counts["MEDIUM"]),
        str(counts["LOW"]),
        str(counts["INFORMATIONAL"]),
        str(report.overall_score),
    )
    console.print(summary)
    console.print(f"[bold]Overall Risk Level:[/bold] {_risk_markup(report.overall_risk.value)}")
    console.rule()
    console.print(FOOTER_TEXT, style="dim")


def _risk_markup(level: str) -> str:
    color = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFORMATIONAL": "grey62"}.get(level, "white")
    return f"[bold {color}]{level}[/bold {color}]"


def _render_single_result_terminal(console, result: AnalysisResult, show_why: bool = False) -> None:
    from rich.table import Table

    resp = result.response
    policy = result.cache_policy

    console.rule(f"[bold]{result.target}[/bold]")
    meta_table = Table.grid(padding=(0, 2))
    meta_table.add_row("Target", result.target)
    meta_table.add_row("Status", f"{resp.status_code} {resp.reason or ''}".strip())
    meta_table.add_row("Content-Type", resp.content_type or "-")
    meta_table.add_row("Response", human_bytes(resp.content_length))
    meta_table.add_row("Time", human_seconds(resp.response_time_seconds))
    meta_table.add_row("Vendor", f"{result.vendor.name} ({result.vendor.category})")
    meta_table.add_row("Sensitivity", f"{result.sensitivity.level.value} (score {result.sensitivity.score})")
    meta_table.add_row("Risk score", f"{result.risk_score.score}/100 [{result.risk_score.rating}]")
    console.print(meta_table)

    console.print("\n[bold]Cache Policy[/bold]")
    console.print("\u2500" * 50)
    cache_table = Table.grid(padding=(0, 2))
    cache_table.add_row("Cache-Control", policy.raw_cache_control or "-")
    cache_table.add_row("Pragma", policy.pragma or "-")
    cache_table.add_row("Expires", policy.expires or "-")
    cache_table.add_row("Age", str(policy.age) if policy.age is not None else "-")
    cache_table.add_row("Vary", policy.vary or "-")
    cache_table.add_row("Set-Cookie", "Present" if resp.has_set_cookie() else "-")
    cache_table.add_row("Freshness", f"{policy.freshness.source} ({policy.freshness.lifetime}s)" if policy.freshness.lifetime is not None else policy.freshness.source)
    cache_table.add_row("Edge evidence", f"{policy.evidence.state}" + (f" via {', '.join(policy.evidence.sources)}" if policy.evidence.sources else ""))
    console.print(cache_table)

    if show_why:
        console.print("\n[bold]Why this score[/bold]")
        for factor in result.risk_score.factors:
            console.print(f"  {factor.name:22} {factor.contribution:+6.1f}  {factor.explanation}")
        console.print("  [dim]Sensitivity signals:[/dim]")
        for signal in result.sensitivity.signals:
            console.print(f"    {signal.weight:+d}  {signal.reason}")

    if result.probes:
        console.print("\n[bold]Probes[/bold]")
        for probe in result.probes:
            console.print(f"  {probe.name}: {probe.summary or probe.error or '(no summary)'}")

    console.print("\n[bold]Findings[/bold]")
    console.print("\u2500" * 50)
    if not result.findings:
        console.print("No findings.")
    for finding in result.findings:
        color = {"HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFORMATIONAL": "grey62"}.get(
            finding.severity.value, "white"
        )
        console.print(f"\n[bold {color}][{finding.severity.value}] {finding.rule_id}[/bold {color}]")
        console.print(finding.title)
        console.print(f"Confidence : {finding.confidence.value}")
        if finding.evidence:
            console.print("\nEvidence:")
            for ev in finding.evidence:
                console.print(f"  {ev}")
        if finding.suggested_header:
            console.print(f"\nSuggested header: [bold]{finding.suggested_header}[/bold]")
        if finding.recommendation:
            console.print("\nRecommendation:")
            console.print(f"  {finding.recommendation}")
        if finding.cwe or finding.references:
            refs = ", ".join(finding.cwe + finding.references[:2])
            console.print(f"\n[dim]References: {truncate(refs, 160)}[/dim]")

    if result.suppressed_findings:
        console.print(f"\n[dim]{len(result.suppressed_findings)} finding(s) suppressed by waivers.[/dim]")
    for note in result.notes:
        console.print(f"[dim]Note: {note}[/dim]")
    for warning in resp.warnings:
        console.print(f"[yellow]Warning: {warning}[/yellow]")

    console.print("\n" + "\u2500" * 50)


def render_text(report: Report) -> str:
    """Plain-text summary (no rich), suitable for logs and CI output."""
    lines: List[str] = [f"Cache-Control Analyzer v{__version__}"]
    for result in report.results:
        lines.append("")
        lines.append(f"{result.target}  [{result.risk_level.value}] score={result.risk_score.score}/100")
        lines.append(f"  Cache-Control: {result.cache_policy.raw_cache_control or '(missing)'}")
        lines.append(f"  Sensitivity: {result.sensitivity.level.value}  Vendor: {result.vendor.name}")
        for finding in result.findings:
            lines.append(f"  - [{finding.severity.value}] {finding.rule_id} {finding.title} (confidence {finding.confidence.value})")
        if not result.findings:
            lines.append("  - no findings")
    counts = report.counts_by_severity()
    lines.append("")
    lines.append(
        f"Targets: {len(report.results)}  Findings: {report.total_findings()}  "
        f"HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFORMATIONAL']}"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# JSON / NDJSON / CSV
# ---------------------------------------------------------------------------

def render_json(report: Report) -> str:
    return report.model_dump_json(indent=2)


def render_ndjson(report: Report) -> str:
    """One JSON object per target, for streaming pipelines."""
    return "\n".join(result.model_dump_json() for result in report.results)


def render_csv(report: Report) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        [
            "target", "status_code", "rule_id", "severity", "confidence", "title",
            "affected_headers", "evidence", "recommendation", "cwe", "references",
            "suggested_header", "fingerprint", "risk_score",
        ]
    )
    for result in report.results:
        if not result.findings:
            writer.writerow([result.target, result.response.status_code, "", "", "", "No findings", "", "", "", "", "", "", "", result.risk_score.score])
            continue
        for finding in result.findings:
            writer.writerow(
                [
                    result.target,
                    result.response.status_code,
                    finding.rule_id,
                    finding.severity.value,
                    finding.confidence.value,
                    finding.title,
                    "; ".join(finding.affected_headers),
                    " | ".join(finding.evidence),
                    finding.recommendation.replace("\n", " "),
                    "; ".join(finding.cwe),
                    "; ".join(finding.references),
                    finding.suggested_header or "",
                    finding.fingerprint or "",
                    result.risk_score.score,
                ]
            )
    return buf.getvalue()


# ---------------------------------------------------------------------------
# HTML (interactive, self-contained)
# ---------------------------------------------------------------------------

_HTML_HEAD = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cache-Control Analyzer Report</title>
<style>
:root {{ color-scheme: dark light; --bg:#0f1115; --panel:#1b1e26; --text:#e6e6e6; --muted:#9aa5b1; --accent:#5dade2; --border:#2a2f3a; }}
@media (prefers-color-scheme: light) {{ :root {{ --bg:#f7f8fa; --panel:#ffffff; --text:#1c1e21; --muted:#5b6570; --accent:#1f6fb2; --border:#d9dee5; }} }}
* {{ box-sizing: border-box; }}
body {{ font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 2rem; background: var(--bg); color: var(--text); }}
h1 {{ color: var(--accent); margin-bottom: 0.2rem; }}
h2 {{ font-size: 1.15rem; }}
.sub {{ color: var(--muted); margin-top: 0; }}
.summary {{ display: flex; gap: 1rem; margin: 1.5rem 0; flex-wrap: wrap; }}
.card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 1rem 1.5rem; min-width: 120px; }}
.card h3 {{ margin: 0; font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
.card p {{ margin: 0.25rem 0 0; font-size: 1.6rem; font-weight: bold; }}
.toolbar {{ display: flex; gap: 0.75rem; flex-wrap: wrap; align-items: center; margin: 1rem 0 1.5rem; position: sticky; top: 0; background: var(--bg); padding: 0.5rem 0; z-index: 2; }}
.toolbar input {{ flex: 1; min-width: 220px; padding: 0.5rem 0.75rem; border-radius: 6px; border: 1px solid var(--border); background: var(--panel); color: var(--text); }}
.toolbar button {{ padding: 0.45rem 0.8rem; border-radius: 999px; border: 1px solid var(--border); background: var(--panel); color: var(--text); cursor: pointer; }}
.toolbar button.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
.target {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem 1.5rem; margin-bottom: 1.5rem; }}
.finding {{ border-left: 4px solid #555; background: var(--bg); padding: 0.75rem 1rem; margin: 0.75rem 0; border-radius: 4px; }}
.badge {{ display: inline-block; padding: 0.15rem 0.6rem; border-radius: 999px; font-size: 0.75rem; font-weight: bold; color: white; margin-right: 0.5rem; }}
.kv {{ display: grid; grid-template-columns: max-content 1fr; gap: 0.15rem 1rem; font-size: 0.92rem; }}
.kv dt {{ color: var(--muted); }} .kv dd {{ margin: 0; }}
pre {{ white-space: pre-wrap; background: var(--bg); border: 1px solid var(--border); padding: 0.5rem 0.75rem; border-radius: 6px; font-size: 0.85rem; }}
code {{ background: var(--bg); border: 1px solid var(--border); padding: 0.1rem 0.35rem; border-radius: 4px; }}
details {{ margin-top: 0.5rem; }} summary {{ cursor: pointer; color: var(--accent); }}
footer {{ margin-top: 3rem; color: var(--muted); font-size: 0.85rem; border-top: 1px solid var(--border); padding-top: 1rem; }}
a {{ color: var(--accent); }}
.hidden {{ display: none !important; }}
@media print {{ .toolbar {{ display: none; }} body {{ margin: 0.5cm; }} details {{ open: true; }} }}
</style>
</head>
<body>
<h1>Cache-Control Analyzer Report</h1>
<p class="sub">Generated {generated} &middot; v{version}</p>
"""

_HTML_TAIL = """
<footer>
  {footer}<br>
  Support: <a href="{support_url}">{support_url}</a><br>
  YouTube: <a href="{youtube_url}">{youtube_url}</a>
</footer>
<script>
const search = document.getElementById('search');
const buttons = document.querySelectorAll('.toolbar button[data-sev]');
let activeSev = 'ALL';
function applyFilters() {{
  const term = (search.value || '').toLowerCase();
  document.querySelectorAll('.finding').forEach(el => {{
    const sev = el.dataset.sev;
    const text = el.innerText.toLowerCase();
    const sevOk = activeSev === 'ALL' || sev === activeSev;
    el.classList.toggle('hidden', !(sevOk && (!term || text.includes(term))));
  }});
  document.querySelectorAll('.target').forEach(t => {{
    const visible = t.querySelectorAll('.finding:not(.hidden)').length;
    const hasFindings = t.querySelectorAll('.finding').length > 0;
    t.classList.toggle('hidden', hasFindings && visible === 0 && (term || activeSev !== 'ALL'));
  }});
}}
if (search) search.addEventListener('input', applyFilters);
buttons.forEach(btn => btn.addEventListener('click', () => {{
  buttons.forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  activeSev = btn.dataset.sev;
  applyFilters();
}}));
</script>
</body>
</html>
"""


def _finding_html(finding: Finding) -> str:
    color = SEVERITY_HTML_COLORS.get(finding.severity.value, "#888")
    parts = [f'<div class="finding" data-sev="{finding.severity.value}" style="border-left-color:{color}">']
    parts.append(
        f'<span class="badge" style="background:{color}">{finding.severity.value}</span>'
        f"<strong>{escape_html(finding.rule_id)}</strong> &mdash; {escape_html(finding.title)}"
    )
    parts.append(f"<p>{escape_html(finding.description)}</p>")
    parts.append(f"<p><em>Confidence: {finding.confidence.value}</em>")
    if finding.cwe:
        parts.append(" &middot; " + ", ".join(escape_html(c) for c in finding.cwe))
    parts.append("</p>")
    if finding.evidence:
        parts.append("<details><summary>Evidence</summary><pre>" + escape_html("\n".join(finding.evidence)) + "</pre></details>")
    if finding.suggested_header:
        parts.append(f"<p><strong>Suggested header:</strong> <code>{escape_html(finding.suggested_header)}</code></p>")
    if finding.recommendation:
        parts.append(f"<p><strong>Recommendation:</strong> {escape_html(finding.recommendation)}</p>")
    if finding.references:
        links = " &middot; ".join(f'<a href="{escape_html(r)}">{escape_html(r)}</a>' for r in finding.references)
        parts.append(f"<p class=\"sub\">References: {links}</p>")
    parts.append("</div>")
    return "".join(parts)


def render_html(report: Report) -> str:
    counts = report.counts_by_severity()
    parts = [
        _HTML_HEAD.format(
            generated=datetime.fromtimestamp(report.generated_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            version=escape_html(__version__),
        )
    ]

    parts.append('<div class="summary">')
    parts.append(f'<div class="card"><h3>Targets</h3><p>{len(report.results)}</p></div>')
    parts.append(f'<div class="card"><h3>Findings</h3><p>{report.total_findings()}</p></div>')
    for sev_name in _SEVERITY_ORDER:
        color = SEVERITY_HTML_COLORS[sev_name]
        parts.append(
            f'<div class="card" style="border-top:3px solid {color};">'
            f"<h3>{sev_name}</h3><p>{counts[sev_name]}</p></div>"
        )
    parts.append(
        f'<div class="card" style="border-top:3px solid {score_html_color(report.overall_score)};">'
        f"<h3>Max score</h3><p>{report.overall_score}</p></div>"
    )
    parts.append("</div>")

    parts.append('<div class="toolbar">')
    parts.append('<input id="search" type="search" placeholder="Filter findings by rule, header, text...">')
    parts.append('<button class="active" data-sev="ALL">All</button>')
    for sev_name in _SEVERITY_ORDER:
        parts.append(f'<button data-sev="{sev_name}">{sev_name.title()}</button>')
    parts.append("</div>")

    for result in report.results:
        parts.append('<div class="target">')
        parts.append(f"<h2>{escape_html(result.target)}</h2>")
        parts.append("<dl class=\"kv\">")
        parts.append(f"<dt>Status</dt><dd>{result.response.status_code} {escape_html(result.response.reason or '')}</dd>")
        parts.append(f"<dt>Risk</dt><dd>{result.risk_level.value} &middot; score {result.risk_score.score}/100</dd>")
        parts.append(f"<dt>Sensitivity</dt><dd>{result.sensitivity.level.value} (score {result.sensitivity.score})</dd>")
        parts.append(f"<dt>Vendor</dt><dd>{escape_html(result.vendor.name)} ({result.vendor.category})</dd>")
        parts.append(f"<dt>Content-Type</dt><dd>{escape_html(result.response.content_type or '-')}</dd>")
        parts.append(f"<dt>Cache-Control</dt><dd><code>{escape_html(result.cache_policy.raw_cache_control or '(missing)')}</code></dd>")
        parts.append(f"<dt>Edge evidence</dt><dd>{escape_html(result.cache_policy.evidence.state)}</dd>")
        parts.append("</dl>")
        if result.probes:
            parts.append("<details><summary>Probes</summary><ul>")
            for probe in result.probes:
                parts.append(f"<li><strong>{escape_html(probe.name)}</strong>: {escape_html(probe.summary or probe.error or '')}</li>")
            parts.append("</ul></details>")
        if not result.findings:
            parts.append("<p>No findings.</p>")
        for finding in result.findings:
            parts.append(_finding_html(finding))
        if result.suppressed_findings:
            parts.append(f"<details><summary>{len(result.suppressed_findings)} suppressed finding(s)</summary>")
            for finding in result.suppressed_findings:
                parts.append(_finding_html(finding))
            parts.append("</details>")
        for note in result.notes:
            parts.append(f"<p class=\"sub\">Note: {escape_html(note)}</p>")
        parts.append("</div>")

    parts.append(
        _HTML_TAIL.format(
            footer=escape_html(f"Created by {__author__}"),
            support_url=__support_url__,
            youtube_url=__youtube_url__,
        )
    )
    return "".join(parts)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------

def render_markdown(report: Report) -> str:
    counts = report.counts_by_severity()
    lines: List[str] = []
    lines.append("# Cache-Control Analyzer Report\n")
    lines.append(f"**Targets analyzed:** {len(report.results)}  ")
    lines.append(f"**Total findings:** {report.total_findings()}  ")
    lines.append(f"**Overall risk level:** {report.overall_risk.value}  ")
    lines.append(f"**Highest risk score:** {report.overall_score}/100\n")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev_name in _SEVERITY_ORDER:
        lines.append(f"| {sev_name} | {counts[sev_name]} |")
    lines.append("")

    for result in report.results:
        lines.append(f"## {result.target}\n")
        lines.append(f"- **Status:** {result.response.status_code}")
        lines.append(f"- **Risk Level:** {result.risk_level.value} (score {result.risk_score.score}/100)")
        lines.append(f"- **Sensitivity:** {result.sensitivity.level.value}")
        lines.append(f"- **Vendor:** {result.vendor.name}")
        lines.append(f"- **Content-Type:** {result.response.content_type or '-'}")
        lines.append(f"- **Cache-Control:** `{result.cache_policy.raw_cache_control or '-'}`\n")

        if not result.findings:
            lines.append("_No findings._\n")
            continue

        for finding in result.findings:
            lines.append(f"### [{finding.severity.value}] {finding.rule_id} &mdash; {finding.title}\n")
            lines.append(f"**Confidence:** {finding.confidence.value}\n")
            lines.append(f"{finding.description}\n")
            if finding.affected_headers:
                lines.append(f"**Affected header(s):** {', '.join(finding.affected_headers)}\n")
            if finding.evidence:
                lines.append("**Evidence:**")
                lines.append("```")
                lines.extend(finding.evidence)
                lines.append("```")
            if finding.suggested_header:
                lines.append(f"\n**Suggested header:** `{finding.suggested_header}`\n")
            if finding.why_it_matters:
                lines.append(f"\n**Why it matters:** {finding.why_it_matters}\n")
            if finding.recommendation:
                lines.append(f"**Recommendation:** {finding.recommendation}\n")
            if finding.cwe or finding.references:
                lines.append("**References:** " + ", ".join(finding.cwe + finding.references) + "\n")
        lines.append("")

    lines.append("---")
    lines.append(f"_{FOOTER_TEXT.replace(chr(10), '  ' + chr(10))}_")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

def render_sarif(report: Report) -> str:
    """SARIF 2.1.0 for GitHub code scanning and other SARIF consumers."""
    meta = {rule.rule_id: rule for rule in all_rules()}
    used: Dict[str, Finding] = {}
    results: List[Dict[str, Any]] = []

    for result in report.results:
        for finding in result.findings:
            used.setdefault(finding.rule_id, finding)
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": _SARIF_LEVEL.get(finding.severity.value, "note"),
                    "message": {"text": f"{finding.title}. {finding.description}"},
                    "locations": [
                        {"physicalLocation": {"artifactLocation": {"uri": result.target}, "region": {"startLine": 1}}}
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint or finding.rule_id},
                    "properties": {
                        "target": result.target,
                        "severity": finding.severity.value,
                        "confidence": finding.confidence.value,
                        "evidence": finding.evidence,
                        "recommendation": finding.recommendation,
                        "suggestedHeader": finding.suggested_header,
                        "cwe": finding.cwe,
                        "riskScore": result.risk_score.score,
                    },
                }
            )

    rules = []
    for rule_id, finding in used.items():
        info = meta.get(rule_id)
        rules.append(
            {
                "id": rule_id,
                "name": (info.title if info else finding.title).replace(" ", ""),
                "shortDescription": {"text": info.title if info else finding.title},
                "fullDescription": {"text": (info.description if info else finding.description) or finding.description},
                "helpUri": (info.references[0] if info and info.references else "https://developer.mozilla.org/en-US/docs/Web/HTTP/Caching"),
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(finding.severity.value, "note")},
                "properties": {
                    "tags": list(info.tags) if info else finding.tags,
                    "cwe": list(info.cwe) if info else finding.cwe,
                    "references": list(info.references) if info else finding.references,
                    "security-severity": _SECURITY_SEVERITY.get(finding.severity.value, "1.0"),
                },
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cache-Control Analyzer",
                        "version": __version__,
                        "informationUri": __support_url__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)


# ---------------------------------------------------------------------------
# JUnit XML / GitHub annotations
# ---------------------------------------------------------------------------

def _xml_escape(text: str) -> str:
    return html_lib.escape(text, quote=True)


def render_junit(report: Report) -> str:
    """JUnit XML: one test case per target, failures for HIGH/MEDIUM findings."""
    failures = sum(1 for r in report.results for f in r.findings if f.severity.value in ("HIGH", "MEDIUM"))
    lines = ['<?xml version="1.0" encoding="UTF-8"?>']
    lines.append(
        f'<testsuite name="cache-control-analyzer" tests="{len(report.results)}" '
        f'failures="{failures}" errors="0" skipped="0" timestamp="{datetime.now(timezone.utc).isoformat()}">'
    )
    for result in report.results:
        name = _xml_escape(result.target)
        blocking = [f for f in result.findings if f.severity.value in ("HIGH", "MEDIUM")]
        if not blocking:
            lines.append(f'  <testcase classname="cache-control" name="{name}"/>')
            continue
        lines.append(f'  <testcase classname="cache-control" name="{name}">')
        for finding in blocking:
            lines.append(f'    <failure type="{finding.rule_id}" message="{_xml_escape(finding.title)}">')
            lines.append(_xml_escape("\n".join([finding.description] + finding.evidence + [finding.recommendation])))
            lines.append("    </failure>")
        lines.append("  </testcase>")
    lines.append("</testsuite>")
    return "\n".join(lines)


def render_github(report: Report) -> str:
    """GitHub Actions workflow commands (annotations)."""
    lines: List[str] = []
    for result in report.results:
        for finding in result.findings:
            level = {"HIGH": "error", "MEDIUM": "warning"}.get(finding.severity.value, "notice")
            message = f"{result.target}: {finding.title}"
            detail = " | ".join(finding.evidence[:3])
            escape = lambda text: text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")  # noqa: E731
            lines.append(
                f"::{level} title={escape(finding.rule_id + ' (' + finding.severity.value + ')')}::"
                f"{escape(message)}{('%0A' + escape(detail)) if detail else ''}"
            )
    counts = report.counts_by_severity()
    lines.append(
        f"::notice title=Cache-Control Analyzer::Targets={len(report.results)} "
        f"HIGH={counts['HIGH']} MEDIUM={counts['MEDIUM']} LOW={counts['LOW']} INFO={counts['INFORMATIONAL']}"
    )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SIEM: ECS JSON, CEF, syslog
# ---------------------------------------------------------------------------

def render_ecs(report: Report) -> str:
    """Elastic Common Schema JSON (array of events)."""
    events: List[Dict[str, Any]] = []
    for result in report.results:
        for finding in result.findings:
            events.append(
                {
                    "@timestamp": datetime.fromtimestamp(result.metadata.scanned_at, tz=timezone.utc).isoformat(),
                    "event": {
                        "kind": "event",
                        "category": ["web"],
                        "type": ["info"],
                        "dataset": "cache-analyzer",
                        "severity": _ECS_SEVERITY.get(finding.severity.value, 10),
                        "risk_score": result.risk_score.score,
                    },
                    "url": {"full": result.target},
                    "http": {"response": {"status_code": result.response.status_code}},
                    "rule": {"id": finding.rule_id, "name": finding.title, "category": finding.category},
                    "message": finding.description,
                    "tags": finding.tags,
                    "cache_analyzer": {
                        "confidence": finding.confidence.value,
                        "evidence": finding.evidence,
                        "recommendation": finding.recommendation,
                        "cache_control": result.cache_policy.raw_cache_control,
                        "sensitivity": result.sensitivity.level.value,
                        "cwe": finding.cwe,
                        "fingerprint": finding.fingerprint,
                    },
                }
            )
    return json.dumps(events, indent=2)


def _cef_escape(text: str, header: bool = False) -> str:
    text = (text or "").replace("\\", "\\\\").replace("|", "\\|")
    if not header:
        text = text.replace("=", "\\=").replace("\n", "\\n").replace("\r", "")
    return text


def render_cef(report: Report) -> str:
    """ArcSight CEF lines (one per finding)."""
    lines = []
    for result in report.results:
        for finding in result.findings:
            header = (
                f"CEF:0|CacheScope|Cache-Control Analyzer|{__version__}|"
                f"{_cef_escape(finding.rule_id, True)}|{_cef_escape(finding.title, True)}|"
                f"{_CEF_SEVERITY.get(finding.severity.value, 1)}|"
            )
            extension = (
                f"rt={int(result.metadata.scanned_at * 1000)} "
                f"request={_cef_escape(result.target)} "
                f"cs1={_cef_escape(result.cache_policy.raw_cache_control or 'missing')} cs1Label=CacheControl "
                f"cs2={finding.confidence.value} cs2Label=Confidence "
                f"cs3={result.risk_score.score} cs3Label=RiskScore "
                f"msg={_cef_escape(finding.description)} "
                f"act={_cef_escape(finding.recommendation)}"
            )
            lines.append(header + extension)
    return "\n".join(lines)


def render_syslog(report: Report, host: Optional[str] = None) -> str:
    """RFC 5424 syslog lines with a JSON payload."""
    hostname = host or socket.gethostname()
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = []
    for result in report.results:
        for finding in result.findings:
            payload = {
                "target": result.target,
                "rule_id": finding.rule_id,
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "title": finding.title,
                "risk_score": result.risk_score.score,
                "fingerprint": finding.fingerprint,
            }
            lines.append(
                f"<134>1 {timestamp} {hostname} cache-analyzer {finding.rule_id} - - {json.dumps(payload, separators=(',', ':'))}"
            )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Executive / compliance report
# ---------------------------------------------------------------------------

COMPLIANCE_MAP = [
    ("PCI DSS", "Protect stored account data and avoid caching of cardholder data (mapping only; verify clause-level applicability)."),
    ("GDPR", "Personal data must not be retained in caches beyond what is necessary (storage limitation)."),
    ("HIPAA", "Protected health information must not be exposed through shared caches."),
    ("SOC 2", "Change and data-protection controls should cover caching of sensitive responses."),
    ("OWASP ASVS", "HTTP caching controls for authenticated and sensitive responses."),
    ("OWASP WSTG", "Testing for Browser Cache Weaknesses (WSTG-ATHN-06)."),
    ("NIST SP 800-53", "System and communications protection: protect data at rest and in transit, including caches."),
]

_RULE_COMPLIANCE_HINTS = {
    "pii": ["GDPR", "HIPAA", "PCI DSS"],
    "pci": ["PCI DSS"],
    "secrets": ["SOC 2", "NIST SP 800-53"],
    "shared-cache": ["OWASP ASVS", "OWASP WSTG"],
    "browser-cache": ["OWASP WSTG"],
    "cookies": ["OWASP ASVS"],
    "auth": ["OWASP ASVS", "SOC 2"],
}


def _compliance_for(finding: Finding) -> List[str]:
    frameworks = set()
    for tag in finding.tags:
        frameworks.update(_RULE_COMPLIANCE_HINTS.get(tag, []))
    return sorted(frameworks)


def _rollup(report: Report) -> Dict[str, Any]:
    by_host: Dict[str, Dict[str, Any]] = {}
    for result in report.results:
        host = result.target.split("/")[2] if "://" in result.target and len(result.target.split("/")) > 2 else result.target
        bucket = by_host.setdefault(host, {"targets": 0, "findings": 0, "high": 0, "max_score": 0})
        bucket["targets"] += 1
        bucket["findings"] += len(result.findings)
        bucket["high"] += sum(1 for f in result.findings if f.severity.value == "HIGH")
        bucket["max_score"] = max(bucket["max_score"], result.risk_score.score)
    return by_host


def render_executive_markdown(report: Report) -> str:
    counts = report.counts_by_severity()
    lines = ["# Cache-Control Analyzer — Executive Summary\n"]
    lines.append(f"**Targets analyzed:** {len(report.results)}  ")
    lines.append(f"**Findings:** {report.total_findings()} (HIGH {counts['HIGH']}, MEDIUM {counts['MEDIUM']}, "
                 f"LOW {counts['LOW']}, INFORMATIONAL {counts['INFORMATIONAL']})  ")
    lines.append(f"**Overall risk:** {report.overall_risk.value}  ")
    lines.append(f"**Highest risk score:** {report.overall_score}/100\n")

    lines.append("## Risk by host\n")
    lines.append("| Host | Targets | Findings | HIGH | Max score |")
    lines.append("|---|---:|---:|---:|---:|")
    for host, data in sorted(_rollup(report).items(), key=lambda kv: (-kv[1]["max_score"], kv[0])):
        lines.append(f"| {host} | {data['targets']} | {data['findings']} | {data['high']} | {data['max_score']} |")
    lines.append("")

    lines.append("## Most frequent findings\n")
    lines.append("| Rule | Count |")
    lines.append("|---|---:|")
    for rule_id, count in list(report.counts_by_rule().items())[:15]:
        lines.append(f"| {rule_id} | {count} |")
    lines.append("")

    lines.append("## Findings by category\n")
    lines.append("| Category | Count |")
    lines.append("|---|---:|")
    for category, count in report.counts_by_category().items():
        lines.append(f"| {category} | {count} |")
    lines.append("")

    lines.append("## Compliance mapping\n")
    lines.append("| Framework | Relevance | Findings |")
    lines.append("|---|---|---:|")
    framework_counts: Dict[str, int] = {}
    for result in report.results:
        for finding in result.findings:
            for framework in _compliance_for(finding):
                framework_counts[framework] = framework_counts.get(framework, 0) + 1
    for framework, relevance in COMPLIANCE_MAP:
        lines.append(f"| {framework} | {relevance} | {framework_counts.get(framework, 0)} |")
    lines.append("")
    lines.append("> This mapping is indicative only. It is not a certification or legal advice; "
                 "confirm clause-level applicability with your compliance team.\n")

    lines.append("## Top priority actions\n")
    priority = []
    for result in report.results:
        for finding in result.findings:
            if finding.severity.value in ("HIGH", "MEDIUM"):
                priority.append((finding.severity.rank, result.risk_score.score, result.target, finding))
    priority.sort(key=lambda item: (-item[0], -item[1]))
    seen = set()
    for _rank, _score, target, finding in priority[:12]:
        key = (finding.rule_id, target)
        if key in seen:
            continue
        seen.add(key)
        action = finding.suggested_header or finding.recommendation.split("\n")[0]
        lines.append(f"- **{finding.rule_id}** ({finding.severity.value}) on `{target}`: {action}")
    if not priority:
        lines.append("- No high or medium findings.")
    lines.append("")

    lines.append("## Methodology\n")
    lines.append("Passive, read-only inspection of HTTP responses. Findings express likelihoods with an explicit "
                 "confidence level; no exploitation was attempted. Sensitive values are redacted in this report.\n")
    lines.append("---")
    lines.append(f"_{FOOTER_TEXT.replace(chr(10), '  ' + chr(10))}_")
    return "\n".join(lines)


def render_executive_html(report: Report) -> str:
    """Self-contained executive report (HTML) derived from the Markdown rollup."""
    counts = report.counts_by_severity()
    total = max(report.total_findings(), 1)
    parts = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        "<title>Cache-Control Analyzer — Executive Summary</title>",
        "<style>",
        "body{font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;margin:2rem;background:#0f1115;color:#e6e6e6;max-width:1000px}",
        "h1,h2{color:#5dade2} .card{background:#1b1e26;border-radius:8px;padding:1rem 1.5rem;display:inline-block;margin:0 1rem 1rem 0}",
        ".card h3{margin:0;font-size:.8rem;color:#9aa5b1;text-transform:uppercase}.card p{margin:.25rem 0 0;font-size:1.6rem;font-weight:700}",
        "table{border-collapse:collapse;width:100%;margin:1rem 0;background:#1b1e26;border-radius:8px;overflow:hidden}",
        "th,td{padding:.5rem .75rem;border-bottom:1px solid #2a2f3a;text-align:left}th{color:#9aa5b1;font-size:.8rem;text-transform:uppercase}",
        ".bar{height:14px;border-radius:7px;background:#2a2f3a;overflow:hidden}.bar span{display:block;height:100%}",
        "footer{margin-top:3rem;color:#9aa5b1;font-size:.85rem;border-top:1px solid #2a2f3a;padding-top:1rem}",
        "@media print{body{background:#fff;color:#000}h1,h2{color:#000}.card,table{background:#fff;border:1px solid #ccc}}",
        "</style></head><body>",
        "<h1>Cache-Control Analyzer — Executive Summary</h1>",
        f"<p>Generated {datetime.fromtimestamp(report.generated_at, tz=timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} &middot; v{escape_html(__version__)}</p>",
        "<div>",
        f'<div class="card"><h3>Targets</h3><p>{len(report.results)}</p></div>',
        f'<div class="card"><h3>Findings</h3><p>{report.total_findings()}</p></div>',
        f'<div class="card"><h3>Overall risk</h3><p>{report.overall_risk.value}</p></div>',
        f'<div class="card"><h3>Max score</h3><p>{report.overall_score}</p></div>',
        "</div>",
        "<h2>Severity distribution</h2>",
    ]
    for sev_name in _SEVERITY_ORDER:
        color = SEVERITY_HTML_COLORS[sev_name]
        width = round(100 * counts[sev_name] / total)
        parts.append(
            f"<p>{sev_name} &mdash; {counts[sev_name]}</p><div class=\"bar\"><span style=\"width:{width}%;background:{color}\"></span></div>"
        )

    parts.append("<h2>Risk by host</h2><table><tr><th>Host</th><th>Targets</th><th>Findings</th><th>HIGH</th><th>Max score</th></tr>")
    for host, data in sorted(_rollup(report).items(), key=lambda kv: (-kv[1]["max_score"], kv[0])):
        parts.append(
            f"<tr><td>{escape_html(host)}</td><td>{data['targets']}</td><td>{data['findings']}</td>"
            f"<td>{data['high']}</td><td>{data['max_score']}</td></tr>"
        )
    parts.append("</table>")

    parts.append("<h2>Most frequent findings</h2><table><tr><th>Rule</th><th>Count</th></tr>")
    for rule_id, count in list(report.counts_by_rule().items())[:15]:
        parts.append(f"<tr><td>{escape_html(rule_id)}</td><td>{count}</td></tr>")
    parts.append("</table>")

    parts.append("<h2>Compliance mapping</h2><table><tr><th>Framework</th><th>Relevance</th><th>Findings</th></tr>")
    framework_counts: Dict[str, int] = {}
    for result in report.results:
        for finding in result.findings:
            for framework in _compliance_for(finding):
                framework_counts[framework] = framework_counts.get(framework, 0) + 1
    for framework, relevance in COMPLIANCE_MAP:
        parts.append(
            f"<tr><td>{escape_html(framework)}</td><td>{escape_html(relevance)}</td>"
            f"<td>{framework_counts.get(framework, 0)}</td></tr>"
        )
    parts.append("</table>")
    parts.append("<p><em>Mapping is indicative only; it is not a certification or legal advice.</em></p>")

    parts.append("<h2>Top priority actions</h2><ul>")
    priority = []
    for result in report.results:
        for finding in result.findings:
            if finding.severity.value in ("HIGH", "MEDIUM"):
                priority.append((finding.severity.rank, result.risk_score.score, result.target, finding))
    priority.sort(key=lambda item: (-item[0], -item[1]))
    seen = set()
    for _rank, _score, target, finding in priority[:12]:
        key = (finding.rule_id, target)
        if key in seen:
            continue
        seen.add(key)
        action = finding.suggested_header or finding.recommendation.split("\n")[0]
        parts.append(
            f"<li><strong>{escape_html(finding.rule_id)}</strong> ({finding.severity.value}) on "
            f"<code>{escape_html(target)}</code>: {escape_html(action)}</li>"
        )
    if not priority:
        parts.append("<li>No high or medium findings.</li>")
    parts.append("</ul>")

    parts.append(
        "<footer>Passive, read-only analysis; findings express likelihoods with explicit confidence. "
        f"Created by {escape_html(__author__)} &middot; <a href=\"{__support_url__}\">Support</a></footer>"
    )
    parts.append("</body></html>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Summary + dispatcher
# ---------------------------------------------------------------------------

def render_summary(report: Report) -> Dict[str, Any]:
    """Compact machine-readable summary."""
    counts = report.counts_by_severity()
    return {
        "targets": len(report.results),
        "findings": report.total_findings(),
        "counts": counts,
        "overall_risk": report.overall_risk.value,
        "overall_score": report.overall_score,
        "by_rule": report.counts_by_rule(),
        "by_category": report.counts_by_category(),
    }


RENDERERS: Dict[str, Callable[[Report], str]] = {
    "text": render_text,
    "json": render_json,
    "csv": render_csv,
    "html": render_html,
    "markdown": render_markdown,
    "md": render_markdown,
    "sarif": render_sarif,
    "junit": render_junit,
    "ndjson": render_ndjson,
    "ecs": render_ecs,
    "cef": render_cef,
    "syslog": render_syslog,
    "github": render_github,
    "executive-html": render_executive_html,
    "executive-markdown": render_executive_markdown,
}

FORMAT_EXTENSIONS = {
    "text": "txt", "json": "json", "csv": "csv", "html": "html", "markdown": "md", "md": "md",
    "sarif": "sarif", "junit": "xml", "ndjson": "ndjson", "ecs": "json", "cef": "cef",
    "syslog": "log", "github": "txt", "executive-html": "html", "executive-markdown": "md",
}


def render_report(report: Report, fmt: str) -> str:
    fmt = fmt.lower()
    renderer = RENDERERS.get(fmt)
    if renderer is None:
        raise ValueError(f"Unsupported format: {fmt}")
    return renderer(report)
