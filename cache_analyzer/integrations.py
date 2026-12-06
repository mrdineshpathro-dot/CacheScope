"""
Outbound integrations: chat/webhook alerts and issue-tracker export.

Nothing here is required for a scan; every integration is opt-in and
fails soft (a failed webhook is logged, never raised into the scan).
"""
from __future__ import annotations

import json
import shutil
import subprocess
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.diff import ReportDiff
from cache_analyzer.logger import get_logger
from cache_analyzer.models import Report, Severity
from cache_analyzer.utils.validators import validate_url

logger = get_logger()

USER_AGENT = f"CacheControlAnalyzer/{__version__}"


def _post_json(url: str, payload: Any, timeout: float = 10.0, headers: Optional[Dict[str, str]] = None) -> bool:
    try:
        validate_url(url)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Webhook URL rejected: %s", exc)
        return False
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT, **(headers or {})},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - URL validated above
            return 200 <= response.status < 300
    except Exception as exc:  # noqa: BLE001
        logger.warning("Webhook delivery failed (%s): %s", url, exc)
        return False


@dataclass
class Alert:
    title: str
    text: str
    severity: str = "MEDIUM"
    fields: Dict[str, Any] = None  # type: ignore[assignment]
    url: str = ""

    def __post_init__(self) -> None:
        self.fields = self.fields or {}

    def to_dict(self) -> Dict[str, Any]:
        return {"title": self.title, "text": self.text, "severity": self.severity, "fields": self.fields, "url": self.url}


def alert_from_diff(diff: ReportDiff) -> List[Alert]:
    alerts: List[Alert] = []
    for entry in diff.new + diff.changed:
        finding = entry.after
        if finding is None:
            continue
        alerts.append(
            Alert(
                title=f"{entry.status.upper()} finding {entry.rule_id}",
                text=f"{finding.title} on {entry.target}",
                severity=finding.severity.value,
                fields={"target": entry.target, "rule": entry.rule_id, "status": entry.status},
            )
        )
    for target, (before, after) in diff.score_deltas.items():
        if after - before >= 10:
            alerts.append(
                Alert(
                    title="Risk score increased",
                    text=f"{target}: {before} -> {after}",
                    severity="HIGH" if after >= 70 else "MEDIUM",
                    fields={"target": target, "before": before, "after": after},
                )
            )
    return alerts


def send_slack(webhook: str, alerts: List[Alert]) -> bool:
    blocks = []
    for alert in alerts[:20]:
        emoji = {"HIGH": ":red_circle:", "MEDIUM": ":large_orange_diamond:", "LOW": ":large_blue_circle:"}.get(
            alert.severity, ":white_circle:"
        )
        fields = " ".join(f"*{k}*: {v}" for k, v in alert.fields.items())
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": f"{emoji} *{alert.title}*\n{alert.text}\n{fields}"}})
    return _post_json(webhook, {"text": f"Cache-Control Analyzer: {len(alerts)} alert(s)", "blocks": blocks})


def send_discord(webhook: str, alerts: List[Alert]) -> bool:
    colors = {"HIGH": 0xE74C3C, "MEDIUM": 0xF39C12, "LOW": 0x3498DB, "INFORMATIONAL": 0x95A5A6}
    embeds = [
        {
            "title": alert.title,
            "description": alert.text,
            "color": colors.get(alert.severity, 0x95A5A6),
            "fields": [{"name": k, "value": str(v), "inline": True} for k, v in alert.fields.items()],
        }
        for alert in alerts[:10]
    ]
    return _post_json(webhook, {"content": f"Cache-Control Analyzer: {len(alerts)} alert(s)", "embeds": embeds})


def send_teams(webhook: str, alerts: List[Alert]) -> bool:
    facts = [{"name": alert.title, "value": f"{alert.text} ({alert.severity})"} for alert in alerts[:20]]
    payload = {
        "@type": "MessageCard",
        "@context": "https://schema.org/extensions",
        "summary": "Cache-Control Analyzer alerts",
        "themeColor": "D9534F" if any(a.severity == "HIGH" for a in alerts) else "F0AD4E",
        "sections": [{"activityTitle": f"Cache-Control Analyzer: {len(alerts)} alert(s)", "facts": facts}],
    }
    return _post_json(webhook, payload)


def send_webhook(webhook: str, alerts: List[Alert], headers: Optional[Dict[str, str]] = None) -> bool:
    return _post_json(webhook, {"tool": "cache-control-analyzer", "version": __version__, "alerts": [a.to_dict() for a in alerts]}, headers=headers)


CHANNELS = {"slack": send_slack, "discord": send_discord, "teams": send_teams, "webhook": send_webhook}


def notify(channel: str, webhook: str, alerts: List[Alert], headers: Optional[Dict[str, str]] = None) -> bool:
    if not alerts:
        return True
    sender = CHANNELS.get(channel.lower())
    if sender is None:
        raise ValueError(f"Unknown channel '{channel}'. Available: {', '.join(CHANNELS)}")
    if channel.lower() == "webhook":
        return sender(webhook, alerts, headers)  # type: ignore[call-arg]
    return sender(webhook, alerts)  # type: ignore[call-arg]


# ---------------------------------------------------------------------------
# Issue-tracker export
# ---------------------------------------------------------------------------

def issue_body(target: str, finding) -> str:
    lines = [
        f"**Target:** `{target}`",
        f"**Rule:** {finding.rule_id} — {finding.title}",
        f"**Severity:** {finding.severity.value} (confidence {finding.confidence.value})",
        "",
        finding.description,
        "",
    ]
    if finding.evidence:
        lines += ["**Evidence**", "```", *finding.evidence, "```", ""]
    if finding.suggested_header:
        lines += [f"**Suggested header:** `{finding.suggested_header}`", ""]
    if finding.recommendation:
        lines += ["**Recommendation**", finding.recommendation, ""]
    if finding.references:
        lines += ["**References**", *[f"- {ref}" for ref in finding.references]]
    lines += ["", f"_Reported by Cache-Control Analyzer v{__version__} (fingerprint `{finding.fingerprint or finding.rule_id}`)._"]
    return "\n".join(lines)


def export_github_issues(
    report: Report,
    repo: str,
    *,
    min_severity: str = "HIGH",
    labels: Optional[List[str]] = None,
    dry_run: bool = True,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Create GitHub issues through the ``gh`` CLI, deduplicated by fingerprint."""
    if not dry_run and shutil.which("gh") is None:
        raise RuntimeError("The GitHub CLI ('gh') is required for --create; install it or use --dry-run.")
    threshold = Severity(min_severity.upper()).rank
    planned: List[Dict[str, Any]] = []
    seen = set()
    for result in report.results:
        for finding in result.findings:
            if finding.severity.rank < threshold:
                continue
            fingerprint = finding.fingerprint or finding.rule_id
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            title = f"[{finding.severity.value}] {finding.rule_id}: {finding.title} ({result.target})"
            planned.append(
                {
                    "title": title,
                    "body": issue_body(result.target, finding),
                    "labels": labels or ["security", "caching"],
                    "fingerprint": fingerprint,
                    "target": result.target,
                }
            )
            if len(planned) >= limit:
                break
        if len(planned) >= limit:
            break

    if dry_run:
        return planned

    created: List[Dict[str, Any]] = []
    for issue in planned:
        command = ["gh", "issue", "create", "--repo", repo, "--title", issue["title"], "--body", issue["body"]]
        for label in issue["labels"]:
            command += ["--label", label]
        try:
            completed = subprocess.run(command, capture_output=True, text=True, timeout=30, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("gh issue create failed: %s", exc)
            continue
        if completed.returncode == 0:
            issue["url"] = completed.stdout.strip()
            created.append(issue)
        else:
            logger.warning("gh issue create failed: %s", completed.stderr.strip())
    return created


def export_jira_webhook(webhook: str, report: Report, project_key: str, *, min_severity: str = "HIGH") -> bool:
    """Send findings to a Jira Automation / webhook bridge as JSON."""
    threshold = Severity(min_severity.upper()).rank
    issues = [
        {
            "fields": {
                "project": {"key": project_key},
                "summary": f"{finding.rule_id}: {finding.title} ({result.target})",
                "description": issue_body(result.target, finding),
                "issuetype": {"name": "Bug"},
                "labels": ["cache-control-analyzer", finding.severity.value.lower()],
            }
        }
        for result in report.results
        for finding in result.findings
        if finding.severity.rank >= threshold
    ]
    if not issues:
        return True
    return _post_json(webhook, {"issues": issues})


def export_linear_webhook(webhook: str, report: Report, team_id: str, *, min_severity: str = "HIGH") -> bool:
    threshold = Severity(min_severity.upper()).rank
    payload = {
        "teamId": team_id,
        "issues": [
            {
                "title": f"{finding.rule_id}: {finding.title}",
                "description": issue_body(result.target, finding),
                "priority": {"HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(finding.severity.value, 4),
            }
            for result in report.results
            for finding in result.findings
            if finding.severity.rank >= threshold
        ],
    }
    if not payload["issues"]:
        return True
    return _post_json(webhook, payload)
