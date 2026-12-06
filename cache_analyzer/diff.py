"""
Baseline and regression diffing.

Answers the question "did this deploy make caching worse?" by comparing
two reports (or a baseline against a fresh scan).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cache_analyzer.models import Finding, Report, Severity

Key = Tuple[str, str]


@dataclass
class DiffEntry:
    target: str
    rule_id: str
    status: str  # new | fixed | changed | unchanged
    before: Optional[Finding] = None
    after: Optional[Finding] = None

    @property
    def severity(self) -> str:
        finding = self.after or self.before
        return finding.severity.value if finding else "INFORMATIONAL"


@dataclass
class ReportDiff:
    entries: List[DiffEntry] = field(default_factory=list)
    score_deltas: Dict[str, Tuple[int, int]] = field(default_factory=dict)
    new_targets: List[str] = field(default_factory=list)
    removed_targets: List[str] = field(default_factory=list)
    # Unchanged pairs are always counted, even when their entries are not listed.
    unchanged_count: int = 0

    def by_status(self, status: str) -> List[DiffEntry]:
        return [entry for entry in self.entries if entry.status == status]

    @property
    def new(self) -> List[DiffEntry]:
        return self.by_status("new")

    @property
    def fixed(self) -> List[DiffEntry]:
        return self.by_status("fixed")

    @property
    def changed(self) -> List[DiffEntry]:
        return self.by_status("changed")

    def has_regression(self, min_severity: Severity = Severity.MEDIUM, score_delta: int = 10) -> bool:
        for entry in self.new + self.changed:
            after = entry.after
            if after is None:
                continue
            before = entry.before
            worsened = before is None or after.severity.rank > before.severity.rank
            if worsened and after.severity.rank >= min_severity.rank:
                return True
        for _target, (before_score, after_score) in self.score_deltas.items():
            if after_score - before_score >= score_delta:
                return True
        return False

    def summary(self) -> Dict[str, Any]:
        return {
            "new": len(self.new),
            "fixed": len(self.fixed),
            "changed": len(self.changed),
            "unchanged": self.unchanged_count,
            "new_targets": self.new_targets,
            "removed_targets": self.removed_targets,
            "score_deltas": {target: {"before": before, "after": after, "delta": after - before}
                             for target, (before, after) in self.score_deltas.items()},
        }


def _index(report: Report) -> Dict[Key, Finding]:
    index: Dict[Key, Finding] = {}
    for result in report.results:
        for finding in result.findings:
            index[(result.target, finding.rule_id)] = finding
    return index


def diff_reports(before: Report, after: Report, *, include_unchanged: bool = False) -> ReportDiff:
    """Compare two reports and classify each (target, rule) pair."""
    diff = ReportDiff()
    before_index, after_index = _index(before), _index(after)

    before_targets = {result.target for result in before.results}
    after_targets = {result.target for result in after.results}
    diff.new_targets = sorted(after_targets - before_targets)
    diff.removed_targets = sorted(before_targets - after_targets)

    for key in sorted(set(before_index) | set(after_index)):
        old, new = before_index.get(key), after_index.get(key)
        if old is None and new is not None:
            status = "new"
        elif old is not None and new is None:
            status = "fixed"
        elif old is not None and new is not None:
            status = "changed" if (old.severity != new.severity or old.confidence != new.confidence) else "unchanged"
        else:  # pragma: no cover - impossible
            continue
        if status == "unchanged":
            diff.unchanged_count += 1
            if not include_unchanged:
                continue
        diff.entries.append(DiffEntry(target=key[0], rule_id=key[1], status=status, before=old, after=new))

    before_scores = {result.target: result.risk_score.score for result in before.results}
    for result in after.results:
        if result.target in before_scores:
            diff.score_deltas[result.target] = (before_scores[result.target], result.risk_score.score)
    return diff


def diff_from_json(before_json: str, after_json: str, *, include_unchanged: bool = False) -> ReportDiff:
    return diff_reports(
        Report.model_validate_json(before_json),
        Report.model_validate_json(after_json),
        include_unchanged=include_unchanged,
    )


def render_diff_text(diff: ReportDiff) -> str:
    lines = ["Cache-Control Analyzer diff"]
    summary = diff.summary()
    lines.append(
        f"new={summary['new']} fixed={summary['fixed']} changed={summary['changed']} unchanged={summary['unchanged']}"
    )
    for entry in diff.entries:
        marker = {"new": "+", "fixed": "-", "changed": "~", "unchanged": "="}[entry.status]
        detail = ""
        if entry.status == "changed" and entry.before and entry.after:
            detail = f" ({entry.before.severity.value} -> {entry.after.severity.value})"
        lines.append(f"{marker} [{entry.severity}] {entry.rule_id} {entry.target}{detail}")
    for target, (before, after) in sorted(diff.score_deltas.items()):
        if before != after:
            lines.append(f"score {target}: {before} -> {after} ({after - before:+d})")
    return "\n".join(lines)


def render_diff_markdown(diff: ReportDiff) -> str:
    summary = diff.summary()
    lines = ["# Cache-Control Analyzer diff\n"]
    lines.append(f"- **New findings:** {summary['new']}")
    lines.append(f"- **Fixed findings:** {summary['fixed']}")
    lines.append(f"- **Changed findings:** {summary['changed']}")
    lines.append(f"- **Unchanged findings:** {summary['unchanged']}")
    regression = diff.has_regression()
    lines.append(f"- **Regression:** {'yes' if regression else 'no'}\n")

    for title, entries in (("New findings", diff.new), ("Changed findings", diff.changed), ("Fixed findings", diff.fixed)):
        if not entries:
            continue
        lines.append(f"## {title}\n")
        lines.append("| Severity | Rule | Target | Title |")
        lines.append("|---|---|---|---|")
        for entry in entries:
            finding = entry.after or entry.before
            lines.append(f"| {entry.severity} | {entry.rule_id} | `{entry.target}` | {finding.title if finding else ''} |")
        lines.append("")

    changed_scores = {t: v for t, v in diff.score_deltas.items() if v[0] != v[1]}
    if changed_scores:
        lines.append("## Risk score changes\n")
        lines.append("| Target | Before | After | Delta |")
        lines.append("|---|---:|---:|---:|")
        for target, (before, after) in sorted(changed_scores.items()):
            lines.append(f"| `{target}` | {before} | {after} | {after - before:+d} |")
        lines.append("")
    return "\n".join(lines)


def render_diff_json(diff: ReportDiff) -> str:
    payload = {
        "summary": diff.summary(),
        "regression": diff.has_regression(),
        "entries": [
            {
                "target": entry.target,
                "rule_id": entry.rule_id,
                "status": entry.status,
                "severity": entry.severity,
                "before": entry.before.model_dump(mode="json") if entry.before else None,
                "after": entry.after.model_dump(mode="json") if entry.after else None,
            }
            for entry in diff.entries
        ],
    }
    return json.dumps(payload, indent=2)


def render_diff(diff: ReportDiff, fmt: str = "text") -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_diff_json(diff)
    if fmt in ("markdown", "md"):
        return render_diff_markdown(diff)
    return render_diff_text(diff)
