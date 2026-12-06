"""
Modular rule engine for Cache-Control Analyzer.

Rules live in themed modules and register themselves through the
``@rule`` decorator in :mod:`cache_analyzer.rules.base`. Importing this
package loads every module, so ``run_all_rules`` sees the full registry.

Rule ID ranges (kept stable across releases so findings can be tracked):

    CCA-001 .. CCA-009   sensitive_content.py   (sensitivity x cache risk)
    CCA-010 .. CCA-019   cache_control.py       (directive-level issues)
    CCA-020 .. CCA-029   cdn.py                 (CDN / shared-cache headers)
    CCA-030 .. CCA-039   cookies.py             (cookie-aware analysis)
    CCA-040 .. CCA-049   authentication.py      (RFC 9111 §3.5 auth heuristics)
    CCA-050 .. CCA-059   freshness.py           (lifetimes, validators, staleness)
    CCA-060 .. CCA-069   vary.py                (Vary and cache keys)
    CCA-070 .. CCA-079   directives.py          (directive coverage)
    CCA-080 .. CCA-089   cache_status.py        (Cache-Status and observed hits)
    CCA-090 .. CCA-099   targeted.py            (targeted / vendor cache control)
    CCA-100 .. CCA-109   cors.py                (CORS x cache)
    CCA-110 .. CCA-119   security_headers.py    (security headers x cache)
    CCA-120 .. CCA-129   browser.py             (browser cache, service workers)
    CCA-130 .. CCA-139   cookie_depth.py        (cookie depth)
    CCA-140 .. CCA-149   status.py, redirects.py(status codes and redirects)
    CCA-150 .. CCA-159   conditional.py         (304 handling; needs probe)
    CCA-160 .. CCA-169   auth_diff.py           (auth differential; needs probe)
    CCA-170 .. CCA-179   body_content.py        (body PII / secrets / structure)
    CCA-180 .. CCA-189   probe_rules.py         (HEAD / re-check probes)
    POL-###              policy-as-code violations (user-defined)
    CUSTOM-###           custom rules (user-defined)
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from cache_analyzer.context import AnalysisContext
from cache_analyzer.models import Finding
from cache_analyzer.rules import (
    auth_diff,
    authentication,
    body_content,
    browser,
    cache_control,
    cache_status,
    cdn,
    conditional,
    cookie_depth,
    cookies,
    cors,
    directives,
    freshness,
    probe_rules,
    redirects,
    security_headers,
    sensitive_content,
    status,
    targeted,
    vary,
)
from cache_analyzer.rules.base import (
    RuleMeta,
    all_rules,
    build_finding,
    get_rule,
    register_external,
    rule,
    rule_ids,
    run_rules,
)

RULE_MODULES = (
    sensitive_content,
    cache_control,
    cdn,
    cookies,
    authentication,
    freshness,
    vary,
    directives,
    cache_status,
    targeted,
    cors,
    security_headers,
    browser,
    cookie_depth,
    status,
    redirects,
    conditional,
    auth_diff,
    body_content,
    probe_rules,
)


def run_all_rules(
    context: AnalysisContext,
    *,
    disabled: Iterable[str] = (),
    severity_overrides: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Run every registered rule against the given context and merge results."""
    findings = run_rules(context, disabled=disabled, severity_overrides=severity_overrides)

    seen = set()
    unique: List[Finding] = []
    for finding in findings:
        # Guard against accidental rule-id collisions across modules.
        dedupe_key = (finding.rule_id, tuple(finding.evidence))
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        unique.append(finding)

    unique.sort(key=lambda f: (-f.severity.rank, f.rule_id))
    return unique


__all__ = [
    "RULE_MODULES",
    "RuleMeta",
    "all_rules",
    "build_finding",
    "get_rule",
    "register_external",
    "rule",
    "rule_ids",
    "run_all_rules",
    "run_rules",
]
