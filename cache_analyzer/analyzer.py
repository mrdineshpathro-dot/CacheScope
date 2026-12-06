"""
Analyzer orchestration: ties together parsing, sensitivity heuristics,
the rule engine, policy/custom rules, suppressions, and risk scoring into
a single `AnalysisResult`.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from cache_analyzer.body import scan_body
from cache_analyzer.config import AnalyzerConfig
from cache_analyzer.context import AnalysisContext
from cache_analyzer.models import AnalysisResult, HttpResponse, ProbeResult, ScanMetadata
from cache_analyzer.parser import build_cache_policy
from cache_analyzer.rules import build_finding, run_all_rules
from cache_analyzer.scoring import (
    assess_sensitivity,
    calibrate_confidence,
    compute_risk_level,
    compute_risk_score,
)
from cache_analyzer.utils.dates import now_utc
from cache_analyzer.vendors import fingerprint


def analyze_response(
    response: HttpResponse,
    metadata: Optional[ScanMetadata] = None,
    body_analysis_enabled: bool = False,
    *,
    config: Optional[AnalyzerConfig] = None,
    probes: Optional[List[ProbeResult]] = None,
    now: Optional[datetime] = None,
) -> AnalysisResult:
    """Run the full analysis pipeline against a normalized HttpResponse."""
    config = config or AnalyzerConfig()
    metadata = metadata or ScanMetadata()
    metadata.body_analysis_enabled = body_analysis_enabled
    now = now or now_utc()

    cache_policy = build_cache_policy(response.headers, now=now, status_code=response.status_code)
    vendor = fingerprint(response)
    body_scan = scan_body(response) if (body_analysis_enabled and response.body) else None
    sensitivity = assess_sensitivity(
        response,
        body_analysis_enabled=body_analysis_enabled,
        request=response.request,
        body_scan=body_scan,
        profile=config.sensitivity_profile,
    )

    context = AnalysisContext(
        response=response,
        cache_policy=cache_policy,
        sensitivity=sensitivity,
        request=response.request,
        probes=list(probes or []),
        body_scan=body_scan,
        vendor=vendor,
        now=now,
    )

    findings = run_all_rules(
        context,
        disabled=config.disabled_rules,
        severity_overrides=config.severity_overrides,
    )

    # Probes that failed still deserve a visible, informational finding.
    for probe in context.probes:
        if not probe.ok and probe.name == "auth_diff":
            findings.append(build_finding("CCA-168", evidence=[probe.error or "probe failed"]))

    # User-defined rules.
    if config.custom_rules is not None:
        findings.extend(config.custom_rules.evaluate(context))
    if config.policy is not None:
        findings.extend(config.policy.evaluate(context))

    # Suppressions / waivers.
    suppressed: List = []
    if config.suppressions is not None:
        for finding in findings:
            reason = config.suppressions.match(finding, response.url)
            if reason:
                finding.suppressed = True
                finding.suppression_reason = reason
                suppressed.append(finding)

    active = [f for f in findings if not f.suppressed]
    for finding in findings:
        finding.fingerprint = finding.compute_fingerprint(response.url)

    notes = calibrate_confidence(active, cache_policy, body_scan, context.probes)
    risk_level = compute_risk_level(active)
    risk_score = compute_risk_score(active, sensitivity, cache_policy)

    return AnalysisResult(
        target=response.url,
        response=response,
        cache_policy=cache_policy,
        sensitivity=sensitivity,
        findings=active,
        risk_level=risk_level,
        metadata=metadata,
        risk_score=risk_score,
        vendor=vendor,
        probes=context.probes,
        body_scan=body_scan,
        suppressed_findings=suppressed,
        notes=notes,
    )
