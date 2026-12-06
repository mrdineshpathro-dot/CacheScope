"""
Sensitive-content heuristics, confidence calibration, and the risk score.

IMPORTANT: this module never claims certainty. URL patterns, headers,
request context, and (optionally) a capped amount of body text are
combined into a *likelihood* with an associated confidence level. Callers
must present these as heuristics, not confirmed facts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cache_analyzer.models import (
    AnalysisResult,
    BodyScan,
    CachePolicy,
    Confidence,
    Finding,
    HttpRequest,
    HttpResponse,
    RiskScore,
    ScoreFactor,
    SensitivityAssessment,
    SensitivityLevel,
    SensitivitySignal,
    Severity,
)

# Heuristic URL path indicators. These never *prove* authentication or
# sensitivity on their own -- they only raise or lower a likelihood score.
_SENSITIVE_PATH_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"/account(s)?(/|$|\?)", re.I), "URL path suggests an account page"),
    (re.compile(r"/profile(/|$|\?)", re.I), "URL path suggests a user profile page"),
    (re.compile(r"/dashboard(/|$|\?)", re.I), "URL path suggests a dashboard"),
    (re.compile(r"/settings(/|$|\?)", re.I), "URL path suggests a settings page"),
    (re.compile(r"/admin(istrator)?(/|$|\?)", re.I), "URL path suggests an administrative interface"),
    (re.compile(r"/user(s)?(/|$|\?)", re.I), "URL path suggests user-specific content"),
    (re.compile(r"/session(s)?(/|$|\?)", re.I), "URL path suggests session-related content"),
    (re.compile(r"/api/me(/|$|\?)", re.I), "URL path suggests an authenticated 'current user' API endpoint"),
    (re.compile(r"/auth(entication)?(/|$|\?)", re.I), "URL path suggests an authentication-related endpoint"),
    (re.compile(r"/login(/|$|\?)", re.I), "URL path suggests a login page"),
    (re.compile(r"/logout(/|$|\?)", re.I), "URL path suggests a logout endpoint"),
    (re.compile(r"/password-?reset(/|$|\?)", re.I), "URL path suggests a password-reset flow"),
    (re.compile(r"/reset-?password(/|$|\?)", re.I), "URL path suggests a password-reset flow"),
    (re.compile(r"/otp(/|$|\?)", re.I), "URL path suggests an OTP / one-time-passcode flow"),
    (re.compile(r"/mfa(/|$|\?)", re.I), "URL path suggests a multi-factor authentication flow"),
    (re.compile(r"/billing(/|$|\?)", re.I), "URL path suggests billing/financial content"),
    (re.compile(r"/invoice(s)?(/|$|\?)", re.I), "URL path suggests invoice/financial content"),
    (re.compile(r"/token(s)?(/|$|\?)", re.I), "URL path suggests token-related content"),
    (re.compile(r"/checkout(/|$|\?)", re.I), "URL path suggests a checkout/payment flow"),
    (re.compile(r"/payment(s)?(/|$|\?)", re.I), "URL path suggests payment content"),
    (re.compile(r"/order(s)?(/|$|\?)", re.I), "URL path suggests order history"),
    (re.compile(r"/graphql(/|$|\?)", re.I), "URL path suggests a GraphQL endpoint (often authenticated)"),
]

# Body/content keyword indicators (only used when body analysis is enabled
# and a body is present). Matching is case-insensitive and capped to a
# configurable prefix of the body for performance/safety.
_SENSITIVE_BODY_KEYWORDS = [
    "password",
    "two-factor",
    "one-time code",
    "one time passcode",
    "otp",
    "verification code",
    "security code",
    "sign out",
    "log out",
    "my account",
    "my profile",
    "welcome back",
    "api_key",
    "api key",
    "session_id",
    "csrf",
    "authorization code",
    "social security",
    "ssn",
    "credit card",
    "account number",
]

_API_CONTENT_TYPES = ("application/json", "application/xml", "application/vnd.api+json")

_IDENTITY_HEADERS = (
    "x-user-id",
    "x-account-id",
    "x-authenticated-user",
    "x-auth-user",
    "x-remote-user",
    "x-forwarded-user",
    "www-authenticate",
)

_REQUEST_ID_HEADERS = ("x-request-id", "x-correlation-id", "x-trace-id", "x-amzn-trace-id")

_STATIC_EXTENSIONS = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif",
    ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webm", ".pdf",
)
_STATIC_PREFIXES = re.compile(r"/(static|assets|public|dist|build|cdn|img|images|media)(/|$)", re.I)


@dataclass
class SensitivityProfile:
    """Organization-specific sensitivity signals loaded from a config file."""

    path_patterns: List[Tuple[re.Pattern, str]] = field(default_factory=list)
    body_keywords: List[str] = field(default_factory=list)
    identity_headers: List[str] = field(default_factory=list)
    public_prefixes: List[re.Pattern] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SensitivityProfile:
        profile = cls()
        for entry in data.get("paths", []) or []:
            if isinstance(entry, str):
                profile.path_patterns.append((re.compile(entry, re.I), f"URL path matches custom pattern {entry}"))
            elif isinstance(entry, dict) and entry.get("pattern"):
                reason = entry.get("reason") or f"URL path matches custom pattern {entry['pattern']}"
                profile.path_patterns.append((re.compile(entry["pattern"], re.I), reason))
        profile.body_keywords = [str(k).lower() for k in (data.get("keywords") or [])]
        profile.identity_headers = [str(h).lower() for h in (data.get("identity_headers") or [])]
        for prefix in data.get("public_prefixes", []) or []:
            profile.public_prefixes.append(re.compile(str(prefix), re.I))
        return profile


def _url_for(response: HttpResponse) -> str:
    return response.final_url or response.url


def assess_sensitivity(
    response: HttpResponse,
    body_analysis_enabled: bool = False,
    *,
    request: Optional[HttpRequest] = None,
    body_scan: Optional[BodyScan] = None,
    profile: Optional[SensitivityProfile] = None,
) -> SensitivityAssessment:
    """Produce a heuristic sensitivity assessment for an HTTP response.

    This NEVER asserts that sensitive data exists. It aggregates weighted
    signals into a LOW/MEDIUM/HIGH likelihood plus a confidence level, and
    records every contributing reason so the report can explain itself.
    """
    reasons: List[str] = []
    signals: List[SensitivitySignal] = []
    score = 0
    request = request or response.request
    url = _url_for(response)

    def add(name: str, weight: int, reason: str) -> None:
        nonlocal score
        score += weight
        reasons.append(reason)
        signals.append(SensitivitySignal(name=name, weight=weight, reason=reason))

    # --- URL heuristics -------------------------------------------------
    path_hits = 0
    patterns = list(_SENSITIVE_PATH_PATTERNS)
    if profile:
        patterns.extend(profile.path_patterns)
    for pattern, reason in patterns:
        if pattern.search(response.url) or (response.final_url and pattern.search(response.final_url)):
            path_hits += 1
            if path_hits <= 3:
                add("url_path", 2, reason)
            else:
                reasons.append(reason)

    lowered_path = url.split("?", 1)[0].lower()
    public_prefixes = list(profile.public_prefixes) if profile else []
    if lowered_path.endswith(_STATIC_EXTENSIONS):
        add("static_asset", -3, "URL path has a static-asset extension (less likely to be user-specific)")
    elif _STATIC_PREFIXES.search(lowered_path) or any(p.search(lowered_path) for p in public_prefixes):
        add("static_prefix", -2, "URL path is under a static/public prefix (less likely to be user-specific)")

    # --- Auth signals -----------------------------------------------------
    if request is not None and request.has_authorization:
        add("request_authorization", 3, "Request included an Authorization header")
    elif response.get_header("authorization") is not None:
        add("response_authorization", 3, "Authorization header present in the captured header block")

    if response.has_set_cookie():
        session_cookies = [c for c in response.cookies if c.looks_session_related()]
        if session_cookies:
            names = ", ".join(c.name for c in session_cookies)
            add("session_cookie", 3, f"Session/auth-like cookie(s) present: {names}")
        elif response.cookies:
            add("set_cookie", 1, "Set-Cookie header present")

    if request is not None and request.has_cookie:
        add("request_cookie", 1, "Request carried a Cookie header (response may be session-influenced)")

    # --- Identity / tracing headers --------------------------------------
    identity_headers = list(_IDENTITY_HEADERS)
    if profile:
        identity_headers.extend(profile.identity_headers)
    for header in identity_headers:
        value = response.get_header(header)
        if value:
            add("identity_header", 2, f"Response carries identity header '{header}'")
            break
    for header in _REQUEST_ID_HEADERS:
        if response.get_header(header):
            add("request_id_header", 1, f"Response carries a request-correlation header '{header}'")
            break

    # --- Status code --------------------------------------------------
    if response.status_code in (401, 403):
        add("auth_status", 1, f"HTTP {response.status_code} suggests an authentication/authorization boundary")
    elif response.status_code == 200 and path_hits:
        add("ok_on_sensitive_path", 1, "Endpoint returned 200 OK while matching a sensitive URL pattern")

    # --- Content-Type --------------------------------------------------
    if response.content_type:
        ct = response.content_type.lower()
        if any(ct.startswith(api_ct) for api_ct in _API_CONTENT_TYPES):
            add("api_content_type", 1, f"Content-Type '{response.content_type}' suggests an API response")

    # --- Optional body heuristics ---------------------------------------
    strong_body_signal = False
    if body_analysis_enabled and response.body:
        lowered = response.body.lower()
        keywords = list(_SENSITIVE_BODY_KEYWORDS)
        if profile:
            keywords.extend(profile.body_keywords)
        body_hits = [kw for kw in keywords if kw in lowered]
        if body_hits:
            sample = ", ".join(sorted(set(body_hits))[:5])
            add("body_keywords", min(len(body_hits), 4), f"Response body contains sensitive-sounding keywords: {sample}")
        if body_scan is not None and body_scan.score > 0:
            add("body_scan", min(body_scan.score, 4), "Body scan surfaced personal-data, secret, or sensitive-structure signals")
            strong_body_signal = body_scan.has_pii or body_scan.has_secrets
            reasons.extend(body_scan.reasons[:4])

    score = max(score, 0)

    # --- Translate score into level/confidence --------------------------
    if score >= 7:
        level = SensitivityLevel.HIGH
        confidence = Confidence.MEDIUM if path_hits <= 1 and not strong_body_signal else Confidence.HIGH
    elif score >= 4:
        level = SensitivityLevel.MEDIUM
        confidence = Confidence.MEDIUM
    elif score >= 1:
        level = SensitivityLevel.LOW
        confidence = Confidence.LOW
    else:
        level = SensitivityLevel.NONE
        confidence = Confidence.LOW

    if not reasons:
        reasons.append("No sensitive-content indicators were detected by the available heuristics.")

    return SensitivityAssessment(
        level=level,
        confidence=confidence,
        reasons=reasons,
        signals=signals,
        score=score,
    )


def compute_risk_level(findings: List[Finding]) -> Severity:
    """Overall risk level for a result is the highest finding severity."""
    if not findings:
        return Severity.INFO
    return max((f.severity for f in findings), key=lambda s: s.rank)


_SEVERITY_BASE = {Severity.HIGH: 50.0, Severity.MEDIUM: 28.0, Severity.LOW: 12.0, Severity.INFO: 2.0}
_SEVERITY_EXTRA = {Severity.HIGH: 5.0, Severity.MEDIUM: 3.0, Severity.LOW: 1.0, Severity.INFO: 0.0}
_EXTRA_CAP = {Severity.HIGH: 15.0, Severity.MEDIUM: 12.0, Severity.LOW: 5.0, Severity.INFO: 0.0}
_CONFIDENCE_MULT = {Confidence.HIGH: 1.0, Confidence.MEDIUM: 0.9, Confidence.LOW: 0.75}
_SENSITIVITY_BONUS = {
    SensitivityLevel.HIGH: 15.0,
    SensitivityLevel.MEDIUM: 8.0,
    SensitivityLevel.LOW: 3.0,
    SensitivityLevel.NONE: 0.0,
}


def rating_for_score(score: int) -> str:
    """Map a 0-100 score to a rating label (HIGH >= 70, MEDIUM >= 40, LOW >= 15)."""
    if score >= 70:
        return Severity.HIGH.value
    if score >= 40:
        return Severity.MEDIUM.value
    if score >= 15:
        return Severity.LOW.value
    return Severity.INFO.value


def compute_risk_score(
    findings: Sequence[Finding],
    sensitivity: SensitivityAssessment,
    policy: CachePolicy,
) -> RiskScore:
    """Explainable 0-100 risk score.

    The score is the sum of six transparent factors. It never replaces the
    severity label -- it ranks targets and enables trending and thresholds.
    """
    factors: List[ScoreFactor] = []
    active = [f for f in findings if not f.suppressed]

    if active:
        top = max(active, key=lambda f: (f.severity.rank, f.confidence.rank))
        base = _SEVERITY_BASE[top.severity] * _CONFIDENCE_MULT[top.confidence]
        factors.append(
            ScoreFactor(
                name="top_finding",
                value=float(top.severity.rank),
                weight=_CONFIDENCE_MULT[top.confidence],
                contribution=round(base, 1),
                explanation=f"Highest finding {top.rule_id} is {top.severity.value} at {top.confidence.value} confidence",
            )
        )
        extras = [f for f in active if f is not top]
        extra_total = 0.0
        caps = _EXTRA_CAP
        used = {sev: 0.0 for sev in Severity}
        for finding in extras:
            add = _SEVERITY_EXTRA[finding.severity]
            room = caps[finding.severity] - used[finding.severity]
            if room <= 0:
                continue
            step = min(add, room)
            used[finding.severity] += step
            extra_total += step
        if extra_total:
            factors.append(
                ScoreFactor(
                    name="additional_findings",
                    value=float(len(extras)),
                    weight=1.0,
                    contribution=round(extra_total, 1),
                    explanation=f"{len(extras)} additional finding(s) add context",
                )
            )
    else:
        factors.append(ScoreFactor(name="top_finding", contribution=0.0, explanation="No active findings"))

    sens_bonus = _SENSITIVITY_BONUS[sensitivity.level]
    if sens_bonus:
        factors.append(
            ScoreFactor(
                name="sensitivity",
                value=float(sensitivity.level.rank),
                weight=1.0,
                contribution=sens_bonus,
                explanation=f"Sensitivity likelihood is {sensitivity.level.value} (score {sensitivity.score})",
            )
        )

    is_sensitive = sensitivity.level != SensitivityLevel.NONE
    if is_sensitive and policy.shared_cache_permitted:
        factors.append(
            ScoreFactor(
                name="shared_exposure",
                value=1.0,
                weight=10.0,
                contribution=10.0,
                explanation="Policy appears to permit storage by shared caches",
            )
        )
    if is_sensitive and policy.evidence.is_hit:
        factors.append(
            ScoreFactor(
                name="observed_cache_hit",
                value=1.0,
                weight=10.0,
                contribution=10.0,
                explanation="Edge headers report the response was served from a cache",
            )
        )

    lifetime = policy.freshness.lifetime
    if is_sensitive:
        if policy.is_no_store:
            factors.append(ScoreFactor(name="freshness", value=0.0, weight=-10.0, contribution=-10.0,
                                       explanation="no-store removes the exposure window"))
        elif lifetime is not None:
            if lifetime > 86400:
                bonus = 8.0
            elif lifetime > 3600:
                bonus = 5.0
            elif lifetime > 300:
                bonus = 2.0
            else:
                bonus = 0.0
            if bonus:
                factors.append(
                    ScoreFactor(
                        name="freshness",
                        value=float(lifetime),
                        weight=1.0,
                        contribution=bonus,
                        explanation=f"Freshness lifetime of {lifetime}s widens the exposure window",
                    )
                )

    total = sum(f.contribution for f in factors)
    score = int(round(max(0.0, min(100.0, total))))
    return RiskScore(score=score, rating=rating_for_score(score), factors=factors)


# Rule IDs whose claim is specifically about shared-cache exposure; an
# observed cache HIT raises confidence in these.
_SHARED_EXPOSURE_RULES = {
    "CCA-001", "CCA-002", "CCA-020", "CCA-030", "CCA-085", "CCA-087",
    "CCA-090", "CCA-091", "CCA-092", "CCA-096", "CCA-100", "CCA-101",
    "CCA-103", "CCA-130", "CCA-138", "CCA-170", "CCA-171", "CCA-179",
}


def calibrate_confidence(
    findings: List[Finding],
    policy: CachePolicy,
    body_scan: Optional[BodyScan] = None,
    probes: Optional[Sequence[Any]] = None,
) -> List[str]:
    """Adjust finding confidence using observed evidence. Returns notes."""
    notes: List[str] = []
    evidence = policy.evidence
    bump = {Confidence.LOW: Confidence.MEDIUM, Confidence.MEDIUM: Confidence.HIGH}

    if evidence.is_hit:
        changed = []
        for finding in findings:
            if finding.rule_id in _SHARED_EXPOSURE_RULES and finding.confidence in bump:
                finding.confidence = bump[finding.confidence]
                changed.append(finding.rule_id)
        if changed:
            notes.append(
                "Edge headers report a cache HIT; confidence raised for shared-exposure findings: "
                + ", ".join(sorted(set(changed)))
            )

    if body_scan is not None and (body_scan.has_pii or body_scan.has_secrets):
        for finding in findings:
            if finding.rule_id in {"CCA-170", "CCA-171", "CCA-179"}:
                finding.confidence = Confidence.HIGH
        notes.append("Body scan found personal data or secrets; body-content findings set to HIGH confidence.")

    for probe in probes or ():
        if getattr(probe, "name", "") == "auth_diff" and getattr(probe, "ok", False):
            if probe.data.get("identity_dependent"):
                for finding in findings:
                    if finding.rule_id in {"CCA-001", "CCA-002", "CCA-030", "CCA-161"}:
                        finding.confidence = Confidence.HIGH
                notes.append("Auth differential shows the response is identity-dependent; confidence raised.")
    return notes


def summarize(result: AnalysisResult) -> Dict[str, Any]:
    """Small dict summary used by the API, watch mode and storage."""
    return {
        "target": result.target,
        "status_code": result.response.status_code,
        "risk_level": result.risk_level.value,
        "risk_score": result.risk_score.score,
        "findings": len(result.findings),
        "counts": result.counts_by_severity(),
        "cache_control": result.cache_policy.raw_cache_control,
        "vendor": result.vendor.name,
        "sensitivity": result.sensitivity.level.value,
    }
