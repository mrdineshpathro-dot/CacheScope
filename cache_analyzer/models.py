"""
Typed data models for Cache-Control Analyzer.

All structured data that flows through the analyzer is represented with
Pydantic models so that it can be validated, serialized, and reported
on consistently (JSON, CSV, HTML, Markdown, SARIF, ...).

Model map
---------
``HttpRequest``  -> what we sent (method, headers, cookies)
``HttpResponse`` -> what we got (headers, body, redirect chain, probes)
``CachePolicy``  -> normalized caching semantics + freshness + edge evidence
``Finding``      -> one rule result, with CWE/RFC references and a fingerprint
``RiskScore``    -> explainable 0-100 score with per-factor breakdown
``AnalysisResult``/``Report`` -> per-target and multi-target containers
"""
from __future__ import annotations

import enum
import hashlib
import time
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from cache_analyzer import __version__


class Severity(str, enum.Enum):
    """Severity levels used across the rule engine."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFORMATIONAL"

    @property
    def rank(self) -> int:
        order = {
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return order[self]


class Confidence(str, enum.Enum):
    """Confidence levels for a given finding."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {"HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class SensitivityLevel(str, enum.Enum):
    """Likelihood that a response contains sensitive content."""

    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"

    @property
    def rank(self) -> int:
        return {"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}[self.value]


class CookieInfo(BaseModel):
    """Parsed representation of a single Set-Cookie header value."""

    name: str
    raw: str
    secure: bool = False
    http_only: bool = False
    same_site: Optional[str] = None
    max_age: Optional[int] = None
    expires: Optional[str] = None
    domain: Optional[str] = None
    path: Optional[str] = None

    def looks_session_related(self) -> bool:
        lowered = self.name.lower()
        keywords = (
            "session",
            "sess",
            "auth",
            "token",
            "jwt",
            "sid",
            "login",
            "user",
            "account",
            "csrf",
            "xsrf",
            "remember",
        )
        return any(k in lowered for k in keywords)

    @property
    def is_deletion(self) -> bool:
        return self.max_age == 0


class HttpRequest(BaseModel):
    """The request that produced a response (request-side context for rules)."""

    method: str = "GET"
    url: str = ""
    headers: Dict[str, str] = Field(default_factory=dict)
    cookies: Dict[str, str] = Field(default_factory=dict)

    def get_header(self, name: str) -> Optional[str]:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return None

    def has_header(self, name: str) -> bool:
        return self.get_header(name) is not None

    @property
    def has_authorization(self) -> bool:
        return self.has_header("authorization")

    @property
    def has_cookie(self) -> bool:
        return bool(self.cookies) or self.has_header("cookie")


class CacheStatusEntry(BaseModel):
    """One cache entry from an RFC 9111 ``Cache-Status`` header field."""

    cache_name: str = ""
    params: Dict[str, str] = Field(default_factory=dict)

    def has(self, name: str) -> bool:
        return name.lower() in self.params

    def value(self, name: str) -> Optional[str]:
        return self.params.get(name.lower())

    @property
    def hit(self) -> bool:
        return self.has("hit")

    @property
    def miss(self) -> bool:
        return self.has("miss")

    @property
    def stale(self) -> bool:
        return self.has("stale")

    @property
    def ttl(self) -> Optional[int]:
        raw = self.value("ttl")
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    def describe(self) -> str:
        bits = []
        for key in ("hit", "miss", "stale", "collapsed-forwarding"):
            if self.has(key):
                bits.append(key)
        ttl = self.ttl
        if ttl is not None:
            bits.append(f"ttl={ttl}")
        for key in ("fwd", "stored", "reserved"):
            if self.has(key):
                bits.append(f"{key}={self.value(key)}")
        name = self.cache_name or "unnamed-cache"
        return f"{name} ({', '.join(bits) or 'no parameters'})"


class CacheEvidence(BaseModel):
    """Observed (not inferred) evidence about who served the response."""

    state: str = "unknown"  # hit | miss | stale | unknown
    shared: bool = False  # a shared cache / proxy is in the path
    sources: List[str] = Field(default_factory=list)
    age: Optional[int] = None
    ttl: Optional[int] = None
    details: List[str] = Field(default_factory=list)

    @property
    def is_hit(self) -> bool:
        return self.state == "hit"

    @property
    def is_stale(self) -> bool:
        return self.state == "stale"


class Freshness(BaseModel):
    """Computed freshness lifetime for the response (RFC 9111 §4.2)."""

    lifetime: Optional[int] = None
    source: str = "none"  # max-age | s-maxage | expires | heuristic | none
    age: Optional[int] = None
    remaining: Optional[int] = None
    is_fresh: Optional[bool] = None
    heuristic: bool = False
    notes: List[str] = Field(default_factory=list)


class CachePolicy(BaseModel):
    """Normalized representation of an HTTP response's caching policy."""

    raw_cache_control: Optional[str] = None
    directives: Dict[str, Optional[str]] = Field(default_factory=dict)
    duplicate_directives: List[str] = Field(default_factory=list)

    pragma: Optional[str] = None
    expires: Optional[str] = None
    date: Optional[str] = None
    age: Optional[int] = None
    etag: Optional[str] = None
    vary: Optional[str] = None
    last_modified: Optional[str] = None

    # Targeted / vendor cache-control headers.
    surrogate_control: Optional[str] = None
    cdn_cache_control: Optional[str] = None
    cloudflare_cdn_cache_control: Optional[str] = None
    targeted_cache_control: Optional[str] = None
    surrogate_key: Optional[str] = None
    x_cache_key: Optional[str] = None
    cf_edge_cache: Optional[str] = None
    x_accel_expires: Optional[str] = None
    x_proxy_cache: Optional[str] = None

    # Standardized and vendor cache-status fields.
    cache_status: List[CacheStatusEntry] = Field(default_factory=list)
    proxy_status: Optional[str] = None

    evidence: CacheEvidence = Field(default_factory=CacheEvidence)
    freshness: Freshness = Field(default_factory=Freshness)

    def has_directive(self, name: str) -> bool:
        return name.lower() in self.directives

    def directive_value(self, name: str) -> Optional[str]:
        return self.directives.get(name.lower())

    def directive_int(self, name: str) -> Optional[int]:
        val = self.directive_value(name)
        if val is None:
            return None
        try:
            return int(str(val).strip().strip('"'))
        except (TypeError, ValueError):
            return None

    def max_age_seconds(self) -> Optional[int]:
        return self.directive_int("max-age")

    def s_maxage_seconds(self) -> Optional[int]:
        return self.directive_int("s-maxage")

    def swr_seconds(self) -> Optional[int]:
        return self.directive_int("stale-while-revalidate")

    def sie_seconds(self) -> Optional[int]:
        return self.directive_int("stale-if-error")

    def vary_tokens(self) -> List[str]:
        if not self.vary:
            return []
        return [token.strip().lower() for token in self.vary.split(",") if token.strip()]

    def vary_has(self, token: str) -> bool:
        return token.lower() in self.vary_tokens()

    @property
    def is_public(self) -> bool:
        return self.has_directive("public")

    @property
    def is_private(self) -> bool:
        return self.has_directive("private")

    @property
    def is_no_store(self) -> bool:
        return self.has_directive("no-store")

    @property
    def is_no_cache(self) -> bool:
        return self.has_directive("no-cache")

    @property
    def is_immutable(self) -> bool:
        return self.has_directive("immutable")

    @property
    def must_revalidate(self) -> bool:
        return self.has_directive("must-revalidate")

    @property
    def proxy_revalidate(self) -> bool:
        return self.has_directive("proxy-revalidate")

    @property
    def shared_cache_permitted(self) -> bool:
        """Heuristic: could a shared cache (proxy/CDN) legally store this?"""
        if self.is_no_store:
            return False
        if self.is_private and self.s_maxage_seconds() is None:
            return False
        if self.is_public:
            return True
        if self.s_maxage_seconds() is not None:
            return True
        if self.cdn_cache_control or self.surrogate_control or self.cloudflare_cdn_cache_control:
            return True
        if self.targeted_cache_control:
            return True
        if self.raw_cache_control is None:
            # No explicit Cache-Control header -- many caches default to
            # heuristic freshness for cacheable status codes.
            return True
        return False

    @property
    def browser_cache_permitted(self) -> bool:
        if self.is_no_store:
            return False
        if self.max_age_seconds() is not None or self.is_public or self.is_private:
            return True
        if self.expires:
            return True
        return self.raw_cache_control is None


class RedirectHop(BaseModel):
    """A single hop in a redirect chain."""

    url: str
    status_code: int
    headers: Dict[str, str] = Field(default_factory=dict)


class HttpResponse(BaseModel):
    """Normalized HTTP response used as analyzer input."""

    url: str
    final_url: Optional[str] = None
    status_code: int = 0
    http_version: Optional[str] = None
    reason: Optional[str] = None
    headers: Dict[str, str] = Field(default_factory=dict)
    raw_header_lines: List[str] = Field(default_factory=list)
    body: Optional[str] = None
    body_truncated: bool = False
    body_sha256: Optional[str] = None
    body_length: Optional[int] = None
    content_type: Optional[str] = None
    content_length: Optional[int] = None
    server: Optional[str] = None
    response_time_seconds: Optional[float] = None
    redirect_chain: List[RedirectHop] = Field(default_factory=list)
    tls_version: Optional[str] = None
    tls_cipher: Optional[str] = None
    cookies: List[CookieInfo] = Field(default_factory=list)
    source: str = "url"  # url | raw_response | headers_file | json | har | burp | zap | curl | postman | openapi | replay
    request: Optional[HttpRequest] = None
    vantage: Optional[str] = None
    warnings: List[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _derive_from_headers(self) -> HttpResponse:
        """Fill derived fields from the raw headers when they were not supplied.

        This keeps the model self-consistent no matter how it was built
        (live fetch, parser, hand-written JSON fixture, HAR import): cookies,
        content type, content length, server and final URL always reflect the
        header block.
        """
        from cache_analyzer.utils.http import guess_content_length, guess_content_type, parse_all_cookies

        if self.final_url is None:
            self.final_url = self.url
        if not self.cookies and self.get_header("set-cookie") is not None:
            self.cookies = parse_all_cookies(self.headers)
        if self.content_type is None:
            self.content_type = guess_content_type(self.headers)
        if self.content_length is None:
            self.content_length = guess_content_length(self.headers, self.body)
        if self.server is None:
            self.server = self.get_header("server")
        return self

    def get_header(self, name: str) -> Optional[str]:
        """Case-insensitive header lookup."""
        name_lower = name.lower()
        for key, value in self.headers.items():
            if key.lower() == name_lower:
                return value
        return None

    def has_header(self, name: str) -> bool:
        return self.get_header(name) is not None

    def has_set_cookie(self) -> bool:
        return bool(self.cookies) or self.get_header("set-cookie") is not None

    def has_authorization_header(self) -> bool:
        """True when the *request* carried Authorization.

        Offline fixtures sometimes place Authorization in the response
        header block; that is accepted as a fallback so existing captures
        and tests keep working.
        """
        if self.request is not None and self.request.has_authorization:
            return True
        return self.get_header("authorization") is not None

    def strip_body(self) -> HttpResponse:
        """Return a copy without the body but with its hash and length."""
        clone = self.model_copy(deep=True)
        if clone.body is not None:
            if clone.body_sha256 is None:
                clone.body_sha256 = hashlib.sha256(clone.body.encode("utf-8", "replace")).hexdigest()
            if clone.body_length is None:
                clone.body_length = len(clone.body.encode("utf-8", "replace"))
        clone.body = None
        return clone


class ProbeResult(BaseModel):
    """Outcome of an optional multi-request probe (auth diff, 304, re-check...)."""

    name: str
    ok: bool = True
    summary: str = ""
    error: Optional[str] = None
    responses: List[HttpResponse] = Field(default_factory=list)
    data: Dict[str, Any] = Field(default_factory=dict)


class Finding(BaseModel):
    """A single structured finding produced by a rule."""

    rule_id: str
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    evidence: List[str] = Field(default_factory=list)
    affected_headers: List[str] = Field(default_factory=list)
    why_it_matters: str = ""
    recommendation: str = ""
    category: str = "general"
    cwe: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)
    suggested_header: Optional[str] = None
    fingerprint: Optional[str] = None
    suppressed: bool = False
    suppression_reason: Optional[str] = None
    probe: Optional[str] = None

    @field_validator("severity", mode="before")
    @classmethod
    def _coerce_severity(cls, value: Any) -> Any:
        if isinstance(value, str):
            return {"INFO": "INFORMATIONAL", "INFORMATIONAL": "INFORMATIONAL"}.get(value.upper(), value.upper())
        return value

    def compute_fingerprint(self, target: str) -> str:
        """Stable identity for a finding on a target (used for diff/dedupe)."""
        material = "|".join(
            [self.rule_id, target, self.title, ",".join(sorted(self.affected_headers))]
        )
        return hashlib.sha256(material.encode("utf-8")).hexdigest()[:16]


class RuleResult(BaseModel):
    """Return value of an individual rule function."""

    findings: List[Finding] = Field(default_factory=list)


class ScanMetadata(BaseModel):
    """Metadata describing the context of a scan/analysis run."""

    tool: str = "Cache-Control Analyzer"
    version: str = __version__
    scanned_at: float = Field(default_factory=time.time)
    mode: str = "url"
    insecure_tls: bool = False
    followed_redirects: bool = False
    max_redirects: int = 5
    timeout_seconds: float = 10.0
    user_agent: Optional[str] = None
    body_analysis_enabled: bool = False
    max_body_bytes: int = 0
    profile: Optional[str] = None
    auth_profile: Optional[str] = None
    scope: Optional[str] = None
    engine: str = "sync"
    probes: List[str] = Field(default_factory=list)


class SensitivitySignal(BaseModel):
    """One weighted input to the sensitivity assessment."""

    name: str
    weight: int
    reason: str


class SensitivityAssessment(BaseModel):
    """Result of the sensitive-content heuristic engine."""

    level: SensitivityLevel = SensitivityLevel.NONE
    confidence: Confidence = Confidence.LOW
    reasons: List[str] = Field(default_factory=list)
    signals: List[SensitivitySignal] = Field(default_factory=list)
    score: int = 0


class PiiMatch(BaseModel):
    """A category of personal data / secret found in a response body."""

    kind: str
    count: int = 0
    samples: List[str] = Field(default_factory=list)
    severity: str = "MEDIUM"


class BodyScan(BaseModel):
    """Outcome of scanning a response body for PII, secrets and structure."""

    scanned_bytes: int = 0
    truncated: bool = False
    pii: List[PiiMatch] = Field(default_factory=list)
    structured: List[str] = Field(default_factory=list)
    reasons: List[str] = Field(default_factory=list)
    score: int = 0

    @property
    def has_pii(self) -> bool:
        return bool(self.pii)

    @property
    def has_secrets(self) -> bool:
        return any(match.kind in {"jwt", "api_key", "aws_key", "private_key", "bearer_token"} for match in self.pii)

    def kinds(self) -> List[str]:
        return [match.kind for match in self.pii]


class VendorInfo(BaseModel):
    """Fingerprint of the CDN / proxy / origin stack serving the response."""

    name: str = "unknown"
    category: str = "unknown"  # cdn | proxy | origin | unknown
    confidence: Confidence = Confidence.LOW
    evidence: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)
    detected: List[str] = Field(default_factory=list)


class ScoreFactor(BaseModel):
    """One explainable contribution to the numeric risk score."""

    name: str
    value: float = 0.0
    weight: float = 0.0
    contribution: float = 0.0
    explanation: str = ""


class RiskScore(BaseModel):
    """Explainable 0-100 risk score for a single target."""

    score: int = 0
    rating: str = "INFORMATIONAL"
    factors: List[ScoreFactor] = Field(default_factory=list)
    formula: str = "score = round(sum(contributions)), capped at 100"


class AnalysisResult(BaseModel):
    """Full result of analyzing a single HTTP response."""

    target: str
    response: HttpResponse
    cache_policy: CachePolicy
    sensitivity: SensitivityAssessment
    findings: List[Finding] = Field(default_factory=list)
    risk_level: Severity = Severity.INFO
    metadata: ScanMetadata = Field(default_factory=ScanMetadata)
    risk_score: RiskScore = Field(default_factory=RiskScore)
    vendor: VendorInfo = Field(default_factory=VendorInfo)
    probes: List[ProbeResult] = Field(default_factory=list)
    body_scan: Optional[BodyScan] = None
    suppressed_findings: List[Finding] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts

    def rule_ids(self) -> List[str]:
        return [f.rule_id for f in self.findings]


class Report(BaseModel):
    """Top-level report, potentially covering multiple analysis results."""

    generated_at: float = Field(default_factory=time.time)
    tool: str = "Cache-Control Analyzer"
    version: str = __version__
    results: List[AnalysisResult] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @property
    def overall_risk(self) -> Severity:
        if not self.results:
            return Severity.INFO
        return max((r.risk_level for r in self.results), key=lambda s: s.rank)

    @property
    def overall_score(self) -> int:
        if not self.results:
            return 0
        return max(r.risk_score.score for r in self.results)

    def total_findings(self) -> int:
        return sum(len(r.findings) for r in self.results)

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for r in self.results:
            for f in r.findings:
                counts[f.severity.value] += 1
        return counts

    def counts_by_rule(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for r in self.results:
            for f in r.findings:
                counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))

    def counts_by_category(self) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for r in self.results:
            for f in r.findings:
                counts[f.category] = counts.get(f.category, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
