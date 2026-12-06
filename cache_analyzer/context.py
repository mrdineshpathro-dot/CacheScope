"""
Shared analysis context passed to every rule.

Kept in its own module (rather than `models.py` or `analyzer.py`) to
avoid circular imports between the rule engine, the scoring module,
and the analyzer orchestrator.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from cache_analyzer.models import (
    BodyScan,
    CachePolicy,
    HttpRequest,
    HttpResponse,
    ProbeResult,
    SensitivityAssessment,
    SensitivityLevel,
    VendorInfo,
)
from cache_analyzer.utils.dates import now_utc


@dataclass
class AnalysisContext:
    """Bundles everything a rule needs in order to produce findings."""

    response: HttpResponse
    cache_policy: CachePolicy
    sensitivity: SensitivityAssessment
    request: Optional[HttpRequest] = None
    probes: List[ProbeResult] = field(default_factory=list)
    body_scan: Optional[BodyScan] = None
    vendor: Optional[VendorInfo] = None
    now: datetime = field(default_factory=now_utc)
    options: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.request is None and self.response.request is not None:
            self.request = self.response.request

    # --- convenience accessors used by rules -----------------------------
    @property
    def evidence(self):
        return self.cache_policy.evidence

    @property
    def policy(self) -> CachePolicy:
        return self.cache_policy

    @property
    def is_sensitive(self) -> bool:
        return self.sensitivity.level in (SensitivityLevel.MEDIUM, SensitivityLevel.HIGH)

    @property
    def is_highly_sensitive(self) -> bool:
        return self.sensitivity.level == SensitivityLevel.HIGH

    @property
    def is_any_sensitive(self) -> bool:
        return self.sensitivity.level != SensitivityLevel.NONE

    @property
    def has_auth(self) -> bool:
        return self.response.has_authorization_header()

    def header(self, name: str) -> Optional[str]:
        return self.response.get_header(name)

    def req_header(self, name: str) -> Optional[str]:
        return self.request.get_header(name) if self.request else None

    def has_probe(self, name: str) -> bool:
        return any(p.name == name and p.ok for p in self.probes)

    def probe(self, name: str) -> Optional[ProbeResult]:
        for p in self.probes:
            if p.name == name:
                return p
        return None

    def probe_response(self, name: str, index: int = 0) -> Optional[HttpResponse]:
        p = self.probe(name)
        if not p or index >= len(p.responses):
            return None
        return p.responses[index]
