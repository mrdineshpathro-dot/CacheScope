"""
Rule engine core: registration, metadata, and execution.

Rules are plain functions decorated with :func:`rule`. The decorator stores
the rule's metadata (ID, title, severity, CWE/RFC references, remediation
text) in a single registry, so documentation, the ``rules`` command, SARIF
output and the engine itself can never drift apart.

A rule function receives an :class:`~cache_analyzer.context.AnalysisContext`
and returns one of:

* ``None`` / ``False`` -- the rule did not fire
* a ``dict`` of :class:`~cache_analyzer.models.Finding` field overrides
* a ``Finding`` or a list of ``Finding`` objects
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from cache_analyzer.logger import get_logger
from cache_analyzer.models import Confidence, Finding, SensitivityLevel, Severity

logger = get_logger()

# --- Reference constants ---------------------------------------------------
RFC9110 = "https://www.rfc-editor.org/rfc/rfc9110"
RFC9111 = "https://www.rfc-editor.org/rfc/rfc9111"
RFC9111_AUTH = "https://www.rfc-editor.org/rfc/rfc9111#section-3.5"
RFC9111_FRESHNESS = "https://www.rfc-editor.org/rfc/rfc9111#section-4.2"
RFC9111_STORING = "https://www.rfc-editor.org/rfc/rfc9111#section-3"
RFC9111_VARY = "https://www.rfc-editor.org/rfc/rfc9111#section-4.1"
RFC9111_VALIDATION = "https://www.rfc-editor.org/rfc/rfc9111#section-4.3"
RFC9211 = "https://www.rfc-editor.org/rfc/rfc9211"
RFC9213 = "https://www.rfc-editor.org/rfc/rfc9213"
RFC9110_CORS = "https://www.rfc-editor.org/rfc/rfc9110#section-12.5"
MDN_CC = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control"
MDN_VARY = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary"
OWASP_WSTG_CACHE = (
    "https://owasp.org/www-project-web-security-testing-guide/v42/"
    "4-Web_Application_Security_Testing/04-Authentication_Testing/"
    "06-Testing_for_Browser_Cache_Weaknesses"
)
CWE524 = "CWE-524"  # Use of Cache Containing Sensitive Information
CWE525 = "CWE-525"  # Use of Web Browser Cache Containing Sensitive Information
CWE200 = "CWE-200"  # Exposure of Sensitive Information
CWE359 = "CWE-359"  # Exposure of Private Personal Information
CWE598 = "CWE-598"  # Use of GET Request Method With Sensitive Query Strings

SENSITIVE_LEVELS = (SensitivityLevel.MEDIUM, SensitivityLevel.HIGH)
ALL_SENSITIVE_LEVELS = (SensitivityLevel.LOW, SensitivityLevel.MEDIUM, SensitivityLevel.HIGH)


@dataclass(frozen=True)
class RuleMeta:
    """Static metadata for one rule."""

    rule_id: str
    title: str
    category: str
    default_severity: str
    description: str = ""
    why_it_matters: str = ""
    recommendation: str = ""
    affected_headers: Tuple[str, ...] = ()
    cwe: Tuple[str, ...] = ()
    references: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    suggested_header: Optional[str] = None
    default_confidence: str = "MEDIUM"
    since: str = "2.0"
    deprecated: bool = False
    replacement: Optional[str] = None
    probe: Optional[str] = None

    @property
    def severity(self) -> Severity:
        return Severity(self.default_severity)


_RULES: Dict[str, RuleMeta] = {}
_FUNCS: Dict[str, Callable] = {}
_ORDER: List[str] = []


def _sev(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    text = str(value).upper()
    if text == "INFO":
        text = "INFORMATIONAL"
    return Severity(text)


def _conf(value: Any) -> Confidence:
    if isinstance(value, Confidence):
        return value
    return Confidence(str(value).upper())


def rule(
    rule_id: str,
    title: str,
    category: str,
    severity: Any,
    *,
    description: str = "",
    why: str = "",
    rec: str = "",
    headers: Sequence[str] = (),
    cwe: Sequence[str] = (),
    refs: Sequence[str] = (),
    tags: Sequence[str] = (),
    suggested: Optional[str] = None,
    confidence: Any = Confidence.MEDIUM,
    since: str = "2.0",
    deprecated: bool = False,
    replacement: Optional[str] = None,
    probe: Optional[str] = None,
) -> Callable:
    """Register a rule function and its metadata."""

    def decorator(fn: Callable) -> Callable:
        if rule_id in _RULES:
            raise ValueError(f"Duplicate rule id: {rule_id}")
        meta = RuleMeta(
            rule_id=rule_id,
            title=title,
            category=category,
            default_severity=_sev(severity).value,
            description=description,
            why_it_matters=why,
            recommendation=rec,
            affected_headers=tuple(headers),
            cwe=tuple(cwe),
            references=tuple(refs),
            tags=tuple(tags),
            suggested_header=suggested,
            default_confidence=_conf(confidence).value,
            since=since,
            deprecated=deprecated,
            replacement=replacement,
            probe=probe,
        )
        _RULES[rule_id] = meta
        _FUNCS[rule_id] = fn
        _ORDER.append(rule_id)
        fn.rule_id = rule_id  # type: ignore[attr-defined]
        fn.meta = meta  # type: ignore[attr-defined]
        return fn

    return decorator


def build_finding(rule_id: str, **over: Any) -> Finding:
    """Create a Finding from registered metadata plus per-hit overrides."""
    meta = _RULES[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=_sev(over.get("severity", meta.default_severity)),
        confidence=_conf(over.get("confidence", meta.default_confidence)),
        title=over.get("title", meta.title),
        description=over.get("description", meta.description),
        evidence=list(over.get("evidence", [])),
        affected_headers=list(over.get("affected_headers", meta.affected_headers)),
        why_it_matters=over.get("why_it_matters", meta.why_it_matters),
        recommendation=over.get("recommendation", meta.recommendation),
        category=meta.category,
        cwe=list(meta.cwe),
        references=list(meta.references),
        tags=list(meta.tags),
        suggested_header=over.get("suggested_header", meta.suggested_header),
        probe=over.get("probe", meta.probe),
    )


def all_rules() -> List[RuleMeta]:
    """All registered rules, in registration order."""
    return [_RULES[rid] for rid in _ORDER]


def get_rule(rule_id: str) -> Optional[RuleMeta]:
    """Look up a rule by ID (case-insensitive; ``"1"`` and ``"cca-1"`` also work)."""
    if not rule_id:
        return None
    key = rule_id.strip().upper()
    if key in _RULES:
        return _RULES[key]
    if key.startswith("CCA-"):
        key = key[4:]
    if key.isdigit():
        return _RULES.get(f"CCA-{key.zfill(3)}")
    return None


def rule_ids() -> List[str]:
    return list(_ORDER)


def register_external(meta: RuleMeta, fn: Callable) -> None:
    """Register a plugin / custom rule at runtime."""
    _RULES[meta.rule_id] = meta
    _FUNCS[meta.rule_id] = fn
    if meta.rule_id not in _ORDER:
        _ORDER.append(meta.rule_id)


def run_rules(
    ctx: Any,
    *,
    disabled: Iterable[str] = (),
    severity_overrides: Optional[Dict[str, Any]] = None,
) -> List[Finding]:
    """Execute every registered rule against ``ctx``."""
    disabled_set = set(disabled or ())
    overrides = {k: _sev(v) for k, v in (severity_overrides or {}).items()}
    findings: List[Finding] = []
    for rid in _ORDER:
        if rid in disabled_set:
            continue
        meta = _RULES[rid]
        if meta.probe and not ctx.has_probe(meta.probe):
            continue
        try:
            result = _FUNCS[rid](ctx)
        except Exception as exc:  # noqa: BLE001 - a broken rule must not kill a scan
            logger.warning("Rule %s raised %s: %s", rid, type(exc).__name__, exc)
            continue
        if not result:
            continue
        items = result if isinstance(result, list) else [result]
        for item in items:
            if isinstance(item, Finding):
                finding = item
            elif isinstance(item, dict):
                finding = build_finding(rid, **item)
            else:
                continue
            if rid in overrides:
                finding.severity = overrides[rid]
            findings.append(finding)
    return findings


# --- Small helpers shared by rule modules ----------------------------------

def cc_evidence(ctx: Any) -> List[str]:
    policy = ctx.cache_policy
    if policy.raw_cache_control:
        return [f"Cache-Control: {policy.raw_cache_control}"]
    return ["Cache-Control: (missing)"]


def sens_evidence(ctx: Any, limit: int = 6) -> List[str]:
    return list(ctx.sensitivity.reasons[:limit])


def header_evidence(ctx: Any, *names: str) -> List[str]:
    out = []
    for name in names:
        value = ctx.response.get_header(name)
        out.append(f"{name}: {value if value is not None else '(missing)'}")
    return out
