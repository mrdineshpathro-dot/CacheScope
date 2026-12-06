"""
Policy-as-code, declarative custom rules, and suppressions.

* :class:`PolicySet` -- required caching per route pattern ("/api/** must be
  no-store"). Violations are reported as ``POL-###`` findings.
* :class:`CustomRuleSet` -- organization-specific checks written in
  YAML/JSON without Python (``CUSTOM-###`` findings).
* :class:`SuppressionSet` -- waivers with owner, reason and expiry.

All three load from JSON, TOML or YAML (see :mod:`cache_analyzer.utils.data`).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from cache_analyzer.models import Confidence, Finding, Severity
from cache_analyzer.utils.data import DataError, as_dict, load_structured
from cache_analyzer.utils.dates import now_utc


def glob_to_regex(pattern: str) -> re.Pattern:
    """Translate a path/URL glob (``*``, ``**``, ``?``) into a regex."""
    out = ["^"]
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern[index : index + 2] == "**":
                out.append(".*")
                index += 2
                continue
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        index += 1
    out.append("$")
    return re.compile("".join(out), re.I)


def _severity(value: Any, default: Severity = Severity.MEDIUM) -> Severity:
    if isinstance(value, Severity):
        return value
    text = str(value or default.value).upper()
    if text == "INFO":
        text = "INFORMATIONAL"
    try:
        return Severity(text)
    except ValueError:
        return default


def _path_of(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    return path


# ---------------------------------------------------------------------------
# Policy-as-code
# ---------------------------------------------------------------------------

@dataclass
class PolicyRule:
    rule_id: str
    name: str
    paths: List[str] = field(default_factory=list)
    hosts: List[str] = field(default_factory=list)
    methods: List[str] = field(default_factory=list)
    require: List[str] = field(default_factory=list)
    require_any: List[str] = field(default_factory=list)
    forbid: List[str] = field(default_factory=list)
    max_age: Optional[int] = None
    max_s_maxage: Optional[int] = None
    severity: Severity = Severity.MEDIUM
    message: str = ""
    recommendation: str = ""
    enabled: bool = True

    def matches(self, url: str, method: str = "GET") -> bool:
        try:
            parts = urlsplit(url)
        except ValueError:
            return False
        host = (parts.hostname or "").lower()
        path = parts.path or "/"
        if self.hosts and not any(glob_to_regex(h).match(host) for h in self.hosts):
            return False
        if self.methods and method.upper() not in {m.upper() for m in self.methods}:
            return False
        if not self.paths:
            return True
        return any(glob_to_regex(p).match(path) or glob_to_regex(p).match(url) for p in self.paths)

    def check(self, policy) -> List[str]:
        problems: List[str] = []
        for directive in self.require:
            if not policy.has_directive(directive):
                problems.append(f"missing required directive '{directive}'")
        if self.require_any and not any(policy.has_directive(d) for d in self.require_any):
            problems.append("none of the accepted directives present: " + ", ".join(self.require_any))
        for directive in self.forbid:
            if policy.has_directive(directive):
                problems.append(f"forbidden directive '{directive}' is present")
        if self.max_age is not None:
            value = policy.max_age_seconds()
            if value is not None and value > self.max_age:
                problems.append(f"max-age={value} exceeds the policy maximum of {self.max_age}")
        if self.max_s_maxage is not None:
            value = policy.s_maxage_seconds()
            if value is not None and value > self.max_s_maxage:
                problems.append(f"s-maxage={value} exceeds the policy maximum of {self.max_s_maxage}")
        return problems


class PolicySet:
    """A collection of :class:`PolicyRule` objects."""

    def __init__(self, rules: Optional[List[PolicyRule]] = None, source: str = ""):
        self.rules = rules or []
        self.source = source

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "") -> PolicySet:
        raw_rules = data.get("rules") if isinstance(data, dict) else data
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise DataError("Policy 'rules' must be a list.")
        rules: List[PolicyRule] = []
        for index, raw in enumerate(raw_rules, 1):
            if not isinstance(raw, dict):
                raise DataError(f"Policy rule #{index} must be a mapping.")
            rules.append(
                PolicyRule(
                    rule_id=str(raw.get("id") or f"POL-{index:03d}"),
                    name=str(raw.get("name") or raw.get("id") or f"Policy rule {index}"),
                    paths=[str(p) for p in (raw.get("paths") or [])],
                    hosts=[str(h) for h in (raw.get("hosts") or [])],
                    methods=[str(m) for m in (raw.get("methods") or [])],
                    require=[str(d) for d in (raw.get("require") or [])],
                    require_any=[str(d) for d in (raw.get("require_any") or [])],
                    forbid=[str(d) for d in (raw.get("forbid") or [])],
                    max_age=int(raw["max_age"]) if raw.get("max_age") is not None else None,
                    max_s_maxage=int(raw["max_s_maxage"]) if raw.get("max_s_maxage") is not None else None,
                    severity=_severity(raw.get("severity")),
                    message=str(raw.get("message") or ""),
                    recommendation=str(raw.get("recommendation") or ""),
                    enabled=bool(raw.get("enabled", True)),
                )
            )
        return cls(rules, source=source)

    @classmethod
    def from_file(cls, path: str) -> PolicySet:
        data = load_structured(path)
        if isinstance(data, dict) and "policy" in data:
            data = data["policy"]
        return cls.from_dict(as_dict(data, "policy file"), source=path)

    def evaluate(self, ctx) -> List[Finding]:
        findings: List[Finding] = []
        method = ctx.request.method if ctx.request else "GET"
        for rule in self.rules:
            if not rule.enabled or not rule.matches(ctx.response.url, method):
                continue
            problems = rule.check(ctx.cache_policy)
            if not problems:
                continue
            suggested = None
            if rule.require:
                suggested = "Cache-Control: " + ", ".join(rule.require)
            elif rule.require_any:
                suggested = "Cache-Control: " + rule.require_any[0]
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    confidence=Confidence.HIGH,
                    title=f"Policy violation: {rule.name}",
                    description=rule.message or f"The response does not satisfy policy rule '{rule.name}'.",
                    evidence=[f"Cache-Control: {ctx.cache_policy.raw_cache_control or '(missing)'}"]
                    + [f"Path: {_path_of(ctx.response.url)}"]
                    + ["Problem: " + p for p in problems],
                    affected_headers=["Cache-Control"],
                    why_it_matters="Policy rules encode the organization's required caching behaviour for this route.",
                    recommendation=rule.recommendation or "Update the response to satisfy the policy, or amend the policy with a documented exception.",
                    category="policy",
                    tags=["policy"],
                    suggested_header=suggested,
                )
            )
        return findings


# ---------------------------------------------------------------------------
# Declarative custom rules
# ---------------------------------------------------------------------------

@dataclass
class CustomRule:
    rule_id: str
    name: str
    severity: Severity = Severity.MEDIUM
    confidence: Confidence = Confidence.MEDIUM
    match: Dict[str, Any] = field(default_factory=dict)
    message: str = ""
    recommendation: str = ""
    suggested_header: Optional[str] = None
    enabled: bool = True

    def matches(self, ctx) -> bool:
        m = self.match
        response = ctx.response
        policy = ctx.cache_policy
        url = response.final_url or response.url

        if "path_regex" in m and not re.search(m["path_regex"], url, re.I):
            return False
        if "status" in m:
            wanted = m["status"] if isinstance(m["status"], list) else [m["status"]]
            if response.status_code not in [int(s) for s in wanted]:
                return False
        if "content_type" in m and (response.content_type or "").lower().find(str(m["content_type"]).lower()) == -1:
            return False
        for header in m.get("headers_present", []) or []:
            if response.get_header(header) is None:
                return False
        for header in m.get("headers_absent", []) or []:
            if response.get_header(header) is not None:
                return False
        for header, pattern in (m.get("header_regex") or {}).items():
            value = response.get_header(header)
            if value is None or not re.search(pattern, value, re.I):
                return False
        for directive in m.get("directives_present", []) or []:
            if not policy.has_directive(directive):
                return False
        for directive in m.get("directives_absent", []) or []:
            if policy.has_directive(directive):
                return False
        if m.get("sensitive") is True and not ctx.is_any_sensitive:
            return False
        if m.get("shared_cacheable") is True and not policy.shared_cache_permitted:
            return False
        if m.get("cache_hit") is True and not ctx.evidence.is_hit:
            return False
        if "body_regex" in m:
            body = response.body or ""
            if not re.search(m["body_regex"], body, re.I):
                return False
        if "max_age_gt" in m:
            value = policy.max_age_seconds()
            if value is None or value <= int(m["max_age_gt"]):
                return False
        return True


class CustomRuleSet:
    def __init__(self, rules: Optional[List[CustomRule]] = None, source: str = ""):
        self.rules = rules or []
        self.source = source

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "") -> CustomRuleSet:
        raw_rules = data.get("rules") if isinstance(data, dict) else data
        if not isinstance(raw_rules, list):
            raise DataError("Custom rules must be a list under 'rules'.")
        rules = []
        for index, raw in enumerate(raw_rules, 1):
            if not isinstance(raw, dict):
                raise DataError(f"Custom rule #{index} must be a mapping.")
            rules.append(
                CustomRule(
                    rule_id=str(raw.get("id") or f"CUSTOM-{index:03d}"),
                    name=str(raw.get("name") or f"Custom rule {index}"),
                    severity=_severity(raw.get("severity")),
                    confidence=Confidence(str(raw.get("confidence", "MEDIUM")).upper()),
                    match=dict(raw.get("match") or {}),
                    message=str(raw.get("message") or ""),
                    recommendation=str(raw.get("recommendation") or ""),
                    suggested_header=raw.get("suggested_header"),
                    enabled=bool(raw.get("enabled", True)),
                )
            )
        return cls(rules, source=source)

    @classmethod
    def from_file(cls, path: str) -> CustomRuleSet:
        return cls.from_dict(as_dict(load_structured(path), "custom rules file"), source=path)

    def evaluate(self, ctx) -> List[Finding]:
        findings = []
        for rule in self.rules:
            if not rule.enabled:
                continue
            try:
                matched = rule.matches(ctx)
            except re.error as exc:
                raise DataError(f"Invalid regex in custom rule {rule.rule_id}: {exc}") from exc
            if not matched:
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    title=rule.name,
                    description=rule.message or rule.name,
                    evidence=[
                        f"URL: {ctx.response.url}",
                        f"Cache-Control: {ctx.cache_policy.raw_cache_control or '(missing)'}",
                    ],
                    why_it_matters="Custom rule defined by your organization.",
                    recommendation=rule.recommendation or "Review this response against your organization's caching standard.",
                    category="custom",
                    tags=["custom"],
                    suggested_header=rule.suggested_header,
                )
            )
        return findings


# ---------------------------------------------------------------------------
# Suppressions / waivers
# ---------------------------------------------------------------------------

@dataclass
class Suppression:
    rule: str
    target: str = "*"
    reason: str = ""
    owner: str = ""
    expires: Optional[str] = None

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expires:
            return False
        today = today or now_utc().date()
        try:
            expiry = datetime.strptime(self.expires, "%Y-%m-%d").date()
        except ValueError:
            return False
        return expiry < today

    def describe(self) -> str:
        bits = [self.reason or "no reason given"]
        if self.owner:
            bits.append(f"owner: {self.owner}")
        if self.expires:
            bits.append(f"expires: {self.expires}")
        return "; ".join(bits)


class SuppressionSet:
    def __init__(self, entries: Optional[List[Suppression]] = None, source: str = ""):
        self.entries = entries or []
        self.source = source

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "") -> SuppressionSet:
        raw = data.get("suppressions") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            raise DataError("Suppressions must be a list under 'suppressions'.")
        entries = []
        for index, item in enumerate(raw, 1):
            if not isinstance(item, dict):
                raise DataError(f"Suppression #{index} must be a mapping.")
            entries.append(
                Suppression(
                    rule=str(item.get("rule") or "*"),
                    target=str(item.get("target") or "*"),
                    reason=str(item.get("reason") or ""),
                    owner=str(item.get("owner") or ""),
                    expires=str(item["expires"]) if item.get("expires") else None,
                )
            )
        return cls(entries, source=source)

    @classmethod
    def from_file(cls, path: str) -> SuppressionSet:
        return cls.from_dict(as_dict(load_structured(path), "suppressions file"), source=path)

    def match(self, finding: Finding, url: str) -> Optional[str]:
        for entry in self.entries:
            if entry.is_expired():
                continue
            if not glob_to_regex(entry.rule).match(finding.rule_id):
                continue
            if entry.target in ("*", "") or glob_to_regex(entry.target).match(url) or glob_to_regex(entry.target).match(_path_of(url)):
                return entry.describe()
        return None

    def audit(self) -> List[Dict[str, Any]]:
        return [
            {
                "rule": entry.rule,
                "target": entry.target,
                "owner": entry.owner,
                "reason": entry.reason,
                "expires": entry.expires,
                "expired": entry.is_expired(),
            }
            for entry in self.entries
        ]

    def expired(self) -> List[Suppression]:
        return [entry for entry in self.entries if entry.is_expired()]
