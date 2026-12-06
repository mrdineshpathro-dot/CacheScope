"""
Scope lock, SSRF guard, and request budgets.

The tool fetches operator-supplied URLs. Whenever a less-trusted caller
can influence the URL (web GUI, REST API, watch mode) -- or whenever the
operator asks for strict scoping -- every URL, including each redirect
hop, is checked against:

* an optional host allowlist (``--scope`` / ``--scope-file``)
* private, loopback, link-local and cloud-metadata address space
  (with DNS resolution, so DNS rebinding is caught)
* a global request budget (``--max-requests``)
"""
from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import List, Optional

from cache_analyzer.utils.net import classify_host, host_matches, host_of, is_sensitive_classification
from cache_analyzer.utils.validators import ValidationError, validate_file_path, validate_url


class ScopeError(ValidationError):
    """Raised when a URL is outside the permitted scope."""


class BudgetExceeded(ScopeError):
    """Raised when the request budget is exhausted."""


class RequestBudget:
    """Thread-safe counter enforcing a maximum number of outbound requests."""

    def __init__(self, limit: int = 0):
        self.limit = max(int(limit or 0), 0)
        self.count = 0
        self._lock = threading.Lock()

    def consume(self, amount: int = 1) -> int:
        with self._lock:
            if self.limit and self.count + amount > self.limit:
                raise BudgetExceeded(
                    f"Request budget exhausted ({self.limit} request(s) allowed). "
                    "Raise --max-requests if this is intentional."
                )
            self.count += amount
            return self.count

    @property
    def remaining(self) -> Optional[int]:
        if not self.limit:
            return None
        return max(self.limit - self.count, 0)


@dataclass
class Scope:
    """Defines what the tool is allowed to fetch."""

    mode: str = "warn"  # warn | strict | allowlist
    patterns: List[str] = field(default_factory=list)
    resolve: bool = True

    @classmethod
    def from_config(cls, config) -> Scope:
        patterns = list(getattr(config, "scope_patterns", []) or [])
        if getattr(config, "scope_file", None):
            patterns.extend(cls.load_patterns(config.scope_file))
        mode = getattr(config, "scope_mode", "warn")
        if patterns and mode == "warn":
            mode = "allowlist"
        return cls(mode=mode, patterns=patterns)

    @staticmethod
    def load_patterns(path: str) -> List[str]:
        validate_file_path(path)
        with open(path, encoding="utf-8") as fh:
            return [
                line.strip()
                for line in fh
                if line.strip() and not line.strip().startswith("#")
            ]

    @property
    def enforces(self) -> bool:
        return self.mode in {"strict", "allowlist"} or bool(self.patterns)

    def check(self, url: str, budget: Optional[RequestBudget] = None, context: str = "") -> Optional[str]:
        """Validate ``url`` against the scope.

        Returns a warning string in ``warn`` mode, otherwise ``None``.
        Raises :class:`ScopeError` when the URL is out of scope.
        """
        validate_url(url)
        host = host_of(url)
        label = f"{context}: " if context else ""

        if self.mode == "allowlist" and not self.patterns:
            raise ScopeError("Scope mode 'allowlist' requires at least one pattern (--scope or --scope-file).")

        if self.patterns and not any(host_matches(host, pattern) for pattern in self.patterns):
            raise ScopeError(
                f"{label}'{host}' is not in the allowed scope ({', '.join(self.patterns)})."
            )

        if budget is not None:
            budget.consume()

        if self.mode == "warn" and not self.patterns:
            classification = classify_host(host, resolve=False)
            if is_sensitive_classification(classification):
                return (
                    f"{label}'{host}' looks like a {classification.replace('_', '-')} host. "
                    "Ensure you are authorized to test this target."
                )
            return None

        classification = classify_host(host, resolve=self.resolve)
        if is_sensitive_classification(classification):
            raise ScopeError(
                f"{label}'{host}' resolves to a {classification.replace('_', '-')} address, which the "
                f"current scope ({self.mode}) forbids."
            )
        return None


def default_scope() -> Scope:
    return Scope()
