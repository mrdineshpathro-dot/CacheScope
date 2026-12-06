"""
Runtime configuration for Cache-Control Analyzer.

Three layers, highest precedence first:

1. CLI flags
2. environment variables (``CCA_*``) or a named profile in ``cca.toml``
3. built-in defaults

Nothing here performs network calls or side effects at import time.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field, fields
from typing import Any, Dict, List, Optional, Set

from cache_analyzer.utils.data import as_dict, load_structured

# Hard safety ceilings -- CLI flags cannot exceed these.
MAX_ALLOWED_REDIRECTS = 20
MAX_ALLOWED_TIMEOUT = 120.0
MAX_ALLOWED_BODY_BYTES = 10 * 1024 * 1024  # 10 MB hard ceiling
MAX_ALLOWED_WORKERS = 32
MAX_ALLOWED_RATE = 50.0
MAX_ALLOWED_REQUESTS = 100_000

DEFAULT_USER_AGENT = "CacheControlAnalyzer/2.0 (+https://buymeacoffee.com/mrdineshpathro)"

CONFIG_FILENAMES = ("cca.toml", ".cca.toml", "cache-analyzer.toml")


def _env_bool(name: str, default: bool) -> bool:
    val = os.getenv(name)
    if val is None:
        return default
    return val.strip().lower() in {"1", "true", "yes", "on"}


def _env_float(name: str, default: float) -> float:
    val = os.getenv(name)
    if val is None:
        return default
    try:
        return float(val)
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    val = os.getenv(name)
    if val is None:
        return default
    try:
        return int(val)
    except ValueError:
        return default


@dataclass
class AppConfig:
    """Mutable application configuration used throughout a single run."""

    timeout_seconds: float = field(default_factory=lambda: _env_float("CCA_TIMEOUT", 10.0))
    user_agent: str = field(default_factory=lambda: os.getenv("CCA_USER_AGENT", DEFAULT_USER_AGENT))
    follow_redirects: bool = field(default_factory=lambda: _env_bool("CCA_FOLLOW_REDIRECTS", True))
    max_redirects: int = field(default_factory=lambda: _env_int("CCA_MAX_REDIRECTS", 5))
    insecure: bool = field(default_factory=lambda: _env_bool("CCA_INSECURE", False))
    verbose: bool = False
    no_body: bool = field(default_factory=lambda: _env_bool("CCA_NO_BODY", False))
    max_body_bytes: int = field(default_factory=lambda: _env_int("CCA_MAX_BODY_BYTES", 262_144))
    workers: int = field(default_factory=lambda: _env_int("CCA_WORKERS", 5))
    rate_limit_per_sec: float = field(default_factory=lambda: _env_float("CCA_RATE_LIMIT", 5.0))
    retries: int = field(default_factory=lambda: _env_int("CCA_RETRIES", 2))
    output_dir: str = field(default_factory=lambda: os.getenv("CCA_OUTPUT_DIR", "output"))
    log_level: str = field(default_factory=lambda: os.getenv("CCA_LOG_LEVEL", "INFO"))

    # --- request fidelity (v2) ---
    method: str = field(default_factory=lambda: os.getenv("CCA_METHOD", "GET"))
    request_headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    cookie_jar_path: Optional[str] = None
    auth_profile: Optional[str] = None
    proxy: Optional[str] = None

    # --- safety / scope (v2) ---
    scope_mode: str = "warn"  # warn | strict | allowlist
    scope_patterns: List[str] = field(default_factory=list)
    scope_file: Optional[str] = None
    max_requests: int = 0  # 0 = unlimited
    acknowledge_authorization: bool = False

    # --- engine / output (v2) ---
    engine: str = "async"  # async | sync
    record_dir: Optional[str] = None
    fail_on: Optional[str] = None
    max_findings: Optional[int] = None

    def clamp(self) -> AppConfig:
        """Clamp user-supplied values to safe ceilings."""
        self.timeout_seconds = min(max(self.timeout_seconds, 0.5), MAX_ALLOWED_TIMEOUT)
        self.max_redirects = min(max(self.max_redirects, 0), MAX_ALLOWED_REDIRECTS)
        self.max_body_bytes = min(max(self.max_body_bytes, 0), MAX_ALLOWED_BODY_BYTES)
        self.workers = min(max(self.workers, 1), MAX_ALLOWED_WORKERS)
        self.rate_limit_per_sec = min(max(self.rate_limit_per_sec, 0.1), MAX_ALLOWED_RATE)
        self.retries = min(max(self.retries, 0), 5)
        self.max_requests = min(max(self.max_requests, 0), MAX_ALLOWED_REQUESTS)
        self.method = (self.method or "GET").upper()
        if self.engine not in {"async", "sync"}:
            self.engine = "async"
        if self.scope_mode not in {"warn", "strict", "allowlist"}:
            self.scope_mode = "warn"
        return self

    def request_budget(self):
        """Return a fresh :class:`RequestBudget` for this configuration."""
        from cache_analyzer.scope import RequestBudget

        return RequestBudget(self.max_requests)


@dataclass
class AnalyzerConfig:
    """Per-analysis options: rule selection, policy, custom rules, waivers."""

    disabled_rules: Set[str] = field(default_factory=set)
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    sensitivity_profile: Optional[Any] = None
    policy: Optional[Any] = None
    custom_rules: Optional[Any] = None
    suppressions: Optional[Any] = None

    def disable(self, *rule_ids: str) -> AnalyzerConfig:
        self.disabled_rules.update(rule_ids)
        return self


def default_config() -> AppConfig:
    return AppConfig().clamp()


# ---------------------------------------------------------------------------
# Config file support (cca.toml)
# ---------------------------------------------------------------------------

def find_config_file(start: Optional[str] = None) -> Optional[str]:
    """Locate a config file in ``start`` or any parent directory."""
    current = os.path.abspath(start or os.getcwd())
    while True:
        for name in CONFIG_FILENAMES:
            candidate = os.path.join(current, name)
            if os.path.isfile(candidate):
                return candidate
        pyproject = os.path.join(current, "pyproject.toml")
        if os.path.isfile(pyproject):
            try:
                data = as_dict(load_structured(pyproject), "pyproject.toml")
            except Exception:  # noqa: BLE001
                data = {}
            if isinstance(data.get("tool"), dict) and "cca" in data["tool"]:
                return pyproject
        parent = os.path.dirname(current)
        if parent == current:
            return None
        current = parent


def load_config_file(path: Optional[str] = None) -> Dict[str, Any]:
    """Load a config file and return its ``[cca]`` (or ``[tool.cca]``) table."""
    path = path or find_config_file()
    if not path:
        return {}
    data = as_dict(load_structured(path), path)
    if "tool" in data and isinstance(data["tool"], dict) and "cca" in data["tool"]:
        data = data["tool"]["cca"]
    elif "cca" in data and isinstance(data["cca"], dict):
        data = data["cca"]
    return data


def apply_config_file(config: AppConfig, data: Dict[str, Any], profile: Optional[str] = None) -> AppConfig:
    """Apply ``[cca]`` values (and an optional profile) to an AppConfig."""
    valid = {f.name for f in fields(AppConfig)}
    merged: Dict[str, Any] = {k: v for k, v in (data.get("defaults") or {}).items() if k in valid}
    merged.update({k: v for k, v in data.items() if k in valid})
    if profile:
        profiles = data.get("profiles") or {}
        if profile not in profiles:
            raise ValueError(f"Profile '{profile}' not found. Available: {', '.join(sorted(profiles)) or 'none'}")
        merged.update({k: v for k, v in (profiles[profile] or {}).items() if k in valid})
    for key, value in merged.items():
        if key in {"request_headers", "cookies"} and isinstance(value, dict):
            getattr(config, key).update({str(k): str(v) for k, v in value.items()})
        elif key == "scope_patterns" and isinstance(value, list):
            config.scope_patterns = [str(v) for v in value]
        else:
            setattr(config, key, value)
    return config


def analyzer_config_from_file(data: Dict[str, Any], profile: Optional[str] = None) -> AnalyzerConfig:
    """Build an :class:`AnalyzerConfig` from the ``[cca.rules]`` / ``[cca.policy]`` tables."""
    rules = dict(data.get("rules") or {})
    policy_table = dict(data.get("policy") or {})
    if profile:
        profiles = data.get("profiles") or {}
        selected = profiles.get(profile) or {}
        rules.update(selected.get("rules") or {})
        policy_table.update(selected.get("policy") or {})

    analyzer = AnalyzerConfig()
    analyzer.disabled_rules.update(str(r) for r in (rules.get("disable") or []))
    analyzer.severity_overrides.update({str(k): str(v) for k, v in (rules.get("severity") or {}).items()})

    if rules.get("sensitivity"):
        from cache_analyzer.scoring import SensitivityProfile

        analyzer.sensitivity_profile = SensitivityProfile.from_dict(as_dict(rules["sensitivity"], "sensitivity profile"))

    from cache_analyzer.policy import CustomRuleSet, PolicySet, SuppressionSet

    if policy_table.get("file"):
        analyzer.policy = PolicySet.from_file(policy_table["file"])
    elif policy_table.get("rules"):
        analyzer.policy = PolicySet.from_dict(as_dict(policy_table["rules"], "policy rules"))

    if policy_table.get("custom_file"):
        analyzer.custom_rules = CustomRuleSet.from_file(policy_table["custom_file"])
    elif policy_table.get("custom"):
        analyzer.custom_rules = CustomRuleSet.from_dict(as_dict(policy_table["custom"], "custom rules"))

    if policy_table.get("suppressions"):
        analyzer.suppressions = SuppressionSet.from_file(policy_table["suppressions"])
    return analyzer
