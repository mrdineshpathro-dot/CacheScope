"""
Environment diagnostics (``doctor``) and built-in self-test (``selftest``).

``doctor`` answers "why is this not working on my machine?" without
touching the network; ``selftest`` proves the parser and rule engine
behave as expected on known-good and known-bad fixtures.
"""
from __future__ import annotations

import importlib
import os
import platform
import ssl
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cache_analyzer import __version__
from cache_analyzer.models import HttpRequest

REQUIRED = {
    "httpx": "HTTP client",
    "pydantic": "data models",
    "typer": "CLI",
    "rich": "terminal output",
}
OPTIONAL = {
    "flask": "web GUI and REST API",
    "yaml": "YAML config / policy / auth profiles",
    "bs4": "HTML body inspection",
    "cryptography": "encrypted scan bundles",
    "hypothesis": "property-based tests",
    "opentelemetry": "metrics and traces",
}


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""
    level: str = "error"  # error | warning | info

    def as_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "ok": self.ok, "detail": self.detail, "level": self.level}


@dataclass
class DoctorReport:
    checks: List[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(check.ok for check in self.checks if check.level == "error")

    def add(self, name: str, ok: bool, detail: str = "", level: str = "error") -> None:
        self.checks.append(Check(name, ok, detail, level))

    def as_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checks": [check.as_dict() for check in self.checks]}

    def render(self) -> str:
        lines = [f"Cache-Control Analyzer v{__version__} -- doctor"]
        symbols = {True: "[ok]  ", False: "[fail]"}
        for check in self.checks:
            marker = "[warn]" if (not check.ok and check.level == "warning") else ("[info]" if not check.ok else symbols[True])
            lines.append(f"{marker} {check.name}: {check.detail}")
        lines.append("")
        lines.append("Result: " + ("all required checks passed" if self.ok else "one or more required checks failed"))
        return "\n".join(lines)


def _module_version(name: str) -> Optional[str]:
    try:
        module = importlib.import_module(name)
    except Exception:  # noqa: BLE001
        return None
    return str(getattr(module, "__version__", getattr(module, "VERSION", "installed")))


def run_doctor(config_path: Optional[str] = None) -> DoctorReport:
    report = DoctorReport()
    report.add("python", sys.version_info >= (3, 9), f"{platform.python_version()} ({platform.platform()})")

    for name, purpose in REQUIRED.items():
        version = _module_version(name)
        report.add(f"dependency {name}", version is not None, f"{version or 'missing'} -- {purpose}")
    for name, purpose in OPTIONAL.items():
        version = _module_version(name)
        report.add(f"optional {name}", version is not None, f"{version or 'not installed'} -- {purpose}", level="warning")

    report.add("tls", True, f"OpenSSL {ssl.OPENSSL_VERSION}", level="info")
    try:
        from cache_analyzer.rules import all_rules

        count = len(all_rules())
        report.add("rule registry", count > 0, f"{count} rules registered")
    except Exception as exc:  # noqa: BLE001
        report.add("rule registry", False, str(exc))

    try:
        from cache_analyzer.config import find_config_file, load_config_file

        path = config_path or find_config_file()
        if path:
            data = load_config_file(path)
            report.add("config file", True, f"{path} ({len(data)} top-level key(s))", level="info")
        else:
            report.add("config file", True, "none found (built-in defaults + CCA_* env vars)", level="info")
    except Exception as exc:  # noqa: BLE001
        report.add("config file", False, str(exc))

    output_dir = os.getenv("CCA_OUTPUT_DIR", "output")
    report.add("output directory", True, f"{os.path.abspath(output_dir)}", level="info")
    writable = os.access(os.path.abspath(output_dir) if os.path.isdir(output_dir) else os.getcwd(), os.W_OK)
    report.add("write access", writable, "can write reports" if writable else "not writable")
    return report


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------

def _case(name: str, response_kwargs: Dict[str, Any], expect_rules: List[str], forbid_rules: List[str]) -> Dict[str, Any]:
    return {"name": name, "response": response_kwargs, "expect": expect_rules, "forbid": forbid_rules}


SELFTEST_CASES = [
    _case(
        "authenticated public response must be flagged",
        {
            "url": "https://selftest.invalid/account",
            "status_code": 200,
            "headers": {"Cache-Control": "public, max-age=600"},
            "request": HttpRequest(
                method="GET",
                url="https://selftest.invalid/account",
                headers={"Authorization": "Bearer selftest-token"},
            ),
        },
        ["CCA-001", "CCA-040"],
        ["CCA-006"],
    ),
    _case(
        "no-store must not raise shared-cache findings",
        {"url": "https://selftest.invalid/api/me", "status_code": 200, "headers": {"Cache-Control": "no-store"}},
        ["CCA-006"],
        ["CCA-001"],
    ),
    _case(
        "Vary: * is never cacheable",
        {"url": "https://selftest.invalid/x", "status_code": 200, "headers": {"Cache-Control": "public, max-age=60", "Vary": "*"}},
        ["CCA-012"],
        [],
    ),
    _case(
        "static asset is expected to be cacheable",
        {"url": "https://selftest.invalid/app.js", "status_code": 200,
         "headers": {"Cache-Control": "public, max-age=31536000, immutable", "Content-Type": "application/javascript"}},
        [],
        ["CCA-001"],
    ),
]


def run_selftest() -> Dict[str, Any]:
    """Run the built-in parser/rule self-test. Returns a result dict with ``ok``."""
    from cache_analyzer.analyzer import analyze_response
    from cache_analyzer.models import HttpResponse
    from cache_analyzer.parser import parse_cache_control

    results: List[Dict[str, Any]] = []
    ok = True

    directives = parse_cache_control('public, max-age=600, stale-while-revalidate="30"')
    parser_ok = directives.get("max-age") == "600" and directives.get("stale-while-revalidate") == "30" and "public" in directives
    ok = ok and parser_ok
    results.append({"name": "parser: quoted directive values", "ok": parser_ok, "detail": str(directives)})

    for case in SELFTEST_CASES:
        response = HttpResponse(**case["response"])
        result = analyze_response(response)
        found = {finding.rule_id for finding in result.findings}
        missing = [rule for rule in case["expect"] if rule not in found]
        unexpected = [rule for rule in case["forbid"] if rule in found]
        case_ok = not missing and not unexpected
        ok = ok and case_ok
        results.append(
            {
                "name": case["name"],
                "ok": case_ok,
                "detail": f"missing={missing} unexpected={unexpected} found={sorted(found)}",
            }
        )
    return {"ok": ok, "cases": results}


def render_selftest(result: Dict[str, Any]) -> str:
    lines = ["Cache-Control Analyzer -- selftest"]
    for case in result["cases"]:
        lines.append(f"{'[ok]  ' if case['ok'] else '[fail]'} {case['name']}: {case['detail']}")
    lines.append("")
    lines.append("Result: " + ("all self-tests passed" if result["ok"] else "self-test FAILED"))
    return "\n".join(lines)
