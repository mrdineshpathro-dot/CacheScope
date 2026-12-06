"""
Structured-data loading (JSON / TOML / YAML) used by config files, auth
profiles, policy files, custom rules and import formats.

JSON always works. TOML uses the standard library on Python 3.11+ and the
``tomli`` backport on 3.9/3.10. YAML is used when PyYAML is installed (it is
a declared dependency, but the loader degrades gracefully if it is missing).
"""
from __future__ import annotations

import json
import os
from typing import Any, Optional

from cache_analyzer.utils.validators import ValidationError, validate_file_path


class DataError(ValidationError):
    """Raised when a structured file cannot be parsed."""


def _load_toml(text: str) -> Any:
    try:
        import tomllib  # Python 3.11+
    except ImportError:  # pragma: no cover - older interpreters
        try:
            import tomli as tomllib  # type: ignore
        except ImportError as exc:  # pragma: no cover
            raise DataError("TOML support requires Python 3.11+ or the 'tomli' package.") from exc
    return tomllib.loads(text)


def _load_yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - optional path
        raise DataError("YAML support requires PyYAML (pip install pyyaml).") from exc
    try:
        return yaml.safe_load(text)
    except Exception as exc:  # noqa: BLE001 - yaml raises many error types
        raise DataError(f"Invalid YAML: {exc}") from exc


def loads_structured(text: str, hint: str = "") -> Any:
    """Parse structured text. ``hint`` is a filename or extension used first."""
    hint = (hint or "").lower()
    errors = []
    order = []
    if hint.endswith((".yaml", ".yml")):
        order = ["yaml", "json", "toml"]
    elif hint.endswith(".toml"):
        order = ["toml", "json", "yaml"]
    else:
        order = ["json", "toml", "yaml"]

    for fmt in order:
        try:
            if fmt == "json":
                return json.loads(text)
            if fmt == "toml":
                return _load_toml(text)
            return _load_yaml(text)
        except DataError as exc:
            errors.append(f"{fmt}: {exc}")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{fmt}: {exc}")
    raise DataError("Could not parse structured data (" + "; ".join(errors) + ")")


def load_structured(path: str) -> Any:
    """Load a JSON/TOML/YAML file and return the parsed object."""
    validate_file_path(path)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        raise DataError(f"Cannot read {path}: {exc}") from exc
    return loads_structured(text, os.path.basename(path))


def dump_structured(data: Any, path: str) -> str:
    """Write ``data`` to ``path``, choosing the format from the extension."""
    lower = path.lower()
    if lower.endswith((".yaml", ".yml")):
        try:
            import yaml

            text = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
        except ImportError as exc:  # pragma: no cover
            raise DataError("YAML output requires PyYAML.") from exc
    elif lower.endswith(".toml"):
        raise DataError("Writing TOML is not supported; use JSON or YAML.")
    else:
        text = json.dumps(data, indent=2, ensure_ascii=False, default=str)
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return path


def as_dict(value: Any, what: str = "document") -> dict:
    """Coerce a loaded document to a dict or raise a helpful error."""
    if value is None:
        return {}
    if isinstance(value, dict):
        return value
    raise DataError(f"Expected a mapping at the top level of the {what}.")


def get_path(data: dict, dotted: str, default: Optional[Any] = None) -> Any:
    """Read ``a.b.c`` from a nested mapping."""
    current: Any = data
    for part in dotted.split("."):
        if not isinstance(current, dict) or part not in current:
            return default
        current = current[part]
    return current
