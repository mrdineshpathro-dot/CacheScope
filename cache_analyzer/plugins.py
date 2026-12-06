"""
Plugin API for third-party rule packs.

A plugin is an ordinary Python package that exposes a callable through
the ``cache_analyzer.rules`` entry-point group::

    # pyproject.toml of the plugin
    [project.entry-points."cache_analyzer.rules"]
    acme-rules = "acme_cache_rules:register"

    # acme_cache_rules/__init__.py
    from cache_analyzer.rules import rule

    @rule("ACME-001", title="...", category="custom", severity="HIGH")
    def acme_001(ctx):
        ...

    def register():
        pass  # importing the module is enough; this hook is optional

Plugins are loaded only when explicitly requested (``plugins load`` or
``--plugins``), never implicitly, so a scan is reproducible.
"""
from __future__ import annotations

import importlib
import importlib.metadata as importlib_metadata
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from cache_analyzer.logger import get_logger
from cache_analyzer.rules import all_rules, register_external
from cache_analyzer.rules.base import RuleMeta

logger = get_logger()

ENTRYPOINT_GROUP = "cache_analyzer.rules"


@dataclass
class PluginInfo:
    name: str
    version: str
    value: str
    dist: str = ""
    loaded: bool = False
    error: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "entry_point": self.value,
            "distribution": self.dist,
            "loaded": self.loaded,
            "error": self.error,
        }


def _iter_entry_points():
    try:
        entry_points = importlib_metadata.entry_points()
    except Exception:  # pragma: no cover - very old importlib.metadata
        return []
    if hasattr(entry_points, "select"):
        return list(entry_points.select(group=ENTRYPOINT_GROUP))
    return list(entry_points.get(ENTRYPOINT_GROUP, []))  # type: ignore[call-arg]


def discover() -> List[PluginInfo]:
    """List installed rule plugins without importing them."""
    plugins: List[PluginInfo] = []
    for entry_point in _iter_entry_points():
        dist = getattr(entry_point, "dist", None)
        plugins.append(
            PluginInfo(
                name=entry_point.name,
                version=getattr(dist, "version", "") if dist else "",
                value=entry_point.value,
                dist=getattr(dist, "name", "") if dist else "",
            )
        )
    return plugins


def load(name: Optional[str] = None) -> List[PluginInfo]:
    """Import plugin modules (all, or one by entry-point name) and register their rules."""
    results: List[PluginInfo] = []
    for info in discover():
        if name and info.name != name:
            continue
        try:
            entry_point = next(ep for ep in _iter_entry_points() if ep.name == info.name)
            module_name = entry_point.value.split(":", 1)[0]
            module = importlib.import_module(module_name)
            hook = getattr(module, entry_point.value.split(":", 1)[1], None) if ":" in entry_point.value else None
            if callable(hook):
                hook()
            info.loaded = True
            logger.info("Loaded rule plugin %s (%s)", info.name, info.value)
        except Exception as exc:  # noqa: BLE001 - a broken plugin must never break a scan
            info.error = f"{type(exc).__name__}: {exc}"
            logger.warning("Failed to load plugin %s: %s", info.name, info.error)
        results.append(info)
    if name and not results:
        raise ValueError(f"Plugin '{name}' is not installed.")
    return results


def load_module(path: str) -> int:
    """Load a plugin from a file path (``.py``) or importable module name. Returns the rule count delta."""
    before = len(all_rules())
    if path.endswith(".py"):
        spec = importlib.util.spec_from_file_location("cca_plugin_" + path.replace("/", "_").replace(".", "_"), path)
        if spec is None or spec.loader is None:
            raise ValueError(f"Cannot load plugin file: {path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
    else:
        module = importlib.import_module(path)
    register = getattr(module, "register", None)
    if callable(register):
        register()
    return len(all_rules()) - before


def register_rule(meta: RuleMeta, fn) -> None:
    """Public helper for plugins that build :class:`RuleMeta` by hand."""
    register_external(meta, fn)


def plugin_rule_ids() -> List[str]:
    """Rule IDs that do not belong to the built-in CCA-### namespace."""
    return [rule.rule_id for rule in all_rules() if not rule.rule_id.startswith("CCA-")]
