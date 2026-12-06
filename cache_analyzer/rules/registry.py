"""
Rule registry used for documentation and the ``rules`` CLI command.

The registry is generated from the rule modules themselves (via the
``@rule`` decorator), so this file can never drift from the engine.
"""
from __future__ import annotations

from typing import List

from cache_analyzer.rules.base import RuleMeta, all_rules

RULES: List[RuleMeta] = all_rules()

__all__ = ["RULES", "RuleMeta"]
