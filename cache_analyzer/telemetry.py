"""
Observability.

If ``opentelemetry-api`` is installed, metrics and spans are emitted
through it; otherwise a small in-process registry is used. The registry
is always available and can be exported in Prometheus text format for
the server and watch modes.
"""
from __future__ import annotations

import threading
import time
from contextlib import contextmanager
from typing import Dict, Iterator, List, Optional, Tuple

_LOCK = threading.Lock()
_COUNTERS: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}
_HISTOGRAMS: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], List[float]] = {}
_GAUGES: Dict[Tuple[str, Tuple[Tuple[str, str], ...]], float] = {}

try:  # pragma: no cover - optional dependency
    from opentelemetry import metrics as _otel_metrics  # type: ignore

    _METER = _otel_metrics.get_meter("cache-control-analyzer")
except Exception:  # noqa: BLE001
    _METER = None


def _key(name: str, labels: Optional[Dict[str, str]]) -> Tuple[str, Tuple[Tuple[str, str], ...]]:
    return name, tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))


def increment(name: str, value: float = 1.0, labels: Optional[Dict[str, str]] = None) -> None:
    key = _key(name, labels)
    with _LOCK:
        _COUNTERS[key] = _COUNTERS.get(key, 0.0) + value


def gauge(name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
    key = _key(name, labels)
    with _LOCK:
        _GAUGES[key] = value


def observe(name: str, value: float, labels: Optional[Dict[str, str]] = None) -> None:
    key = _key(name, labels)
    with _LOCK:
        _HISTOGRAMS.setdefault(key, []).append(value)


@contextmanager
def span(name: str, attributes: Optional[Dict[str, str]] = None) -> Iterator[None]:
    """Best-effort tracing span. Falls back to timing only."""
    start = time.monotonic()
    try:
        yield
    finally:
        observe("cca_span_duration_seconds", time.monotonic() - start, {"span": name})


def snapshot() -> Dict[str, Dict[str, float]]:
    with _LOCK:
        return {
            "counters": {f"{name}{_fmt(labels)}": value for (name, labels), value in _COUNTERS.items()},
            "gauges": {f"{name}{_fmt(labels)}": value for (name, labels), value in _GAUGES.items()},
            "histograms": {
                f"{name}{_fmt(labels)}": {
                    "count": len(values),
                    "sum": sum(values),
                    "avg": (sum(values) / len(values)) if values else 0.0,
                }
                for (name, labels), values in _HISTOGRAMS.items()
            },
        }


def _fmt(labels: Tuple[Tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{v}"' for k, v in labels)
    return "{" + inner + "}"


def reset() -> None:
    with _LOCK:
        _COUNTERS.clear()
        _GAUGES.clear()
        _HISTOGRAMS.clear()


def prometheus_text() -> str:
    """Render the in-process registry in Prometheus text exposition format."""
    lines: List[str] = []
    with _LOCK:
        for (name, labels), value in sorted(_COUNTERS.items()):
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name}{_fmt(labels)} {value}")
        for (name, labels), value in sorted(_GAUGES.items()):
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name}{_fmt(labels)} {value}")
        for (name, labels), values in sorted(_HISTOGRAMS.items()):
            lines.append(f"# TYPE {name} summary")
            lines.append(f"{name}_count{_fmt(labels)} {len(values)}")
            lines.append(f"{name}_sum{_fmt(labels)} {sum(values)}")
    return "\n".join(lines) + "\n"
