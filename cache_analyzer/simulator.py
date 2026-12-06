"""
Cache policy simulator.

Given a Cache-Control value (and optionally Expires / Last-Modified /
Age / status), explain what each cache tier will do:

* browser (private cache)
* shared proxy
* CDN edge

The simulator is offline and deterministic; it follows RFC 9111 §3-§4.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional

from cache_analyzer.parser import HEURISTICALLY_CACHEABLE_STATUS, parse_cache_control
from cache_analyzer.utils.dates import format_duration, now_utc, parse_http_date


@dataclass
class TierBehaviour:
    tier: str
    stores: bool
    lifetime: Optional[int] = None
    lifetime_source: str = "none"
    revalidates: bool = False
    may_serve_stale: bool = False
    notes: List[str] = field(default_factory=list)

    def describe(self) -> str:
        if not self.stores:
            return "does not store"
        bits = [f"stores for {format_duration(self.lifetime)} ({self.lifetime_source})" if self.lifetime is not None else "stores (lifetime unspecified)"]
        if self.revalidates:
            bits.append("revalidates before reuse")
        if self.may_serve_stale:
            bits.append("may serve stale")
        return ", ".join(bits)


@dataclass
class SimulationResult:
    cache_control: Optional[str]
    directives: Dict[str, Optional[str]]
    tiers: List[TierBehaviour]
    freshness_lifetime: Optional[int]
    lifetime_source: str
    notes: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def tier(self, name: str) -> Optional[TierBehaviour]:
        for item in self.tiers:
            if item.tier == name:
                return item
        return None


def _int(directives: Dict[str, Optional[str]], name: str) -> Optional[int]:
    raw = directives.get(name)
    if raw is None:
        return None
    try:
        return int(str(raw).strip().strip('"'))
    except ValueError:
        return None


def simulate(
    cache_control: Optional[str],
    *,
    status: int = 200,
    expires: Optional[str] = None,
    last_modified: Optional[str] = None,
    date: Optional[str] = None,
    age: Optional[int] = None,
    authenticated: bool = False,
    now: Optional[datetime] = None,
) -> SimulationResult:
    """Simulate how each cache tier treats a response with these headers."""
    now = now or now_utc()
    directives = parse_cache_control(cache_control)
    notes: List[str] = []
    warnings: List[str] = []

    no_store = "no-store" in directives
    no_cache = "no-cache" in directives
    private = "private" in directives
    public = "public" in directives
    must_revalidate = "must-revalidate" in directives
    proxy_revalidate = "proxy-revalidate" in directives
    immutable = "immutable" in directives
    max_age = _int(directives, "max-age")
    s_maxage = _int(directives, "s-maxage")
    swr = _int(directives, "stale-while-revalidate")
    sie = _int(directives, "stale-if-error")

    date_dt = parse_http_date(date) or now
    expires_dt = parse_http_date(expires)
    last_modified_dt = parse_http_date(last_modified)

    # --- freshness lifetime --------------------------------------------
    lifetime: Optional[int] = None
    source = "none"
    if max_age is not None:
        lifetime, source = max_age, "max-age"
    elif s_maxage is not None:
        lifetime, source = s_maxage, "s-maxage"
    elif expires_dt is not None:
        lifetime, source = max(int((expires_dt - date_dt).total_seconds()), 0), "expires"
    elif last_modified_dt is not None and status in HEURISTICALLY_CACHEABLE_STATUS and not no_cache:
        lifetime = int(min(max((date_dt - last_modified_dt).total_seconds(), 0) * 0.1, 86400))
        source = "heuristic"
        notes.append(
            f"Heuristic freshness (RFC 9111 §4.2.2): 10% of the time since Last-Modified, capped at 24h "
            f"= {format_duration(lifetime)}."
        )

    for name in ("max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"):
        if name in directives and _int(directives, name) is None:
            warnings.append(f"'{name}' has a non-numeric value and will be ignored by caches.")

    if public and private:
        warnings.append("'public' and 'private' together are contradictory; caches resolve this inconsistently.")
    if no_store and (max_age is not None or s_maxage is not None):
        warnings.append("'no-store' makes max-age/s-maxage meaningless.")
    if no_store and public:
        warnings.append("'no-store' with 'public' is contradictory.")

    # --- browser (private cache) ----------------------------------------
    browser = TierBehaviour(tier="browser", stores=not no_store)
    if no_store:
        browser.notes.append("no-store: the browser must not write the response to any cache.")
    else:
        browser.lifetime = lifetime if source != "s-maxage" else max_age
        browser.lifetime_source = source if source != "s-maxage" else ("max-age" if max_age is not None else "none")
        browser.revalidates = no_cache or must_revalidate
        if immutable and browser.lifetime:
            browser.notes.append("immutable: the browser skips revalidation for the whole lifetime.")
        if swr:
            browser.may_serve_stale = True
            browser.notes.append(f"stale-while-revalidate={swr}s: stale copies may be shown for {format_duration(swr)} after expiry.")
        if sie:
            browser.may_serve_stale = True
            browser.notes.append(f"stale-if-error={sie}s: stale copies may be shown on origin errors.")
        if not must_revalidate and not no_cache:
            browser.notes.append("No must-revalidate: some browsers may show a stale copy when offline.")
        if age is not None and browser.lifetime is not None:
            browser.notes.append(f"Age={age}s: remaining freshness {format_duration(max(browser.lifetime - age, 0))}.")

    # --- shared proxy ----------------------------------------------------
    proxy = TierBehaviour(tier="shared proxy", stores=False)
    if no_store:
        proxy.notes.append("no-store: shared caches must not store the response.")
    elif private and s_maxage is None:
        proxy.notes.append("private: shared caches must not store the response (unless a field-scoped private allows a stripped copy).")
    else:
        proxy.stores = True
        proxy.lifetime = s_maxage if s_maxage is not None else (max_age if max_age is not None else lifetime)
        proxy.lifetime_source = "s-maxage" if s_maxage is not None else source
        proxy.revalidates = no_cache or must_revalidate or proxy_revalidate
        if authenticated and not (public or must_revalidate or s_maxage is not None):
            proxy.stores = False
            proxy.notes.append(
                "RFC 9111 §3.5: a shared cache must not use a stored response to an Authorization-bearing "
                "request unless the response allows it with public, must-revalidate or s-maxage."
            )
        if swr:
            proxy.may_serve_stale = True
        if not (must_revalidate or proxy_revalidate or no_cache):
            proxy.notes.append("No revalidation requirement: the proxy may serve stale copies in some conditions.")

    if not proxy.stores:
        proxy.lifetime = None
        proxy.lifetime_source = "none"
        proxy.revalidates = False
        proxy.may_serve_stale = False

    # --- CDN edge --------------------------------------------------------
    cdn = TierBehaviour(tier="CDN edge", stores=proxy.stores)
    cdn.lifetime = proxy.lifetime
    cdn.lifetime_source = proxy.lifetime_source
    cdn.revalidates = proxy.revalidates
    cdn.may_serve_stale = proxy.may_serve_stale
    cdn.notes = list(proxy.notes)
    cdn.notes.append("CDN-specific headers (CDN-Cache-Control, Surrogate-Control, vendor rules) can override this.")

    if no_cache and not no_store:
        notes.append("no-cache permits storage; the stored copy must be revalidated before reuse. Use no-store to forbid storage.")
    if age is not None and lifetime is not None and age > lifetime:
        warnings.append(f"Age ({age}s) exceeds the freshness lifetime ({lifetime}s): the copy is stale.")

    return SimulationResult(
        cache_control=cache_control,
        directives=directives,
        tiers=[browser, proxy, cdn],
        freshness_lifetime=lifetime,
        lifetime_source=source,
        notes=notes,
        warnings=warnings,
    )


def render_simulation(result: SimulationResult) -> str:
    """Human-readable simulation output."""
    lines = [f"Cache-Control: {result.cache_control or '(missing)'}", ""]
    if result.directives:
        lines.append("Directives:")
        for name, value in result.directives.items():
            lines.append(f"  {name}" + (f" = {value}" if value is not None else ""))
        lines.append("")
    lines.append(f"Freshness lifetime: {format_duration(result.freshness_lifetime)} ({result.lifetime_source})")
    lines.append("")
    lines.append(f"{'Tier':<14} {'Stores':<7} {'Lifetime':<12} {'Revalidates':<12} {'May serve stale'}")
    lines.append("-" * 70)
    for tier in result.tiers:
        lines.append(
            f"{tier.tier:<14} {'yes' if tier.stores else 'no':<7} "
            f"{format_duration(tier.lifetime) if tier.lifetime is not None else '-':<12} "
            f"{'yes' if tier.revalidates else 'no':<12} {'yes' if tier.may_serve_stale else 'no'}"
        )
    lines.append("")
    for tier in result.tiers:
        for note in tier.notes:
            lines.append(f"- [{tier.tier}] {note}")
    for note in result.notes:
        lines.append(f"- {note}")
    for warning in result.warnings:
        lines.append(f"! {warning}")
    return "\n".join(lines)
