"""
Rule module: body content findings (CCA-170 .. CCA-179).

These rules require body analysis (``--no-body`` disables them). All
evidence is redacted by :mod:`cache_analyzer.body`.
"""
from __future__ import annotations

from cache_analyzer.models import Confidence, Severity
from cache_analyzer.rules.base import CWE200, CWE359, CWE524, CWE525, OWASP_WSTG_CACHE, RFC9111, cc_evidence, rule

_SECRET_KINDS = {"jwt", "api_key", "aws_key", "private_key", "bearer_token"}


def _scan(ctx):
    return ctx.body_scan


def _kinds(scan):
    return {match.kind for match in scan.pii}


def _samples(scan, kinds):
    out = []
    for match in scan.pii:
        if match.kind in kinds:
            out.append(f"{match.kind}: {match.count} match(es), e.g. {', '.join(match.samples)}")
    return out


@rule(
    "CCA-170",
    "Personal data in a shared-cacheable response body",
    "body_content",
    Severity.HIGH,
    description="The body contains patterns that look like personal data, and shared caches may store the response.",
    why="Cached personal data can be served to other users and retained long after the request.",
    rec="Use 'Cache-Control: private, no-store' for responses containing personal data, and minimise what the endpoint returns.",
    headers=["Cache-Control"],
    cwe=[CWE359, CWE524],
    refs=[RFC9111, OWASP_WSTG_CACHE],
    tags=["body", "pii", "shared-cache"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.MEDIUM,
)
def pii_shared(ctx):
    scan = _scan(ctx)
    if scan is None or not scan.has_pii or not ctx.policy.shared_cache_permitted:
        return None
    return {"evidence": _samples(scan, _kinds(scan)) + cc_evidence(ctx)}


@rule(
    "CCA-171",
    "Secrets or tokens in a shared-cacheable response body",
    "body_content",
    Severity.HIGH,
    description="The body contains token- or key-shaped strings, and shared caches may store the response.",
    why="A cached secret can be replayed to other users or retained in edge logs and storage.",
    rec="Never return secrets in responses; mark the response 'no-store' and rotate any exposed credential.",
    headers=["Cache-Control"],
    cwe=[CWE200, CWE524],
    refs=[RFC9111],
    tags=["body", "secrets", "shared-cache"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.MEDIUM,
)
def secrets_shared(ctx):
    scan = _scan(ctx)
    if scan is None or not scan.has_secrets or not ctx.policy.shared_cache_permitted:
        return None
    return {"evidence": _samples(scan, _kinds(scan) & _SECRET_KINDS) + cc_evidence(ctx)}


@rule(
    "CCA-172",
    "Personal data in a browser-cacheable response body",
    "body_content",
    Severity.LOW,
    description="The body contains personal-data patterns and the response may be stored in the browser cache.",
    why="Browser caches persist on disk and survive session end.",
    rec="Consider 'no-store' for highly sensitive data; otherwise keep the private lifetime short.",
    headers=["Cache-Control"],
    cwe=[CWE359, CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["body", "pii", "browser-cache"],
    suggested="Cache-Control: private, no-store",
)
def pii_browser(ctx):
    scan = _scan(ctx)
    if scan is None or not scan.has_pii or ctx.policy.shared_cache_permitted:
        return None
    if ctx.policy.is_no_store or not ctx.policy.browser_cache_permitted:
        return None
    return {"evidence": _samples(scan, _kinds(scan)) + cc_evidence(ctx)}


@rule(
    "CCA-173",
    "Credential or payment form on a cacheable page",
    "body_content",
    Severity.MEDIUM,
    description="The HTML contains a password input or payment-card field, and the page can be cached.",
    why="Cached login and payment pages can be replayed with stale CSRF tokens or retained after the session ends.",
    rec="Serve credential and payment pages with 'Cache-Control: no-store'.",
    headers=["Cache-Control"],
    cwe=[CWE525],
    refs=[OWASP_WSTG_CACHE],
    tags=["body", "forms", "browser-cache"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.HIGH,
)
def credential_form(ctx):
    scan = _scan(ctx)
    if scan is None or ctx.policy.is_no_store:
        return None
    notes = [n for n in scan.structured if "password" in n or "payment" in n]
    if notes:
        return {"evidence": notes + cc_evidence(ctx)}
    return None


@rule(
    "CCA-174",
    "Identity fields in a shared-cacheable JSON response",
    "body_content",
    Severity.MEDIUM,
    description="The JSON body contains identity or account fields, and shared caches may store the response.",
    why="Identity fields confirm the response is user-specific; shared storage risks cross-user exposure.",
    rec="Restrict the response with 'private' or 'no-store', and return only the fields the client needs.",
    headers=["Cache-Control"],
    cwe=[CWE359, CWE524],
    refs=[RFC9111],
    tags=["body", "json", "shared-cache"],
    suggested="Cache-Control: private, no-store",
    confidence=Confidence.HIGH,
)
def json_identity_shared(ctx):
    scan = _scan(ctx)
    if scan is None or not ctx.policy.shared_cache_permitted:
        return None
    notes = [n for n in scan.structured if "identity/sensitive fields" in n]
    if notes:
        return {"evidence": notes + cc_evidence(ctx)}
    return None


@rule(
    "CCA-175",
    "Body scan was truncated",
    "body_content",
    Severity.INFO,
    description="The body was larger than the scan limit, so later parts were not inspected.",
    why="Findings may be incomplete for large responses.",
    rec="Increase --max-body-bytes (up to the 10 MB ceiling) if the full body matters.",
    headers=[],
    tags=["body", "probe"],
    confidence=Confidence.LOW,
)
def body_truncated(ctx):
    scan = _scan(ctx)
    if scan is not None and scan.truncated:
        return {"evidence": [f"Scanned {scan.scanned_bytes} bytes; body was truncated"]}
    return None


@rule(
    "CCA-176",
    "Personal data or secrets in a response marked no-store",
    "body_content",
    Severity.INFO,
    description="The body contains sensitive patterns and the response is marked no-store, which is the correct control.",
    why="Confirms the sensitive payload is protected from caching.",
    rec="No action required; consider minimising the data returned.",
    headers=["Cache-Control"],
    tags=["body", "good-practice"],
    confidence=Confidence.LOW,
)
def pii_no_store(ctx):
    scan = _scan(ctx)
    if scan is None or not ctx.policy.is_no_store:
        return None
    if scan.has_pii or scan.has_secrets:
        return {"evidence": _samples(scan, _kinds(scan)) + cc_evidence(ctx)}
    return None


@rule(
    "CCA-177",
    "Body scan found nothing despite sensitivity indicators",
    "body_content",
    Severity.INFO,
    description="The heuristic signals suggest sensitive content, but the body scan found no personal data or secrets.",
    why="The content may be sensitive without containing recognisable patterns (for example, business data).",
    rec="Review the endpoint manually; absence of patterns is not proof of safety.",
    headers=[],
    tags=["body", "awareness"],
    confidence=Confidence.LOW,
)
def body_clean(ctx):
    scan = _scan(ctx)
    if scan is not None and ctx.is_sensitive and not scan.has_pii and not scan.structured:
        return {"evidence": ["Body scan: no personal-data, secret or structure signals"]}
    return None


@rule(
    "CCA-178",
    "GraphQL-shaped response is shared-cacheable",
    "body_content",
    Severity.LOW,
    description="The body looks like a GraphQL response and shared caches may store it.",
    why="GraphQL responses are usually user-specific and are keyed by URL, so different queries can collide in the cache.",
    rec="Do not share-cache GraphQL responses; use 'private' or 'no-store'.",
    headers=["Cache-Control"],
    cwe=[CWE524],
    refs=[RFC9111],
    tags=["body", "graphql", "shared-cache"],
    suggested="Cache-Control: private, no-store",
)
def graphql_shared(ctx):
    scan = _scan(ctx)
    if scan is None or not ctx.policy.shared_cache_permitted:
        return None
    notes = [n for n in scan.structured if "GraphQL" in n]
    if notes:
        return {"evidence": notes + cc_evidence(ctx)}
    return None


@rule(
    "CCA-179",
    "Payment-card numbers in a cacheable response body",
    "body_content",
    Severity.HIGH,
    description="The body contains sequences that pass the Luhn checksum and look like payment-card numbers, and the response can be cached.",
    why="Cardholder data in a cache is a reportable exposure and may violate PCI DSS storage requirements.",
    rec="Never return full card numbers; mark the response 'no-store' and notify the security team if real card data is confirmed.",
    headers=["Cache-Control"],
    cwe=[CWE359, CWE524],
    refs=[RFC9111],
    tags=["body", "pci", "shared-cache"],
    suggested="Cache-Control: no-store",
    confidence=Confidence.MEDIUM,
)
def card_numbers(ctx):
    scan = _scan(ctx)
    if scan is None or "credit_card" not in _kinds(scan):
        return None
    if ctx.policy.is_no_store:
        return None
    return {"evidence": _samples(scan, {"credit_card"}) + cc_evidence(ctx)}
