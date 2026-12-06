"""
CDN / proxy / origin fingerprinting and vendor-specific cache precedence.

Knowing which edge served a response tells us *which* header wins and
which remediation advice is actionable for the operator.
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

from cache_analyzer.models import Confidence, HttpResponse, VendorInfo

# (name, category, [(header, substring-or-None), ...]) -- any match wins.
SIGNATURES: List[Tuple[str, str, List[Tuple[str, Optional[str]]]]] = [
    ("Cloudflare", "cdn", [("cf-ray", None), ("cf-cache-status", None), ("server", "cloudflare"), ("via", "cloudflare")]),
    ("Fastly", "cdn", [("x-fastly-request-id", None), ("fastly-io-info", None), ("fastly-restarts", None), ("x-served-by", "cache-")]),
    ("Akamai", "cdn", [("x-akamai-transformed", None), ("akamai-grn", None), ("x-check-cacheable", None), ("x-akamai-request-id", None)]),
    ("Amazon CloudFront", "cdn", [("x-amz-cf-id", None), ("x-amz-cf-pop", None), ("via", "cloudfront")]),
    ("Azure Front Door", "cdn", [("x-azure-ref", None), ("x-msedge-ref", None)]),
    ("Vercel", "cdn", [("x-vercel-id", None), ("server", "vercel")]),
    ("Netlify", "cdn", [("x-nf-request-id", None), ("server", "netlify")]),
    ("Google Cloud CDN", "cdn", [("via", "google"), ("server", "Google Frontend")]),
    ("Imperva", "cdn", [("x-iinfo", None), ("x-cdn", "imperva")]),
    ("Sucuri", "cdn", [("server", "sucuri"), ("x-sucuri-id", None)]),
    ("Varnish", "proxy", [("x-varnish", None), ("via", "varnish")]),
    ("Envoy", "proxy", [("server", "envoy"), ("x-envoy-upstream-service-time", None)]),
    ("HAProxy", "proxy", [("server", "haproxy")]),
    ("Nginx", "origin", [("server", "nginx"), ("x-accel-expires", None)]),
    ("Apache", "origin", [("server", "apache")]),
    ("Caddy", "origin", [("server", "caddy")]),
    ("Microsoft IIS", "origin", [("server", "microsoft-iis"), ("x-aspnet-version", None), ("x-powered-by", "asp.net")]),
    ("Express", "origin", [("x-powered-by", "express")]),
    ("PHP", "origin", [("x-powered-by", "php")]),
]

# Which cache-control header wins at the edge, per vendor.
PRECEDENCE: Dict[str, str] = {
    "Cloudflare": "Cloudflare-CDN-Cache-Control > CDN-Cache-Control > Cache-Control (plus Cache Rules / Page Rules overrides).",
    "Fastly": "Surrogate-Control > Cache-Control; Surrogate-Key controls cache-key grouping and purging.",
    "Akamai": "Edge configuration (Cache Control Manager / Edge-Control) often overrides origin Cache-Control.",
    "Amazon CloudFront": "CloudFront cache policy and behavior settings can override origin Cache-Control; CDN-Cache-Control is honoured when the policy allows it.",
    "Azure Front Door": "Front Door caching rules and CDN-Cache-Control take precedence over origin Cache-Control.",
    "Vercel": "Vercel edge config and Cache-Control; CDN-Cache-Control is honoured for the edge network.",
    "Netlify": "Netlify CDN honours CDN-Cache-Control and custom headers; Cache-Control still applies to browsers.",
    "Varnish": "VCL (vcl_backend_response) commonly rewrites TTL regardless of origin Cache-Control.",
    "Nginx": "proxy_cache_valid / X-Accel-Expires override origin Cache-Control for the proxy cache.",
}


def _header_lookup(response: HttpResponse, name: str) -> Optional[str]:
    return response.get_header(name)


def fingerprint(response: HttpResponse) -> VendorInfo:
    """Identify the CDN / proxy / origin stack from response headers."""
    info = VendorInfo()
    detected: List[str] = []
    best: Optional[Tuple[str, str, List[str]]] = None
    rank = {"cdn": 3, "proxy": 2, "origin": 1, "unknown": 0}

    for name, category, conditions in SIGNATURES:
        evidence: List[str] = []
        for header, needle in conditions:
            value = _header_lookup(response, header)
            if value is None:
                continue
            if needle is None or needle.lower() in value.lower():
                evidence.append(f"{header}: {value[:80]}")
        if evidence:
            detected.append(name)
            if best is None or rank[category] > rank[best[1]]:
                best = (name, category, evidence)

    if best:
        info.name, info.category, info.evidence = best
        info.confidence = Confidence.HIGH if len(best[2]) > 1 else Confidence.MEDIUM
        note = PRECEDENCE.get(best[0])
        if note:
            info.notes.append(note)
    info.detected = detected
    if len(detected) > 1:
        info.notes.append("Multiple cache layers detected: " + ", ".join(detected))
    return info
