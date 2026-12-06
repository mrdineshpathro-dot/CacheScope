"""
Remediation snippet generator.

Each finding is mapped to a *remediation intent* (no-store, private,
revalidate, vary, shorten, ...) and then rendered as a ready-to-paste
snippet for the operator's stack.
"""
from __future__ import annotations

from typing import Dict, List
from urllib.parse import urlsplit

from cache_analyzer.models import Finding, Report

STACKS = (
    "nginx", "apache", "caddy", "iis", "cloudflare", "cloudfront", "fastly",
    "varnish", "vercel", "netlify", "express", "django", "rails", "spring",
)

_INTENT_BY_DIRECTIVE = {
    "no-store": "no_store",
    "private": "private",
    "no-cache": "no_cache",
    "must-revalidate": "revalidate",
    "max-age=0": "revalidate",
}

_RULE_INTENTS = {
    "CCA-012": "review", "CCA-013": "review", "CCA-050": "revalidate", "CCA-051": "review",
    "CCA-052": "no_store", "CCA-054": "revalidate", "CCA-056": "review", "CCA-059": "shorten",
    "CCA-060": "vary", "CCA-061": "vary", "CCA-064": "review", "CCA-065": "vary",
    "CCA-069": "review", "CCA-070": "revalidate", "CCA-071": "revalidate", "CCA-072": "review",
    "CCA-073": "review", "CCA-075": "shorten", "CCA-076": "review", "CCA-078": "review",
    "CCA-082": "shorten", "CCA-089": "no_store", "CCA-096": "no_store", "CCA-101": "vary",
    "CCA-104": "vary", "CCA-110": "no_store", "CCA-112": "no_store", "CCA-115": "no_store",
    "CCA-116": "no_store", "CCA-120": "no_cache", "CCA-122": "no_store", "CCA-127": "no_store",
    "CCA-129": "no_store", "CCA-139": "no_store", "CCA-141": "no_store", "CCA-142": "no_store",
    "CCA-145": "no_store", "CCA-147": "no_store", "CCA-150": "revalidate", "CCA-151": "no_store",
    "CCA-156": "no_store", "CCA-158": "no_store", "CCA-159": "review", "CCA-180": "review",
    "CCA-181": "vary", "CCA-182": "review",
}

_INTENT_HEADER = {
    "no_store": "Cache-Control: no-store",
    "private": "Cache-Control: private, no-cache, must-revalidate",
    "no_cache": "Cache-Control: no-cache, must-revalidate",
    "revalidate": "Cache-Control: must-revalidate, proxy-revalidate",
    "shorten": "Cache-Control: public, max-age=300",
    "vary": "Vary: Accept-Encoding, Origin",
}


def path_of(url: str) -> str:
    try:
        return urlsplit(url).path or "/"
    except ValueError:
        return "/"


def intent_for(finding: Finding) -> str:
    """Map a finding to a remediation intent."""
    suggested = (finding.suggested_header or "").lower()
    if suggested.startswith("vary"):
        return "vary"
    if suggested.startswith("cdn-cache-control") or suggested.startswith("surrogate-control") or suggested.startswith("cloudflare"):
        return "no_store"
    if suggested.startswith("x-accel-expires"):
        return "no_store"
    if suggested.startswith("cache-control"):
        for directive, intent in _INTENT_BY_DIRECTIVE.items():
            if directive in suggested:
                return intent
    if finding.rule_id in _RULE_INTENTS:
        return _RULE_INTENTS[finding.rule_id]
    if finding.severity.value in ("HIGH", "MEDIUM"):
        return "no_store"
    return "review"


def _nginx(intent: str, path: str) -> str:
    header = {
        "no_store": 'add_header Cache-Control "no-store" always;\n    add_header Pragma "no-cache" always;\n    proxy_no_cache 1;\n    proxy_cache_bypass 1;',
        "private": 'add_header Cache-Control "private, no-cache, must-revalidate" always;',
        "no_cache": 'add_header Cache-Control "no-cache, must-revalidate" always;',
        "revalidate": 'add_header Cache-Control "must-revalidate, proxy-revalidate" always;',
        "shorten": 'add_header Cache-Control "public, max-age=300" always;',
        "vary": 'add_header Vary "Accept-Encoding, Origin" always;',
    }.get(intent, "# Review the caching policy for this location")
    return f"location {path} {{\n    {header}\n}}"


def _apache(intent: str, path: str) -> str:
    if intent == "vary":
        body = "Header append Vary Accept-Encoding\n  Header append Vary Origin"
    elif intent == "review":
        body = "# Review the caching policy for this path"
    else:
        value = _INTENT_HEADER.get(intent, "no-store").split(": ", 1)[1]
        body = f'Header always set Cache-Control "{value}"'
        if intent == "no_store":
            body += "\n  ExpiresActive Off"
    return f'<IfModule mod_headers.c>\n  # {path}\n  {body}\n</IfModule>'


def _caddy(intent: str, path: str) -> str:
    if intent == "vary":
        return f'{path} {{\n    header Vary "Accept-Encoding, Origin"\n}}'
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store")
    return f'{path} {{\n    header {value}\n}}'


def _iis(intent: str, path: str) -> str:
    if intent == "vary":
        return (
            '<!-- web.config -->\n<configuration><system.webServer><httpProtocol><customHeaders>\n'
            '  <add name="Vary" value="Accept-Encoding, Origin" />\n'
            "</customHeaders></httpProtocol></system.webServer></configuration>"
        )
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store").split(": ", 1)[1]
    cache = ""
    if intent == "no_store":
        cache = (
            "\n<caching><profiles><add extension=\".\" policy=\"DisableCache\" kernelCachePolicy=\"DisableCache\" /></profiles></caching>"
        )
    return (
        f"<!-- web.config ({path}) -->\n<configuration><system.webServer>\n"
        f'<httpProtocol><customHeaders><add name="Cache-Control" value="{value}" /></customHeaders></httpProtocol>{cache}\n'
        "</system.webServer></configuration>"
    )


def _cloudflare(intent: str, path: str) -> str:
    expression = f'(http.request.uri.path eq "{path}")'
    if intent in ("no_store", "private", "no_cache"):
        action = "Cache eligibility: Bypass cache"
        header_rule = 'Response header transform: Set "Cache-Control" to "no-store"'
    elif intent == "shorten":
        action = "Cache eligibility: Eligible for cache; Edge TTL: 5 minutes; Browser TTL: 5 minutes"
        header_rule = 'Response header transform: Set "Cache-Control" to "public, max-age=300"'
    elif intent == "vary":
        action = "Cache eligibility: unchanged"
        header_rule = 'Response header transform: Set "Vary" to "Accept-Encoding, Origin"'
    else:
        action = "Review the cache rule for this path"
        header_rule = ""
    return f"Cache Rule\n  When: {expression}\n  Then: {action}\n{header_rule}".rstrip()


def _cloudfront(intent: str, path: str) -> str:
    if intent in ("no_store", "private", "no_cache"):
        policy = 'Use the AWS managed cache policy "CachingDisabled" for this behavior.'
        ttl = "Minimum/Default/Maximum TTL: 0"
    elif intent == "shorten":
        policy = "Use a custom cache policy with a short TTL."
        ttl = "Minimum TTL 0, Default TTL 300, Maximum TTL 300"
    else:
        policy = "Review the cache policy for this behavior."
        ttl = ""
    return f'Behavior path pattern: {path}\n  {policy}\n  {ttl}'.rstrip()


def _fastly(intent: str, path: str) -> str:
    if intent == "vary":
        return f'sub vcl_backend_response {{\n  if (req.url ~ "^{path}") {{\n    set beresp.http.Vary = "Accept-Encoding, Origin";\n  }}\n}}'
    value = "no-store" if intent in ("no_store", "private", "no_cache") else "max-age=300"
    return (
        f'sub vcl_backend_response {{\n  if (req.url ~ "^{path}") {{\n'
        f'    set beresp.http.Surrogate-Control = "{value}";\n    set beresp.ttl = 0s;\n  }}\n}}'
    )


def _varnish(intent: str, path: str) -> str:
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store")
    ttl = "0s" if intent in ("no_store", "private", "no_cache") else "300s"
    return (
        f'sub vcl_backend_response {{\n  if (req.url ~ "^{path}") {{\n'
        f'    set beresp.http.Cache-Control = "{value.split(": ", 1)[1]}";\n    set beresp.ttl = {ttl};\n  }}\n}}'
    )


def _vercel(intent: str, path: str) -> str:
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store")
    return (
        '// vercel.json\n{\n  "headers": [\n    {\n      "source": "'
        + path
        + '",\n      "headers": [{ "key": "'
        + value.split(": ", 1)[0]
        + '", "value": "'
        + value.split(": ", 1)[1]
        + '" }]\n    }\n  ]\n}'
    )


def _netlify(intent: str, path: str) -> str:
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store")
    return f"# _headers\n{path}\n  {value}"


def _express(intent: str, path: str) -> str:
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store")
    name, _, header_value = value.partition(": ")
    return f"// Express middleware for {path}\napp.use('{path}', (req, res, next) => {{\n  res.set('{name}', '{header_value}');\n  next();\n}});"


def _django(intent: str, path: str) -> str:
    if intent == "no_store":
        return f"# views.py ({path})\nfrom django.views.decorators.cache import never_cache\n\n@never_cache\ndef view(request):\n    ..."
    value = _INTENT_HEADER.get(intent, "Cache-Control: private").split(": ", 1)[1]
    return f"# views.py ({path})\ndef view(request):\n    response = ...\n    response['Cache-Control'] = '{value}'\n    return response"


def _rails(intent: str, path: str) -> str:
    if intent == "no_store":
        return f"# {path}\nclass ExampleController < ApplicationController\n  before_action :no_store\n\n  private\n\n  def no_store\n    response.headers['Cache-Control'] = 'no-store'\n  end\nend"
    value = _INTENT_HEADER.get(intent, "Cache-Control: private").split(": ", 1)[1]
    return f"# {path}\nresponse.headers['Cache-Control'] = '{value}'"


def _spring(intent: str, path: str) -> str:
    if intent in ("no_store", "private", "no_cache"):
        return f"// {path}\n@GetMapping(\"{path}\")\npublic ResponseEntity<?> handler() {{\n    return ResponseEntity.ok()\n        .cacheControl(CacheControl.noStore())\n        .body(service.load());\n}}"
    value = _INTENT_HEADER.get(intent, "Cache-Control: no-store").split(": ", 1)[1]
    return f"// {path}\n@GetMapping(\"{path}\")\npublic ResponseEntity<?> handler() {{\n    return ResponseEntity.ok()\n        .header(\"Cache-Control\", \"{value}\")\n        .body(service.load());\n}}"


_GENERATORS = {
    "nginx": _nginx, "apache": _apache, "caddy": _caddy, "iis": _iis,
    "cloudflare": _cloudflare, "cloudfront": _cloudfront, "fastly": _fastly,
    "varnish": _varnish, "vercel": _vercel, "netlify": _netlify,
    "express": _express, "django": _django, "rails": _rails, "spring": _spring,
}


def snippet_for(finding: Finding, target: str, stack: str) -> str:
    """Return a remediation snippet for ``finding`` on ``stack``."""
    generator = _GENERATORS.get(stack)
    if generator is None:
        raise ValueError(f"Unknown stack '{stack}'. Available: {', '.join(STACKS)}")
    return generator(intent_for(finding), path_of(target))


def remediation_for(finding: Finding, target: str) -> Dict[str, str]:
    return {stack: snippet_for(finding, target, stack) for stack in STACKS}


def render_fix(report: Report, stack: str, *, min_severity: str = "LOW") -> str:
    """Render remediation snippets for every actionable finding in a report."""
    order = {"HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFORMATIONAL": 1}
    threshold = order.get(min_severity.upper(), 2)
    lines: List[str] = [f"# Remediation snippets ({stack})", ""]
    count = 0
    for result in report.results:
        actionable = [f for f in result.findings if order.get(f.severity.value, 0) >= threshold and intent_for(f) != "review"]
        if not actionable:
            continue
        lines.append(f"## {result.target}")
        lines.append("")
        for finding in actionable:
            count += 1
            lines.append(f"### [{finding.severity.value}] {finding.rule_id} — {finding.title}")
            lines.append("")
            lines.append("```")
            lines.append(snippet_for(finding, result.target, stack))
            lines.append("```")
            lines.append("")
    if count == 0:
        lines.append("No actionable findings for this severity threshold.")
    return "\n".join(lines)
