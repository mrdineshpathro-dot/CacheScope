"""
Network classification helpers used by the scope lock / SSRF guard.

The tool fetches operator-supplied URLs. Whenever it is exposed to a
less-trusted caller (web GUI, REST API, watch mode) or the operator asks
for strict scoping, every URL -- including each redirect hop -- is
resolved and checked against private, loopback, link-local and cloud
metadata address space.
"""
from __future__ import annotations

import ipaddress
import socket
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

# Cloud instance-metadata endpoints (AWS/GCP/Azure IMDS, Alibaba, Oracle).
METADATA_IPS = {
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "fd00:ec2::254",
}
METADATA_HOSTS = {"metadata.google.internal", "metadata", "metadata.goog"}

_INTERNAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".intranet")

_RANK = {"public": 0, "unknown": 1, "private": 2, "link_local": 3, "loopback": 4, "metadata": 5}


def classify_ip(ip: str) -> str:
    """Classify a literal IP address."""
    try:
        addr = ipaddress.ip_address(ip.strip("[]"))
    except ValueError:
        return "unknown"
    if str(addr) in METADATA_IPS:
        return "metadata"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_private:
        return "private"
    if addr.is_reserved or addr.is_multicast or addr.is_unspecified:
        return "private"
    return "public"


def resolve_host(host: str, port: int = 80) -> List[str]:
    """Resolve a hostname to a list of IP literals (empty list on failure)."""
    if not host:
        return []
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    seen: List[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def host_of(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def port_of(url: str) -> int:
    try:
        parts = urlsplit(url)
    except ValueError:
        return 80
    if parts.port:
        return parts.port
    return 443 if parts.scheme.lower() == "https" else 80


def classify_host(host: str, resolve: bool = True) -> str:
    """Classify a hostname or IP literal.

    Returns one of ``public``, ``private``, ``loopback``, ``link_local``,
    ``metadata`` or ``unknown``. When ``resolve`` is true, DNS is consulted
    and the most sensitive classification among the answers wins (this is
    what makes the DNS-rebinding guard effective).
    """
    if not host:
        return "unknown"
    lowered = host.lower().strip("[]")
    if lowered in METADATA_HOSTS:
        return "metadata"
    try:
        ipaddress.ip_address(lowered)
        return classify_ip(lowered)
    except ValueError:
        pass
    if lowered == "localhost" or lowered.endswith(_INTERNAL_SUFFIXES):
        return "loopback" if lowered == "localhost" else "private"
    if not resolve:
        return "unknown"
    ips = resolve_host(lowered, 80)
    if not ips:
        return "unknown"
    return max((classify_ip(ip) for ip in ips), key=lambda c: _RANK.get(c, 1))


def is_sensitive_classification(classification: str) -> bool:
    return classification in {"private", "loopback", "link_local", "metadata"}


def same_origin(a: str, b: str) -> bool:
    """True when two URLs share scheme, host and effective port."""
    try:
        pa, pb = urlsplit(a), urlsplit(b)
    except ValueError:
        return False
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and (pa.hostname or "").lower() == (pb.hostname or "").lower()
        and port_of(a) == port_of(b)
    )


def host_matches(host: str, pattern: str) -> bool:
    """Scope-pattern matching.

    * ``example.com``  -- exact host only
    * ``*.example.com`` -- any subdomain (not the apex)
    * ``.example.com``  -- apex and all subdomains
    """
    host = (host or "").lower().rstrip(".")
    pattern = (pattern or "").lower().strip().rstrip(".")
    if not host or not pattern:
        return False
    if pattern.startswith("*."):
        return host.endswith("." + pattern[2:]) and host != pattern[2:]
    if pattern.startswith("."):
        base = pattern[1:]
        return host == base or host.endswith("." + base)
    return host == pattern


def split_host_port(netloc: str) -> Tuple[str, Optional[int]]:
    host = netloc
    port: Optional[int] = None
    if host.startswith("["):
        end = host.find("]")
        if end != -1:
            port_part = host[end + 1 :]
            host = host[1:end]
            if port_part.startswith(":"):
                try:
                    port = int(port_part[1:])
                except ValueError:
                    port = None
        return host, port
    if ":" in host:
        host, _, port_text = host.rpartition(":")
        try:
            port = int(port_text)
        except ValueError:
            port = None
    return host, port
