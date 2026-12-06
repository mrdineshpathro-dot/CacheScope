"""
Authentication profiles.

A profile is a small JSON/TOML/YAML document that describes how to
authenticate. Secrets are never stored in the file: every value may use
``${ENV_VAR}`` and is expanded at load time, and a missing variable is an
error rather than a silent empty string.

Example (``auth/staging.yaml``)::

    name: staging
    headers:
      X-Tenant: acme
    bearer_token: ${STAGING_TOKEN}
    cookies:
      session: ${STAGING_SESSION}
"""
from __future__ import annotations

import base64
import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Optional, Tuple

from cache_analyzer.utils.data import DataError, as_dict, load_structured
from cache_analyzer.utils.redaction import mask

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(value: str, what: str = "value") -> str:
    """Expand ``${VAR}`` references, failing loudly on missing variables."""

    def replace(match: re.Match) -> str:
        name = match.group(1)
        if name not in os.environ:
            raise DataError(f"Environment variable '{name}' referenced by {what} is not set.")
        return os.environ[name]

    return _ENV_RE.sub(replace, value)


@dataclass
class AuthProfile:
    name: str = "default"
    description: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    cookies: Dict[str, str] = field(default_factory=dict)
    bearer_token: Optional[str] = None
    basic: Optional[Tuple[str, str]] = None
    source: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any], source: str = "") -> AuthProfile:
        data = as_dict(data, "auth profile")
        headers = {str(k): expand_env(str(v), f"header '{k}'") for k, v in (data.get("headers") or {}).items()}
        cookies = {str(k): expand_env(str(v), f"cookie '{k}'") for k, v in (data.get("cookies") or {}).items()}
        bearer = data.get("bearer_token") or data.get("bearer")
        basic_raw = data.get("basic")
        basic: Optional[Tuple[str, str]] = None
        if isinstance(basic_raw, dict):
            basic = (
                expand_env(str(basic_raw.get("username", "")), "basic.username"),
                expand_env(str(basic_raw.get("password", "")), "basic.password"),
            )
        elif isinstance(basic_raw, str) and ":" in basic_raw:
            user, _, password = basic_raw.partition(":")
            basic = (expand_env(user, "basic username"), expand_env(password, "basic password"))
        return cls(
            name=str(data.get("name") or "default"),
            description=str(data.get("description") or ""),
            headers=headers,
            cookies=cookies,
            bearer_token=expand_env(str(bearer), "bearer_token") if bearer else None,
            basic=basic,
            source=source,
        )

    @classmethod
    def from_file(cls, path: str) -> AuthProfile:
        return cls.from_dict(as_dict(load_structured(path), "auth profile"), source=path)

    def apply(self, headers: Dict[str, str], cookies: Dict[str, str]) -> None:
        """Merge this profile into request headers/cookies (in place)."""
        for name, value in self.headers.items():
            headers.setdefault(name, value)
        if self.bearer_token:
            headers.setdefault("Authorization", f"Bearer {self.bearer_token}")
        if self.basic:
            token = base64.b64encode(f"{self.basic[0]}:{self.basic[1]}".encode()).decode("ascii")
            headers.setdefault("Authorization", f"Basic {token}")
        for name, value in self.cookies.items():
            cookies.setdefault(name, value)

    def summary(self) -> Dict[str, Any]:
        """Redacted description suitable for logs and reports."""
        return {
            "name": self.name,
            "source": self.source,
            "headers": sorted(self.headers.keys()),
            "cookies": sorted(self.cookies.keys()),
            "bearer_token": mask(self.bearer_token) if self.bearer_token else None,
            "basic": bool(self.basic),
        }
