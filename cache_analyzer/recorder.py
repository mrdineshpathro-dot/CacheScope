"""
Response recorder and replay.

``--record-dir`` saves every fetched response (headers, body, request
context) as a JSON fixture. Fixtures can be re-analyzed offline with
``analyze --json`` or ``batch --responses-dir``, and double as
regression-test inputs.
"""
from __future__ import annotations

import hashlib
import os
import time
from typing import List

from cache_analyzer.models import HttpResponse
from cache_analyzer.parser import parse_json_response_file
from cache_analyzer.utils.validators import ValidationError, validate_file_path


def record_path_for(url: str, method: str, directory: str, vantage: str = "") -> str:
    digest = hashlib.sha1(f"{method}|{url}|{vantage}|{time.time()}".encode()).hexdigest()[:12]
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in url.split("://", 1)[-1])[:60]
    return os.path.join(directory, f"{safe or 'response'}-{digest}.json")


def record_response(response: HttpResponse, directory: str) -> str:
    """Write ``response`` to ``directory`` as JSON and return the path."""
    os.makedirs(directory, exist_ok=True)
    method = response.request.method if response.request else "GET"
    path = record_path_for(response.url, method, directory, response.vantage or "")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(response.model_dump_json(indent=2))
    return path


def load_recorded(path: str) -> HttpResponse:
    """Load a recorded response fixture."""
    return parse_json_response_file(validate_file_path(path))


def load_directory(directory: str) -> List[HttpResponse]:
    """Load every ``*.json`` fixture in a directory."""
    if not os.path.isdir(directory):
        raise ValidationError(f"Not a directory: {directory}")
    responses: List[HttpResponse] = []
    for name in sorted(os.listdir(directory)):
        if not name.endswith(".json"):
            continue
        try:
            responses.append(load_recorded(os.path.join(directory, name)))
        except (ValidationError, ValueError) as exc:
            raise ValidationError(f"{name}: {exc}") from exc
    return responses
