"""Shared pytest fixtures for the Cache-Control Analyzer test-suite."""
from __future__ import annotations

import httpx
import pytest

from cache_analyzer.models import HttpRequest, HttpResponse


@pytest.fixture
def patch_transport(monkeypatch):
    """Return a callable that routes every httpx client through ``handler``."""

    def _patch(handler):
        transport = httpx.MockTransport(handler)
        original_client = httpx.Client
        original_async = httpx.AsyncClient

        def client_factory(*args, **kwargs):
            kwargs["transport"] = transport
            return original_client(*args, **kwargs)

        def async_factory(*args, **kwargs):
            kwargs["transport"] = transport
            return original_async(*args, **kwargs)

        monkeypatch.setattr(httpx, "Client", client_factory)
        monkeypatch.setattr(httpx, "AsyncClient", async_factory)
        return transport

    return _patch


@pytest.fixture
def make_response():
    """Build an :class:`HttpResponse` with sensible defaults."""

    def _make(url="https://example.com/account", status=200, headers=None, body=None, request_headers=None, **kwargs):
        request = None
        if request_headers is not None:
            request = HttpRequest(method=kwargs.pop("method", "GET"), url=url, headers=request_headers)
        return HttpResponse(
            url=url,
            status_code=status,
            headers=headers or {},
            body=body,
            request=request,
            **kwargs,
        )

    return _make
