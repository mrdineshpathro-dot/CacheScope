"""
Asynchronous batch fetching.

The async engine shares every safety property with the synchronous
fetcher (GET/HEAD only, scope checks on each hop, body cap, TLS
verification) and adds connection pooling, a global rate limiter and
bounded concurrency.
"""
from __future__ import annotations

import asyncio
import time
from typing import Callable, List, Optional, Tuple

import httpx

from cache_analyzer.fetcher import FetchError, FetchOptions, build_http_response, build_request_headers
from cache_analyzer.logger import get_logger
from cache_analyzer.models import HttpResponse, RedirectHop
from cache_analyzer.scope import Scope
from cache_analyzer.utils.validators import ValidationError, validate_method, validate_url

logger = get_logger()

FetchOutcome = Tuple[str, Optional[HttpResponse], Optional[str]]


class AsyncRateLimiter:
    """Global rate limiter shared by all concurrent fetches."""

    def __init__(self, rate_per_sec: float):
        self.interval = 1.0 / max(rate_per_sec, 0.1)
        self._next_allowed = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if now < self._next_allowed:
                await asyncio.sleep(self._next_allowed - now)
            self._next_allowed = max(self._next_allowed, now) + self.interval


async def _fetch_one(
    client: httpx.AsyncClient,
    url: str,
    options: FetchOptions,
    scope: Scope,
    limiter: Optional[AsyncRateLimiter],
) -> HttpResponse:
    validate_url(url)
    method = validate_method(options.method)
    options.method = method
    redirect_chain: List[RedirectHop] = []
    warnings: List[str] = []
    last_exc: Optional[Exception] = None
    attempts = max(1, options.retries + 1)

    for attempt in range(attempts):
        try:
            start = time.monotonic()
            current_url = url
            response = None
            for _ in range(options.max_redirects + 1):
                warning = scope.check(current_url, budget=options.budget, context="request")
                if warning:
                    warnings.append(warning)
                if limiter is not None:
                    await limiter.wait()
                headers = build_request_headers(options, current_url)
                response = await client.request(method, current_url, headers=headers)
                if response.is_redirect and options.follow_redirects:
                    redirect_chain.append(
                        RedirectHop(
                            url=str(response.url),
                            status_code=response.status_code,
                            headers={k: v for k, v in response.headers.items()},
                        )
                    )
                    next_url = response.headers.get("location")
                    if not next_url:
                        break
                    current_url = str(httpx.URL(current_url).join(next_url))
                    continue
                break
            elapsed = time.monotonic() - start
            if response is None:
                raise FetchError("No response received.")

            tls_version = None
            tls_cipher = None
            try:
                stream = response.extensions.get("network_stream")
                if stream is not None:
                    ssl_obj = stream.get_extra_info("ssl_object")
                    if ssl_obj is not None:
                        tls_version = ssl_obj.version()
                        cipher = ssl_obj.cipher()
                        if cipher:
                            tls_cipher = cipher[0]
            except Exception:  # pragma: no cover
                pass

            return build_http_response(
                url=url,
                final_url=str(response.url),
                status_code=response.status_code,
                http_version=response.http_version,
                reason=response.reason_phrase,
                headers={k: v for k, v in response.headers.items()},
                content=response.content,
                encoding=response.encoding,
                options=options,
                elapsed=elapsed,
                redirect_chain=redirect_chain,
                tls_version=tls_version,
                tls_cipher=tls_cipher,
                warnings=warnings,
            )
        except (httpx.TimeoutException, httpx.RequestError) as exc:
            last_exc = exc
            logger.warning("Async fetch error for %s: %s (attempt %d/%d)", url, exc, attempt + 1, attempts)
            if attempt + 1 < attempts:
                await asyncio.sleep(min(2 ** attempt * 0.25, 2.0))
        except ValidationError:
            raise
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            break

    raise FetchError(f"Failed to fetch {url}: {last_exc}") from last_exc


async def fetch_many(
    urls: List[str],
    options: FetchOptions,
    *,
    workers: int = 5,
    rate_limit: float = 5.0,
    on_result: Optional[Callable[[FetchOutcome], None]] = None,
) -> List[FetchOutcome]:
    """Fetch many URLs concurrently. Returns ``(url, response, error)`` tuples in input order."""
    scope = options.scope or Scope()
    semaphore = asyncio.Semaphore(max(1, workers))
    limiter = AsyncRateLimiter(rate_limit) if rate_limit else None

    client_kwargs = {
        "verify": not options.insecure,
        "follow_redirects": False,
        "timeout": options.timeout_seconds,
        "limits": httpx.Limits(max_connections=max(1, workers * 2), max_keepalive_connections=max(1, workers)),
    }
    if options.proxy:
        client_kwargs["proxy"] = options.proxy

    outcomes: List[FetchOutcome] = [None] * len(urls)  # type: ignore[list-item]

    async with httpx.AsyncClient(**client_kwargs) as client:

        async def worker(index: int, url: str) -> None:
            async with semaphore:
                try:
                    response = await _fetch_one(client, url, options, scope, limiter)
                    outcome: FetchOutcome = (url, response, None)
                except (FetchError, ValidationError) as exc:
                    outcome = (url, None, str(exc))
                except Exception as exc:  # noqa: BLE001
                    outcome = (url, None, f"{type(exc).__name__}: {exc}")
            outcomes[index] = outcome
            if on_result is not None:
                try:
                    on_result(outcome)
                except Exception:  # noqa: BLE001 - progress callbacks must never break a scan
                    logger.debug("progress callback failed", exc_info=True)

        await asyncio.gather(*(worker(index, url) for index, url in enumerate(urls)))

    return outcomes


def run_fetch_many(
    urls: List[str],
    options: FetchOptions,
    *,
    workers: int = 5,
    rate_limit: float = 5.0,
    on_result: Optional[Callable[[FetchOutcome], None]] = None,
) -> List[FetchOutcome]:
    """Synchronous wrapper around :func:`fetch_many`."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(fetch_many(urls, options, workers=workers, rate_limit=rate_limit, on_result=on_result))
    raise RuntimeError("run_fetch_many() cannot be called from a running event loop; await fetch_many() instead.")
