"""HTTP transport: httpx client with timeouts, retries and redirect tracing.

Passive by design: manual redirect handling (``follow_redirects=False``) so
every hop is recorded, one GET per URL in the chain, and no fuzzing.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

import httpx

DEFAULT_USER_AGENT = (
    "WebSentinel/1.0 (+https://github.com/mrdineshpathro; "
    "passive security configuration auditor)"
)
REDIRECT_STATUSES = {301, 302, 303, 307, 308}


@dataclass
class RedirectHop:
    """One step of a redirect chain."""

    url: str
    status_code: int
    location: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialise this hop."""
        return {"url": self.url, "status_code": self.status_code,
                "location": self.location}


@dataclass
class FetchResult:
    """Outcome of tracing a URL (final response + full hop list)."""

    url: str
    final_url: str = ""
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    set_cookie: list[str] = field(default_factory=list)
    body: str = ""
    hops: list[RedirectHop] = field(default_factory=list)
    elapsed_ms: float = 0.0
    error: str | None = None

    def hops_as_dicts(self) -> list[dict[str, Any]]:
        """Serialise hops for reports / the redirects module."""
        return [h.to_dict() for h in self.hops]


class HttpClient:
    """Thin, retrying wrapper around :class:`httpx.Client`.

    Args:
        timeout: Overall per-request timeout in seconds.
        retries: Extra attempts on connection errors (with backoff).
        user_agent: Configurable User-Agent header.
        verify: Verify TLS certificates (keep True for real scans).
    """

    def __init__(
        self,
        timeout: float = 10.0,
        retries: int = 2,
        user_agent: str = DEFAULT_USER_AGENT,
        verify: bool = True,
    ) -> None:
        self.timeout = timeout
        self.retries = retries
        self.user_agent = user_agent
        self._client = httpx.Client(
            timeout=httpx.Timeout(timeout, connect=min(5.0, timeout)),
            verify=verify,
            follow_redirects=False,
            headers={"User-Agent": user_agent,
                     "Accept": "text/html,application/xhtml+xml,*/*"},
        )

    def close(self) -> None:
        """Close the underlying httpx client."""
        self._client.close()

    def __enter__(self) -> "HttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _get(self, url: str) -> httpx.Response:
        """GET ``url`` with bounded retries on transient network errors."""
        last_error: Exception | None = None
        for attempt in range(self.retries + 1):
            try:
                return self._client.get(url)
            except httpx.RequestError as exc:  # connect/read/timeout errors
                last_error = exc
                if attempt < self.retries:
                    time.sleep(0.5 * (attempt + 1))
        assert last_error is not None
        raise last_error

    def fetch(self, url: str, max_hops: int = 10) -> FetchResult:
        """Fetch ``url`` tracing redirects hop-by-hop up to ``max_hops``.

        Stops on a redirect loop (a URL seen twice) instead of spinning.
        Never raises for network problems — they land in ``error``.
        """
        start = time.monotonic()
        result = FetchResult(url=url)
        current = url
        seen: set[str] = set()
        try:
            for _ in range(max_hops + 1):
                if current in seen:
                    result.error = f"Redirect loop detected at {current}"
                    break
                seen.add(current)
                response = self._get(current)
                location = response.headers.get("location", "")
                result.hops.append(
                    RedirectHop(current, response.status_code, location))
                if response.status_code in REDIRECT_STATUSES and location:
                    current = str(response.url.join(location))
                    continue
                result.final_url = current
                result.status_code = response.status_code
                result.headers = {k.lower(): v for k, v in response.headers.items()}
                result.set_cookie = response.headers.get_list("set-cookie")
                result.body = response.text
                break
            else:
                result.error = f"Exceeded max redirect hops ({max_hops})"
                result.final_url = current
        except httpx.RequestError as exc:
            result.error = f"{type(exc).__name__}: {exc}"
            result.final_url = current
        except Exception as exc:  # defensive: report, never crash a scan
            result.error = f"{type(exc).__name__}: {exc}"
            result.final_url = current
        result.elapsed_ms = (time.monotonic() - start) * 1000.0
        return result

    def probe_https_enforcement(self, https_url: str) -> dict[str, Any]:
        """Check the http:// twin of an https URL redirects to https.

        Returns a dict with ``enforced``, ``status_code``, ``location`` and
        ``error`` keys. One extra passive GET to ``http://host/``.
        """
        from urllib.parse import urlparse

        parsed = urlparse(https_url)
        if parsed.scheme != "https":
            return {"enforced": False, "status_code": None, "location": "",
                    "error": "Target URL is not https"}
        http_url = parsed._replace(scheme="http").geturl()
        try:
            response = self._get(http_url)
        except Exception as exc:
            return {"enforced": False, "status_code": None, "location": "",
                    "error": f"{type(exc).__name__}: {exc}"}
        location = response.headers.get("location", "")
        enforced = bool(
            response.status_code in REDIRECT_STATUSES
            and location.startswith("https://")
        )
        return {"enforced": enforced, "status_code": response.status_code,
                "location": location, "error": None}
