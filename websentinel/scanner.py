"""Scan orchestration: HTTP fetch + every passive check module -> ScanResult."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import urlparse

from websentinel.core.http import DEFAULT_USER_AGENT, HttpClient
from websentinel.models import ScanResult, make_check, status_for_fraction
from websentinel.modules import cookies as cookies_mod
from websentinel.modules import headers as headers_mod
from websentinel.modules import mixed_content as mixed_mod
from websentinel.modules import redirects as redirects_mod
from websentinel.modules import tls as tls_mod


def normalize_url(url: str) -> str:
    """Add ``https://`` when the user passes a bare host/path."""
    url = (url or "").strip()
    if not url:
        raise ValueError("URL must not be empty")
    if "://" not in url:
        url = f"https://{url}"
    return url


def run_scan(
    url: str,
    timeout: float = 10.0,
    user_agent: str = DEFAULT_USER_AGENT,
    retries: int = 2,
    max_hops: int = 10,
    probe_https: bool = True,
    tls_timeout: float = 5.0,
    verify_tls: bool = True,
) -> ScanResult:
    """Run a complete passive scan and return a scored :class:`ScanResult`.

    Passive only: one GET per redirect hop, one http:// probe, and TLS
    handshakes. No exploitation, fuzzing or brute force.
    """
    target = normalize_url(url)
    result = ScanResult(
        url=target,
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )
    with HttpClient(timeout=timeout, retries=retries,
                    user_agent=user_agent, verify=verify_tls) as client:
        fetched = client.fetch(target, max_hops=max_hops)
        enforcement = (
            client.probe_https_enforcement(fetched.final_url or target)
            if probe_https else None
        )

    result.final_url = fetched.final_url or target
    result.status_code = fetched.status_code
    result.elapsed_ms = fetched.elapsed_ms
    result.error = fetched.error
    result.headers = fetched.headers

    # Redirects / HTTPS enforcement
    redirect_check, chain = redirects_mod.check_redirects(
        fetched.hops_as_dicts(), target, enforcement)
    result.redirects = chain

    # Security headers (against the final URL's scheme)
    header_checks = headers_mod.analyze_headers(
        fetched.headers, url=result.final_url or target)

    # Cookies
    cookie_checks, parsed_cookies = cookies_mod.analyze_cookies(
        fetched.set_cookie, url=result.final_url or target)
    result.cookies = [c.to_dict() for c in parsed_cookies]

    # TLS (skipped gracefully for plain-http targets by analyze_tls)
    tls_info, tls_checks = tls_mod.scan_tls(
        result.final_url or target, timeout=tls_timeout)
    result.tls = tls_info

    # Mixed content on the final page body
    mixed_report, mixed_issues = mixed_mod.analyze_mixed_content(
        fetched.body, result.final_url or target)
    result.mixed_content = mixed_report
    if not mixed_report["is_https_page"]:
        mixed_check = make_check(
            "mixed_content", "Mixed content", "mixed_content", "info",
            "Page is not HTTPS, so mixed-content does not apply.")
    elif mixed_report["count"] == 0:
        mixed_check = make_check(
            "mixed_content", "Mixed content", "mixed_content", "pass",
            "No http:// sub-resources loaded by this HTTPS page.")
    else:
        fraction = max(0.0, 1.0 - 0.25 * mixed_report["count"])
        mixed_check = make_check(
            "mixed_content", "Mixed content", "mixed_content",
            status_for_fraction(fraction),
            f"{mixed_report['count']} mixed-content finding(s): "
            + "; ".join(mixed_issues),
            "Load every sub-resource over HTTPS (or protocol-relative).",
            fraction=fraction)

    result.checks = [redirect_check, *header_checks, *cookie_checks,
                     *tls_checks, mixed_check]
    result.apply_score()
    return result


def host_of_url(url: str) -> str:
    """Hostname of a scanned URL (for history lookups)."""
    return (urlparse(url).hostname or url).lower()
