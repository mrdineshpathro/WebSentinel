"""Redirect-chain inspection: hops, loops, downgrades, HTTPS enforcement."""

from __future__ import annotations

from typing import Any

from websentinel.models import CheckResult, make_check

MAX_HOPS = 10


def analyze_chain(
    hops: list[dict[str, Any]], url: str
) -> dict[str, Any]:
    """Analyse a hop list (dicts with url/status_code/location).

    Returns ``{hops, loop, downgrade, hop_count, issues}``. Pure function —
    the network tracing lives in ``core.http``.
    """
    issues: list[str] = []
    seen: set[str] = set()
    loop = False
    downgrade = False
    previous_scheme = ""
    for hop in hops:
        hop_url = str(hop.get("url", ""))
        if hop_url in seen:
            loop = True
            issues.append(f"Redirect loop at {hop_url}")
        seen.add(hop_url)
        scheme = hop_url.split("://", 1)[0].lower()
        if previous_scheme == "https" and scheme == "http":
            downgrade = True
            issues.append(f"HTTPS-to-HTTP downgrade at {hop_url}")
        if scheme:
            previous_scheme = scheme
        location = str(hop.get("location", ""))
        if location.startswith("http://") and scheme == "https":
            downgrade = True
            issues.append(f"Redirect downgrades to {location}")
    if len(hops) > MAX_HOPS:
        issues.append(f"Chain too long: {len(hops)} hops (max {MAX_HOPS})")
    if hops and int(hops[-1].get("status_code", 0) or 0) >= 400:
        issues.append(f"Final status {hops[-1].get('status_code')}")
    return {"hops": hops, "loop": loop, "downgrade": downgrade,
            "hop_count": len(hops), "issues": issues}


def check_redirects(
    hops: list[dict[str, Any]],
    url: str,
    https_enforcement: dict[str, Any] | None = None,
) -> tuple[CheckResult, dict[str, Any]]:
    """Build the scored ``https_redirect`` check plus chain diagnostics."""
    chain = analyze_chain(hops, url)
    chain["https_enforcement"] = https_enforcement or {}
    enforced = bool((https_enforcement or {}).get("enforced"))

    if chain["downgrade"]:
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "fail",
            "HTTPS-to-HTTP downgrade detected: " + "; ".join(chain["issues"]),
            "Never redirect https -> http; upgrade every hop to HTTPS.",
            fraction=0.0), chain
    if chain["loop"]:
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "fail", "Redirect loop detected: " + "; ".join(chain["issues"]),
            "Fix the redirect loop so the chain terminates.", fraction=0.0), chain

    is_https = url.lower().startswith("https://")
    if not is_https:
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "fail",
            f"Target URL is plain HTTP ({url}); no HTTPS enforcement.",
            "Redirect all HTTP traffic to HTTPS with a 301/308.",
            fraction=0.0), chain

    hops_text = " -> ".join(
        f"{h.get('url')} [{h.get('status_code')}]" for h in hops) or url
    if enforced:
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "pass",
            f"HTTP redirects to HTTPS. Chain: {hops_text}"), chain
    if https_enforcement and https_enforcement.get("error"):
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "warn",
            f"HTTPS target OK, but http:// probe failed "
            f"({https_enforcement['error']}). Chain: {hops_text}",
            "Ensure http:// redirects to https://.", fraction=0.5), chain
    if https_enforcement is not None:
        return make_check(
            "https_redirect", "HTTPS enforcement & redirects", "redirects",
            "warn",
            f"http:// variant did not redirect to HTTPS "
            f"(status {https_enforcement.get('status_code')}). "
            f"Chain: {hops_text}",
            "301/308-redirect every http:// URL to its https:// twin.",
            fraction=0.5), chain
    # No probe information (offline analysis): judge only the traced chain.
    return make_check(
        "https_redirect", "HTTPS enforcement & redirects", "redirects", "pass",
        f"HTTPS chain terminates without downgrade. Chain: {hops_text}"), chain
