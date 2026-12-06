"""Security-header analysis (pure functions over a header mapping).

Covers CSP, HSTS, X-Frame-Options / frame-ancestors, X-Content-Type-Options,
Referrer-Policy, Permissions-Policy, COOP, CORP and Server/X-Powered-By
disclosure. Every function is side-effect free so it can be unit-tested
without any network access.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from websentinel.models import CheckResult, make_check, status_for_fraction

GOOD_REFERRER_POLICIES = {
    "no-referrer", "strict-origin", "strict-origin-when-cross-origin",
    "same-origin", "origin", "origin-when-cross-origin",
}
WEAK_REFERRER_POLICIES = {"unsafe-url"}
STRONG_PERMISSIONS = {"camera=()", "microphone=()", "geolocation=()"}


def _get(headers: Mapping[str, str], name: str) -> str:
    """Case-insensitive header lookup on any mapping."""
    lowered = name.lower()
    for key, value in headers.items():
        if key.lower() == lowered:
            return value or ""
    return ""


def parse_hsts(value: str) -> dict[str, Any]:
    """Parse a Strict-Transport-Security value into its directives."""
    result: dict[str, Any] = {"max_age": None, "include_sub_domains": False,
                              "preload": False, "raw": value}
    for part in (value or "").split(";"):
        part = part.strip()
        if not part:
            continue
        key, _, val = part.partition("=")
        key = key.strip().lower()
        if key == "max-age":
            try:
                result["max_age"] = int(val.strip())
            except ValueError:
                result["max_age"] = None
        elif key == "includesubdomains":
            result["include_sub_domains"] = True
        elif key == "preload":
            result["preload"] = True
    return result


def analyze_hsts(value: str, url: str = "") -> CheckResult:
    """Score one HSTS header value (fraction reflects max-age strength)."""
    if url.startswith("http://"):
        return make_check("hsts", "Strict-Transport-Security", "headers",
                          "fail", "Site served over HTTP; HSTS needs HTTPS.",
                          "Serve the site over HTTPS, then send HSTS.")
    if not value:
        return make_check("hsts", "Strict-Transport-Security", "headers",
                          "fail", "HSTS header is missing.",
                          "Add: Strict-Transport-Security: max-age=31536000; "
                          "includeSubDomains; preload")
    parsed = parse_hsts(value)
    fraction, notes = 0.55, []
    max_age = parsed["max_age"]
    if max_age is None:
        notes.append("max-age directive missing/invalid")
        fraction -= 0.25
    elif max_age >= 31536000:
        fraction += 0.25
        notes.append(f"max-age={max_age} (1 year+)")
    elif max_age >= 86400:
        fraction += 0.05
        notes.append(f"max-age={max_age} is short (< 1 year recommended)")
    else:
        fraction -= 0.1
        notes.append(f"max-age={max_age} is very short")
    if parsed["include_sub_domains"]:
        fraction += 0.1
        notes.append("includeSubDomains present")
    else:
        notes.append("includeSubDomains missing")
    if parsed["preload"]:
        fraction += 0.1
        notes.append("preload present")
    fraction = max(0.0, min(1.0, fraction))
    return make_check("hsts", "Strict-Transport-Security", "headers",
                      status_for_fraction(fraction), "; ".join(notes),
                      "Use max-age>=31536000 with includeSubDomains "
                      "(and preload once submitted to hstspreload.org).",
                      fraction=fraction)


def parse_csp(value: str) -> dict[str, list[str]]:
    """Parse a CSP header into ``{directive: [tokens]}`` (lower-cased)."""
    directives: dict[str, list[str]] = {}
    for chunk in (value or "").split(";"):
        tokens = chunk.split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def analyze_csp(value: str) -> tuple[float, list[str], dict[str, list[str]]]:
    """Score a CSP value; returns ``(fraction, issues, directives)``.

    Deductions: ``*`` wildcard -0.30, ``'unsafe-inline'`` -0.30,
    ``'unsafe-eval'`` -0.20, missing default-src/script-src -0.10 each,
    missing object-src/base-uri/frame-ancestors -0.05 each.
    """
    if not value:
        return 0.0, ["Content-Security-Policy header is missing"], {}
    directives = parse_csp(value)
    issues: list[str] = []
    fraction = 1.0
    script_tokens = (directives.get("script-src")
                     or directives.get("default-src") or [])
    all_tokens = [t for toks in directives.values() for t in toks]
    if "*" in all_tokens:
        fraction -= 0.30
        issues.append("wildcard '*' source allows any origin")
    if "'unsafe-inline'" in script_tokens:
        fraction -= 0.30
        issues.append("'unsafe-inline' in script-src/default-src")
    if "'unsafe-eval'" in script_tokens:
        fraction -= 0.20
        issues.append("'unsafe-eval' in script-src/default-src")
    if "default-src" not in directives:
        fraction -= 0.10
        issues.append("no default-src directive")
    if "script-src" not in directives and "default-src" not in directives:
        fraction -= 0.10
        issues.append("no script-src directive")
    for directive in ("object-src", "base-uri", "frame-ancestors"):
        if directive not in directives:
            fraction -= 0.05
            issues.append(f"missing {directive}")
    if "'strict-dynamic'" in script_tokens:
        fraction += 0.05
    return max(0.0, min(1.0, fraction)), issues, directives


def check_csp(value: str) -> CheckResult:
    """Build the scored CSP check from a header value."""
    fraction, issues, _ = analyze_csp(value)
    if not value:
        return make_check("csp", "Content-Security-Policy", "headers", "fail",
                          "CSP header is missing.",
                          "Add a CSP such as: default-src 'self'; "
                          "object-src 'none'; base-uri 'self'")
    detail = ("No issues found." if not issues
              else "Issues: " + "; ".join(issues))
    return make_check("csp", "Content-Security-Policy", "headers",
                      status_for_fraction(fraction), detail,
                      "Remove unsafe-inline/unsafe-eval and wildcards; "
                      "prefer nonces/hashes and a strict default-src.",
                      fraction=fraction)


def analyze_headers(
    headers: Mapping[str, str], url: str = "https://example.com"
) -> list[CheckResult]:
    """Run every header check against a response header mapping."""
    checks: list[CheckResult] = []
    checks.append(analyze_hsts(_get(headers, "Strict-Transport-Security"), url))
    checks.append(check_csp(_get(headers, "Content-Security-Policy")))

    # X-Frame-Options, satisfied equivalently by CSP frame-ancestors.
    xfo = _get(headers, "X-Frame-Options").strip()
    csp_frame = parse_csp(_get(headers, "Content-Security-Policy")).get(
        "frame-ancestors", [])
    if xfo.upper() in ("DENY", "SAMEORIGIN"):
        checks.append(make_check(
            "x_frame_options", "X-Frame-Options", "headers", "pass",
            f"X-Frame-Options: {xfo}"))
    elif csp_frame:
        checks.append(make_check(
            "x_frame_options", "X-Frame-Options", "headers", "pass",
            f"CSP frame-ancestors {' '.join(csp_frame)} (XFO not needed)"))
    elif xfo:
        checks.append(make_check(
            "x_frame_options", "X-Frame-Options", "headers", "warn",
            f"Unrecognised X-Frame-Options value: {xfo!r}",
            "Use DENY or SAMEORIGIN, or CSP frame-ancestors."))
    else:
        checks.append(make_check(
            "x_frame_options", "X-Frame-Options", "headers", "fail",
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "Add X-Frame-Options: DENY (or SAMEORIGIN)."))

    # X-Content-Type-Options
    xcto = _get(headers, "X-Content-Type-Options").strip().lower()
    if xcto == "nosniff":
        checks.append(make_check(
            "x_content_type_options", "X-Content-Type-Options", "headers",
            "pass", "X-Content-Type-Options: nosniff"))
    elif xcto:
        checks.append(make_check(
            "x_content_type_options", "X-Content-Type-Options", "headers",
            "warn", f"Unexpected value {xcto!r}; expected 'nosniff'.",
            "Set X-Content-Type-Options: nosniff"))
    else:
        checks.append(make_check(
            "x_content_type_options", "X-Content-Type-Options", "headers",
            "fail", "X-Content-Type-Options header is missing.",
            "Add X-Content-Type-Options: nosniff"))

    # Referrer-Policy (first token wins per spec)
    referrer = _get(headers, "Referrer-Policy").split(",")[0].strip().lower()
    if referrer in GOOD_REFERRER_POLICIES:
        checks.append(make_check(
            "referrer_policy", "Referrer-Policy", "headers", "pass",
            f"Referrer-Policy: {referrer}"))
    elif referrer in WEAK_REFERRER_POLICIES:
        checks.append(make_check(
            "referrer_policy", "Referrer-Policy", "headers", "fail",
            f"Referrer-Policy '{referrer}' leaks full URLs cross-origin.",
            "Use strict-origin-when-cross-origin or no-referrer."))
    elif referrer:
        checks.append(make_check(
            "referrer_policy", "Referrer-Policy", "headers", "warn",
            f"Referrer-Policy: {referrer} (valid but leaks more than "
            "strict-origin-when-cross-origin).",
            "Prefer strict-origin-when-cross-origin."))
    else:
        checks.append(make_check(
            "referrer_policy", "Referrer-Policy", "headers", "fail",
            "Referrer-Policy header is missing.",
            "Add Referrer-Policy: strict-origin-when-cross-origin"))

    # Permissions-Policy
    permissions = _get(headers, "Permissions-Policy").strip()
    if not permissions:
        checks.append(make_check(
            "permissions_policy", "Permissions-Policy", "headers", "fail",
            "Permissions-Policy header is missing.",
            "Disable unused features, e.g. camera=(), microphone=(), "
            "geolocation=()"))
    else:
        disabled = [p for p in STRONG_PERMISSIONS if p in permissions]
        # Present header earns half credit; each explicitly disabled
        # sensitive feature (camera/microphone/geolocation) earns a share
        # of the rest, so disabling all three is a full pass.
        fraction = 0.5 + 0.5 * (len(disabled) / len(STRONG_PERMISSIONS))
        checks.append(make_check(
            "permissions_policy", "Permissions-Policy", "headers",
            status_for_fraction(fraction),
            f"Permissions-Policy present ({len(permissions)} chars"
            f"{'; restricts ' + ', '.join(sorted(disabled)) if disabled else ''}).",
            "Explicitly disable camera/microphone/geolocation if unused.",
            fraction=fraction))

    # Cross-Origin-Opener-Policy / Resource-Policy
    for check_id, name, header in (
        ("coop", "Cross-Origin-Opener-Policy", "Cross-Origin-Opener-Policy"),
        ("corp", "Cross-Origin-Resource-Policy", "Cross-Origin-Resource-Policy"),
    ):
        value = _get(headers, header).strip()
        if value.lower() in ("same-origin", "same-site", "require-corp",
                             "cross-origin"):
            checks.append(make_check(check_id, name, "headers", "pass",
                                     f"{header}: {value}"))
        elif value:
            checks.append(make_check(check_id, name, "headers", "warn",
                                     f"{header}: {value} (unrecognised value)",
                                     "Use same-origin where possible."))
        else:
            checks.append(make_check(
                check_id, name, "headers", "fail",
                f"{header} header is missing.",
                f"Add {header}: same-origin"))

    # Server / X-Powered-By disclosure (pass = absent)
    disclosed = [h for h in ("Server", "X-Powered-By") if _get(headers, h)]
    if disclosed:
        detail = "; ".join(f"{h}: {_get(headers, h)}" for h in disclosed)
        checks.append(make_check(
            "server_disclosure", "Server/version disclosure", "headers",
            "warn", f"Version disclosure via {detail}",
            "Remove or genericise Server and X-Powered-By headers."))
    else:
        checks.append(make_check(
            "server_disclosure", "Server/version disclosure", "headers",
            "pass", "No Server or X-Powered-By disclosure headers."))
    return checks
