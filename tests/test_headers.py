"""Pytest tests for header scoring logic (offline, no network)."""

from websentinel.models import compute_score
from websentinel.modules.headers import (
    analyze_csp,
    analyze_headers,
    analyze_hsts,
    check_csp,
    parse_csp,
    parse_hsts,
)

STRONG_HEADERS = {
    "Strict-Transport-Security":
        "max-age=63072000; includeSubDomains; preload",
    "Content-Security-Policy":
        "default-src 'self'; script-src 'self'; object-src 'none'; "
        "base-uri 'self'; frame-ancestors 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def by_id(checks):
    return {c.id: c for c in checks}


def test_strong_headers_all_pass():
    checks = by_id(analyze_headers(STRONG_HEADERS, "https://example.com"))
    for check_id in ("hsts", "csp", "x_frame_options",
                     "x_content_type_options", "referrer_policy",
                     "permissions_policy", "coop", "corp",
                     "server_disclosure"):
        assert checks[check_id].status == "pass", check_id
        assert checks[check_id].fraction == 1.0


def test_missing_headers_fail():
    checks = by_id(analyze_headers({}, "https://example.com"))
    for check_id in ("hsts", "csp", "x_frame_options",
                     "x_content_type_options", "referrer_policy",
                     "permissions_policy", "coop", "corp"):
        assert checks[check_id].status == "fail", check_id
    # Absent Server header is good.
    assert checks["server_disclosure"].status == "pass"


def test_server_disclosure_warns():
    headers = dict(STRONG_HEADERS, Server="nginx/1.24.0",
                   **{"X-Powered-By": "PHP/8.2"})
    checks = by_id(analyze_headers(headers))
    assert checks["server_disclosure"].status == "warn"
    assert "nginx" in checks["server_disclosure"].detail


def test_parse_hsts():
    parsed = parse_hsts("max-age=31536000; includeSubDomains; preload")
    assert parsed["max_age"] == 31536000
    assert parsed["include_sub_domains"] is True
    assert parsed["preload"] is True


def test_hsts_short_max_age_warns():
    check = analyze_hsts("max-age=3600", "https://example.com")
    assert check.status == "warn"
    assert check.fraction < 1.0


def test_hsts_on_http_fails():
    check = analyze_hsts("max-age=31536000; includeSubDomains",
                         "http://example.com")
    assert check.status == "fail"


def test_parse_csp():
    directives = parse_csp("default-src 'self'; script-src 'self' https:")
    assert directives["default-src"] == ["'self'"]
    assert directives["script-src"] == ["'self'", "https:"]


def test_csp_unsafe_inline_and_wildcard_deducted():
    fraction, issues, _ = analyze_csp(
        "default-src *; script-src 'self' 'unsafe-inline' 'unsafe-eval'")
    assert fraction < 0.5
    assert any("wildcard" in i for i in issues)
    assert any("unsafe-inline" in i for i in issues)
    assert any("unsafe-eval" in i for i in issues)


def test_csp_missing_fails():
    check = check_csp("")
    assert check.status == "fail"
    assert check.fraction == 0.0


def test_csp_strong_passes():
    fraction, issues, _ = analyze_csp(STRONG_HEADERS["Content-Security-Policy"])
    assert fraction == 1.0
    assert issues == []


def test_frame_ancestors_satisfies_xfo():
    headers = dict(STRONG_HEADERS)
    del headers["X-Frame-Options"]
    checks = by_id(analyze_headers(headers))
    assert checks["x_frame_options"].status == "pass"


def test_referrer_unsafe_url_fails():
    headers = dict(STRONG_HEADERS, **{"Referrer-Policy": "unsafe-url"})
    checks = by_id(analyze_headers(headers))
    assert checks["referrer_policy"].status == "fail"


def test_header_only_score_is_high_for_strong_site():
    checks = analyze_headers(STRONG_HEADERS, "https://example.com")
    score, grade = compute_score(checks)
    assert score == 100.0
    assert grade == "A"


def test_header_only_score_low_for_bare_site():
    checks = analyze_headers({"Server": "Apache/2.4"}, "https://example.com")
    score, grade = compute_score(checks)
    assert score < 20
    assert grade == "F"
