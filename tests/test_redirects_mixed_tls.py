"""Redirect chain, mixed-content, TLS scoring and banner tests (offline)."""

from websentinel.banner import banner_text, detect_platform
from websentinel.models import grade_for_score
from websentinel.modules.mixed_content import find_mixed_content
from websentinel.modules.redirects import analyze_chain, check_redirects
from websentinel.modules.tls import analyze_tls, hostname_matches


def test_grade_boundaries():
    assert grade_for_score(90) == "A"
    assert grade_for_score(89.9) == "B"
    assert grade_for_score(80) == "B"
    assert grade_for_score(70) == "C"
    assert grade_for_score(60) == "D"
    assert grade_for_score(59.9) == "F"


def test_redirect_chain_clean():
    hops = [
        {"url": "http://example.com/", "status_code": 301,
         "location": "https://example.com/"},
        {"url": "https://example.com/", "status_code": 200, "location": ""},
    ]
    chain = analyze_chain(hops, "https://example.com/")
    assert chain["loop"] is False
    assert chain["downgrade"] is False
    assert chain["hop_count"] == 2


def test_redirect_downgrade_detected():
    hops = [
        {"url": "https://example.com/", "status_code": 302,
         "location": "http://example.com/landing"},
        {"url": "http://example.com/landing", "status_code": 200,
         "location": ""},
    ]
    check, chain = check_redirects(
        hops, "https://example.com/",
        {"enforced": True, "status_code": 301, "location": "https://x/"})
    assert chain["downgrade"] is True
    assert check.status == "fail"


def test_redirect_loop_detected():
    hops = [
        {"url": "https://example.com/a", "status_code": 302,
         "location": "https://example.com/b"},
        {"url": "https://example.com/b", "status_code": 302,
         "location": "https://example.com/a"},
        {"url": "https://example.com/a", "status_code": 302,
         "location": "https://example.com/b"},
    ]
    check, chain = check_redirects(hops, "https://example.com/a")
    assert chain["loop"] is True
    assert check.status == "fail"


def test_https_enforcement_pass_and_warn():
    hops = [{"url": "https://example.com/", "status_code": 200, "location": ""}]
    ok, _ = check_redirects(hops, "https://example.com/",
                            {"enforced": True, "status_code": 301,
                             "location": "https://example.com/"})
    assert ok.status == "pass"
    warn, _ = check_redirects(hops, "https://example.com/",
                              {"enforced": False, "status_code": 200,
                               "location": ""})
    assert warn.status == "warn"
    assert warn.fraction == 0.5


HTML_WITH_MIXED = """
<html><head>
<script src="http://cdn.example.com/a.js"></script>
<link rel="stylesheet" href="https://ok.example.com/b.css">
</head><body>
<img src="http://img.example.com/x.png">
<iframe src="/local-frame"></iframe>
<form action="http://example.com/submit"></form>
</body></html>
"""


def test_mixed_content_found_on_https():
    findings = find_mixed_content(HTML_WITH_MIXED, "https://example.com/")
    urls = {f["url"] for f in findings}
    assert "http://cdn.example.com/a.js" in urls
    assert "http://img.example.com/x.png" in urls
    assert "http://example.com/submit" in urls
    assert len(findings) == 3


def test_mixed_content_none_on_http_page():
    assert find_mixed_content(HTML_WITH_MIXED, "http://example.com/") == []


def test_hostname_wildcard():
    assert hostname_matches(["*.example.com"], "www.example.com")
    assert hostname_matches(["example.com"], "example.com")
    assert not hostname_matches(["example.com"], "other.com")
    assert not hostname_matches(["*.example.com"], "example.com")


def _tls_info(**overrides):
    info = {
        "error": None, "days_remaining": 120, "not_after": "2099-01-01",
        "hostname_match": True, "self_signed": False, "key_size": 2048,
        "protocols": {"TLSv1.0": False, "TLSv1.1": False,
                      "TLSv1.2": True, "TLSv1.3": True},
        "protocol_version": "TLSv1.3",
    }
    info.update(overrides)
    return info


def test_tls_good_cert_passes():
    expiry, config = analyze_tls(_tls_info(), "https://example.com")
    assert expiry.status == "pass"
    assert config.status == "pass"


def test_tls_expired_and_legacy_fail():
    expiry, config = analyze_tls(
        _tls_info(days_remaining=-3, hostname_match=False, self_signed=True,
                  key_size=1024, protocol_version="TLSv1.0",
                  protocols={"TLSv1.0": True, "TLSv1.1": True,
                             "TLSv1.2": True, "TLSv1.3": False}),
        "https://example.com")
    assert expiry.status == "fail"
    assert config.status == "fail"


def test_tls_expiring_soon_warns():
    expiry, _ = analyze_tls(_tls_info(days_remaining=10), "https://example.com")
    assert expiry.status == "warn"


def test_tls_http_target_fails():
    checks = analyze_tls(_tls_info(), "http://example.com")
    assert all(c.status == "fail" for c in checks)


def test_banner_platform_termux(monkeypatch):
    monkeypatch.setenv("TERMUX_VERSION", "0.118")
    assert detect_platform() == "Termux"


def test_banner_contains_clickable_links():
    text = banner_text()
    assert "[link=https://github.com/mrdineshpathro]" in text
    assert "[link=https://www.instagram.com/mr_dineshpatro]" in text
    assert "[link=https://buymeacoffee.com/mrdineshpathro]" in text
    assert "WEBSENTINEL" in text
    assert "Website Security Configuration Auditor" in text
