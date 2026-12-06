"""Cookie flag tests (offline)."""

from websentinel.modules.cookies import analyze_cookies, parse_set_cookie


def test_parse_flags():
    cookie = parse_set_cookie(
        "session=abc; Secure; HttpOnly; SameSite=Lax; Path=/")
    assert cookie.name == "session"
    assert cookie.secure and cookie.http_only
    assert cookie.same_site == "Lax"
    assert cookie.issues() == []


def test_missing_flags_flagged():
    cookie = parse_set_cookie("id=1; Path=/")
    issues = cookie.issues()
    assert "missing Secure" in issues
    assert "missing HttpOnly" in issues
    assert "missing SameSite" in issues


def test_samesite_none_without_secure():
    cookie = parse_set_cookie("id=1; SameSite=None")
    assert "SameSite=None without Secure" in cookie.issues()


def test_host_prefix_rules():
    bad = parse_set_cookie("__Host-token=abc; Domain=example.com")
    issues = bad.issues()
    assert "__Host- prefix requires Secure" in issues
    assert "__Host- prefix requires Path=/" in issues
    assert "__Host- prefix forbids Domain attribute" in issues
    good = parse_set_cookie(
        "__Host-token=abc; Secure; HttpOnly; SameSite=Strict; Path=/")
    assert [i for i in good.issues() if "__Host-" in i] == []


def test_secure_prefix_rules():
    cookie = parse_set_cookie("__Secure-id=1; HttpOnly; SameSite=Lax")
    assert "__Secure- prefix requires Secure" in cookie.issues()


def test_no_cookies_passes():
    checks, cookies = analyze_cookies([])
    assert cookies == []
    assert checks[0].status == "pass"


def test_good_cookie_passes_bad_cookie_warns():
    checks, _ = analyze_cookies(
        ["a=1; Secure; HttpOnly; SameSite=Lax; Path=/"])
    assert checks[0].status == "pass"
    checks, _ = analyze_cookies(["a=1; Path=/"])
    assert checks[0].status == "fail"
    assert checks[0].fraction == 0.0
