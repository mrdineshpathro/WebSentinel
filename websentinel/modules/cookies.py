"""Cookie flag analysis: Secure, HttpOnly, SameSite and prefix rules."""

from __future__ import annotations

from dataclasses import dataclass

from websentinel.models import CheckResult, make_check


@dataclass
class CookieInfo:
    """Parsed view of one Set-Cookie header."""

    name: str
    secure: bool = False
    http_only: bool = False
    same_site: str | None = None  # 'Lax' | 'Strict' | 'None' | None
    path: str | None = None
    domain: str | None = None
    raw: str = ""

    def issues(self) -> list[str]:
        """List every flag problem with this cookie (prefix-aware)."""
        found: list[str] = []
        if not self.secure:
            found.append("missing Secure")
        if not self.http_only:
            found.append("missing HttpOnly")
        if self.same_site is None:
            found.append("missing SameSite")
        elif self.same_site.lower() == "none" and not self.secure:
            found.append("SameSite=None without Secure")
        if self.name.startswith("__Host-"):
            if not self.secure:
                found.append("__Host- prefix requires Secure")
            if self.path != "/":
                found.append("__Host- prefix requires Path=/")
            if self.domain:
                found.append("__Host- prefix forbids Domain attribute")
        if self.name.startswith("__Secure-") and not self.secure:
            found.append("__Secure- prefix requires Secure")
        return found

    def to_dict(self) -> dict:
        """Serialise for the JSON report."""
        return {
            "name": self.name,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "path": self.path,
            "domain": self.domain,
            "issues": self.issues(),
        }


def parse_set_cookie(header_value: str) -> CookieInfo:
    """Parse one Set-Cookie header value into a :class:`CookieInfo`."""
    parts = [p.strip() for p in (header_value or "").split(";") if p.strip()]
    if not parts:
        return CookieInfo(name="")
    name = parts[0].partition("=")[0].strip()
    info = CookieInfo(name=name, raw=header_value)
    for attr in parts[1:]:
        key, _, val = attr.partition("=")
        key = key.strip().lower()
        val = val.strip()
        if key == "secure":
            info.secure = True
        elif key == "httponly":
            info.http_only = True
        elif key == "samesite":
            info.same_site = val.capitalize() if val else ""
        elif key == "path":
            info.path = val
        elif key == "domain":
            info.domain = val
    return info


def analyze_cookies(
    set_cookie_headers: list[str], url: str = "https://example.com"
) -> tuple[list[CheckResult], list[CookieInfo]]:
    """Score cookie flags; returns ``(checks, parsed_cookies)``.

    Fraction = share of individual flag checks passed across all cookies,
    so one bad cookie among many good ones lands as a warn, not a cliff.
    No cookies at all is a pass (nothing to leak), noted as such.
    """
    cookies = [parse_set_cookie(h) for h in set_cookie_headers if h.strip()]
    if not cookies:
        return [make_check("cookies", "Cookie flags", "cookies", "pass",
                           "No cookies set by this response.")], []
    total_flags = 0
    passed_flags = 0
    details: list[str] = []
    for cookie in cookies:
        issues = cookie.issues()
        flags = 3  # Secure, HttpOnly, SameSite
        good = flags - min(len(issues), flags) if not (
            cookie.name.startswith(("__Host-", "__Secure-"))) else \
            flags - min(len(issues), flags + 2)
        total_flags += flags
        passed_flags += max(0, min(flags, good))
        suffix = "OK" if not issues else "; ".join(issues)
        details.append(f"{cookie.name}: {suffix}")
    fraction = passed_flags / total_flags if total_flags else 1.0
    from websentinel.models import status_for_fraction

    status = status_for_fraction(fraction)
    detail = " | ".join(details)
    recommendation = (
        "Set Secure; HttpOnly; SameSite=Lax (or Strict) on every cookie; "
        "honour __Host-/__Secure- prefix rules." if status != "pass" else "")
    return [make_check("cookies", "Cookie flags", "cookies", status, detail,
                       recommendation, fraction=fraction)], cookies
