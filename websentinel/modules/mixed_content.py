"""Mixed-content detection with BeautifulSoup.

Flags ``http://`` sub-resources (scripts, stylesheets, iframes, images and
form actions) loaded by an ``https://`` page. Pure HTML-in / findings-out.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

# tag -> attribute that loads a sub-resource
RESOURCE_ATTRS: dict[str, str] = {
    "script": "src",
    "link": "href",
    "iframe": "src",
    "img": "src",
    "form": "action",
    "video": "src",
    "audio": "src",
    "source": "src",
    "embed": "src",
}


def find_mixed_content(html: str, base_url: str) -> list[dict[str, Any]]:
    """Return findings for http:// sub-resources on an https page.

    Each finding: ``{tag, attribute, url, resolved_url}``. Returns an empty
    list for http pages (mixed content only applies to https pages) and for
    pages with no insecure sub-resources.
    """
    if not (base_url or "").lower().startswith("https://"):
        return []
    if not html:
        return []
    soup = BeautifulSoup(html, "html.parser")
    findings: list[dict[str, Any]] = []
    for tag_name, attr in RESOURCE_ATTRS.items():
        for tag in soup.find_all(tag_name):
            raw = (tag.get(attr) or "").strip()
            if not raw or raw.startswith(("data:", "blob:", "#")):
                continue
            resolved = urljoin(base_url, raw)
            if urlparse(resolved).scheme.lower() == "http":
                findings.append({
                    "tag": tag_name,
                    "attribute": attr,
                    "url": raw,
                    "resolved_url": resolved,
                })
    return findings


def analyze_mixed_content(
    html: str, base_url: str
) -> tuple[dict[str, Any], list[str]]:
    """Return ``(report_dict, issue_strings)`` for a fetched page body."""
    findings = find_mixed_content(html, base_url)
    issues = [
        f"Mixed content: <{f['tag']} {f['attribute']}=\"{f['url']}\">"
        for f in findings
    ]
    report = {
        "is_https_page": (base_url or "").lower().startswith("https://"),
        "count": len(findings),
        "findings": findings,
    }
    return report, issues
