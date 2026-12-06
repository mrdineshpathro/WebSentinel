"""Shared data models and the weighted A-F scoring formula.

Scoring (documented in README.md): every check carries a ``weight`` and a
``fraction`` in [0, 1] of that weight earned (pass=1.0, warn=0.5, fail=0.0,
with finer partial credit inside individual modules). The score is::

    score = 100 * sum(weight * fraction) / sum(weight)

Grades: A >= 90, B >= 80, C >= 70, D >= 60, F < 60.

Weights sum to 100 across a full scan:
https_redirect 10, hsts 10, csp 15, x_frame_options 5,
x_content_type_options 5, referrer_policy 5, permissions_policy 5,
coop 5, corp 5, server_disclosure 5, cookies 10, tls_expiry 10,
tls_config 10.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

# Canonical weights — the single source of truth for scoring.
WEIGHTS: dict[str, float] = {
    "https_redirect": 10,
    "hsts": 10,
    "csp": 15,
    "x_frame_options": 5,
    "x_content_type_options": 5,
    "referrer_policy": 5,
    "permissions_policy": 5,
    "coop": 5,
    "corp": 5,
    "server_disclosure": 5,
    "cookies": 10,
    "tls_expiry": 10,
    "tls_config": 10,
    "mixed_content": 5,
}

STATUS_FRACTION: dict[str, float] = {
    "pass": 1.0,
    "warn": 0.5,
    "fail": 0.0,
    "info": 1.0,
}


def grade_for_score(score: float) -> str:
    """Map a 0-100 score to a letter grade (A>=90 B>=80 C>=70 D>=60 else F)."""
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def status_for_fraction(fraction: float) -> str:
    """Derive a status label from a partial-credit fraction."""
    if fraction >= 0.99:
        return "pass"
    if fraction > 0.0:
        return "warn"
    return "fail"


@dataclass
class CheckResult:
    """One scored check. ``fraction`` is the share of ``weight`` earned."""

    id: str
    name: str
    category: str
    weight: float
    status: str  # pass | warn | fail | info
    detail: str
    recommendation: str = ""
    fraction: float | None = None

    def __post_init__(self) -> None:
        if self.fraction is None:
            self.fraction = STATUS_FRACTION.get(self.status, 0.0)
        self.fraction = max(0.0, min(1.0, float(self.fraction)))

    @property
    def earned(self) -> float:
        """Weighted points earned by this check."""
        return self.weight * (self.fraction or 0.0)

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a JSON-friendly dict (includes earned points)."""
        data = asdict(self)
        data["earned"] = round(self.earned, 2)
        return data


def make_check(
    check_id: str,
    name: str,
    category: str,
    status: str,
    detail: str,
    recommendation: str = "",
    fraction: float | None = None,
) -> CheckResult:
    """Build a :class:`CheckResult` using the canonical weight for its id."""
    return CheckResult(
        id=check_id,
        name=name,
        category=category,
        weight=float(WEIGHTS.get(check_id, 0)),
        status=status,
        detail=detail,
        recommendation=recommendation,
        fraction=fraction,
    )


@dataclass
class ScanResult:
    """Complete result of one passive scan; serialises to the JSON report."""

    url: str
    final_url: str = ""
    scanned_at: str = ""
    status_code: int | None = None
    elapsed_ms: float = 0.0
    score: float = 0.0
    grade: str = "F"
    checks: list[CheckResult] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    redirects: dict[str, Any] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    mixed_content: dict[str, Any] = field(default_factory=dict)
    error: str | None = None

    def apply_score(self) -> None:
        """Recompute ``score``/``grade`` from current checks."""
        self.score, self.grade = compute_score(self.checks)

    def to_dict(self) -> dict[str, Any]:
        """Serialise the whole scan to a JSON-friendly dict."""
        return {
            "tool": "WebSentinel",
            "version": __import__("websentinel").__version__,
            "url": self.url,
            "final_url": self.final_url,
            "scanned_at": self.scanned_at,
            "status_code": self.status_code,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "score": round(self.score, 1),
            "grade": self.grade,
            "checks": [c.to_dict() for c in self.checks],
            "headers": self.headers,
            "cookies": self.cookies,
            "redirects": self.redirects,
            "tls": self.tls,
            "mixed_content": self.mixed_content,
            "error": self.error,
        }


def compute_score(checks: list[CheckResult]) -> tuple[float, str]:
    """Return ``(score_0_to_100, grade)`` for a list of checks.

    Checks with weight 0 (purely informational) are ignored. If no weighted
    checks are present the score is 0 / F.
    """
    total = sum(c.weight for c in checks)
    if total <= 0:
        return 0.0, "F"
    earned = sum(c.earned for c in checks)
    score = round(100.0 * earned / total, 1)
    return score, grade_for_score(score)
