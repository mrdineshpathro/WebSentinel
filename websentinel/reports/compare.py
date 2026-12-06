"""Compare two scan reports: regressions, improvements, unchanged checks."""

from __future__ import annotations

from typing import Any

_STATUS_RANK = {"fail": 0, "warn": 1, "info": 2, "pass": 3}


def _checks_by_id(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {c.get("id", ""): c for c in report.get("checks", []) if c.get("id")}


def compare_scans(
    old: dict[str, Any], new: dict[str, Any]
) -> dict[str, Any]:
    """Diff two scan dicts (as produced by ``--format json``).

    A check is a *regression* when its status rank drops, an *improvement*
    when it rises. Score/grade deltas and per-check detail changes are
    included in the result.
    """
    old_checks = _checks_by_id(old)
    new_checks = _checks_by_id(new)
    regressions: list[dict[str, Any]] = []
    improvements: list[dict[str, Any]] = []
    unchanged: list[str] = []
    added: list[str] = []
    removed: list[str] = []

    for check_id in sorted(set(old_checks) | set(new_checks)):
        if check_id not in old_checks:
            added.append(check_id)
            continue
        if check_id not in new_checks:
            removed.append(check_id)
            continue
        before = old_checks[check_id]
        after = new_checks[check_id]
        rank_before = _STATUS_RANK.get(str(before.get("status", "")), 0)
        rank_after = _STATUS_RANK.get(str(after.get("status", "")), 0)
        entry = {
            "id": check_id,
            "name": after.get("name", before.get("name", check_id)),
            "old_status": before.get("status"),
            "new_status": after.get("status"),
            "old_detail": before.get("detail", ""),
            "new_detail": after.get("detail", ""),
        }
        if rank_after < rank_before:
            regressions.append(entry)
        elif rank_after > rank_before:
            improvements.append(entry)
        else:
            unchanged.append(check_id)

    old_score = float(old.get("score", 0) or 0)
    new_score = float(new.get("score", 0) or 0)
    return {
        "url": new.get("url", old.get("url", "")),
        "old_scanned_at": old.get("scanned_at", ""),
        "new_scanned_at": new.get("scanned_at", ""),
        "old_score": old_score,
        "new_score": new_score,
        "score_delta": round(new_score - old_score, 1),
        "old_grade": old.get("grade", ""),
        "new_grade": new.get("grade", ""),
        "grade_changed": old.get("grade") != new.get("grade"),
        "regressions": regressions,
        "improvements": improvements,
        "unchanged": unchanged,
        "added_checks": added,
        "removed_checks": removed,
        "summary": (
            f"{len(regressions)} regression(s), "
            f"{len(improvements)} improvement(s), "
            f"score {old_score} -> {new_score} "
            f"({old.get('grade','?')} -> {new.get('grade','?')})"
        ),
    }
