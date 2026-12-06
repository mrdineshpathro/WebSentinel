"""Compare, history-store, HTML-render and CLI tests (offline, mocked scan)."""

import json

from typer.testing import CliRunner

import websentinel.cli as cli
from websentinel.cli import app
from websentinel.db.store import ScanStore
from websentinel.models import CheckResult, ScanResult
from websentinel.reports.compare import compare_scans
from websentinel.reports.html import render_html

runner = CliRunner()


def _check(check_id, status, detail="d"):
    fraction = {"pass": 1.0, "warn": 0.5, "fail": 0.0}[status]
    return {"id": check_id, "name": check_id, "status": status,
            "detail": detail, "fraction": fraction, "weight": 10,
            "earned": 10 * fraction}


def test_compare_detects_regression_and_improvement():
    old = {"url": "https://example.com", "score": 80, "grade": "B",
           "checks": [_check("csp", "pass"), _check("hsts", "fail")]}
    new = {"url": "https://example.com", "score": 70, "grade": "C",
           "checks": [_check("csp", "fail"), _check("hsts", "warn")]}
    diff = compare_scans(old, new)
    assert [r["id"] for r in diff["regressions"]] == ["csp"]
    assert [r["id"] for r in diff["improvements"]] == ["hsts"]
    assert diff["score_delta"] == -10


def test_store_roundtrip(tmp_path):
    store = ScanStore(tmp_path / "history.db")
    report = {"url": "https://example.com/", "scanned_at": "2026-01-01T00:00:00",
              "score": 91.0, "grade": "A", "status_code": 200,
              "final_url": "https://example.com/", "checks": []}
    scan_id = store.save_scan(report)
    assert scan_id >= 1
    rows = store.list_history("example.com")
    assert len(rows) == 1 and rows[0]["grade"] == "A"
    assert store.latest_report("https://example.com")["score"] == 91.0
    assert store.get_report(scan_id)["url"] == "https://example.com/"
    store.close()


def test_render_html_contains_score_and_checks():
    scan = {"url": "https://example.com", "final_url": "https://example.com/",
            "scanned_at": "2026-01-01", "status_code": 200, "elapsed_ms": 12.0,
            "score": 85.0, "grade": "B", "version": "1.0.0", "error": None,
            "checks": [{"id": "csp", "name": "Content-Security-Policy",
                        "status": "pass", "earned": 15, "weight": 15,
                        "detail": "ok", "recommendation": ""}],
            "headers": {"server": "nginx"}, "cookies": [], "redirects": {},
            "tls": {}, "mixed_content": {"count": 0, "findings": []}}
    html = render_html(scan)
    assert "85.0" in html and "Content-Security-Policy" in html
    assert "WEBSENTINEL" in html


def _fake_result(url, **kwargs):
    result = ScanResult(url=url, final_url=url, scanned_at="2026-01-01T00:00:00",
                        status_code=200)
    result.checks = [CheckResult(id="csp", name="Content-Security-Policy",
                                 category="headers", weight=15, status="pass",
                                 detail="ok")]
    result.apply_score()
    return result


def test_cli_scan_json_and_permission_gate(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "run_scan", _fake_result)
    db = str(tmp_path / "h.db")
    # Without confirmation: refused (exit 1).
    refused = runner.invoke(app, ["scan", "https://example.com",
                                  "--quiet", "--db", db], input="n\n")
    assert refused.exit_code == 1
    # With confirmation: JSON on stdout parses cleanly (banner to stderr).
    result = runner.invoke(app, ["scan", "https://example.com",
                                 "--format", "json", "--quiet",
                                 "--db", db], input="y\n")
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout[result.stdout.index("{"):])
    assert data["grade"] == "A" and data["score"] == 100.0
    # History was stored and is queryable via the CLI.
    hist = runner.invoke(app, ["history", "example.com", "--quiet",
                               "--format", "json", "--db", db])
    assert hist.exit_code == 0
    assert json.loads(hist.stdout)[0]["grade"] == "A"


def test_cli_about_and_version():
    result = runner.invoke(app, ["--about"])
    assert result.exit_code == 0
    assert "WEBSENTINEL" in result.output
    assert "github.com/mrdineshpathro" in result.output
    version = runner.invoke(app, ["--version"])
    assert version.exit_code == 0
    assert "WebSentinel" in version.output


def test_cli_compare_and_report_html(monkeypatch, tmp_path):
    old = {"url": "https://example.com", "score": 80, "grade": "B",
           "scanned_at": "2026-01-01",
           "checks": [_check("csp", "pass")]}
    new = {"url": "https://example.com", "score": 60, "grade": "D",
           "scanned_at": "2026-02-01",
           "checks": [_check("csp", "fail")]}
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    old_path.write_text(json.dumps(old))
    new_path.write_text(json.dumps(new))
    result = runner.invoke(app, ["compare", str(old_path), str(new_path),
                                 "--quiet"])
    assert result.exit_code == 0
    assert "Regressions" in result.output
    out_html = tmp_path / "report.html"
    report = runner.invoke(app, ["report", "--input", str(new_path),
                                 "--format", "html", "-o", str(out_html),
                                 "--quiet"])
    assert report.exit_code == 0
    assert "WEBSENTINEL" in out_html.read_text()
