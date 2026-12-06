"""HTML and PDF report export (Jinja2 + WeasyPrint / wkhtmltopdf)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

_TEMPLATE_NAME = "report.html.j2"


def _jinja_env():
    """Build a Jinja2 environment loading the bundled template folder."""
    from jinja2 import Environment, PackageLoader, select_autoescape

    return Environment(
        loader=PackageLoader("websentinel", "templates"),
        autoescape=select_autoescape(["html", "j2"]),
    )


def render_html(scan: dict[str, Any]) -> str:
    """Render a scan dict to a standalone HTML document string."""
    template = _jinja_env().get_template(_TEMPLATE_NAME)
    return template.render(scan=scan)


def export_html(scan: dict[str, Any], output: str | Path) -> Path:
    """Write the HTML report to ``output`` and return its path."""
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(scan), encoding="utf-8")
    return path


def export_pdf(scan: dict[str, Any], output: str | Path) -> Path:
    """Write a PDF report: WeasyPrint first, wkhtmltopdf as fallback.

    Raises:
        RuntimeError: if neither PDF backend is available.
    """
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    html_text = render_html(scan)

    try:
        from weasyprint import HTML

        HTML(string=html_text).write_pdf(str(path))
        return path
    except ImportError:
        pass  # fall through to wkhtmltopdf
    except Exception as exc:
        raise RuntimeError(f"WeasyPrint failed ({exc}); wkhtmltopdf fallback "
                           "was not attempted because WeasyPrint is present."
                           ) from exc

    wkhtml = shutil.which("wkhtmltopdf")
    if wkhtml:
        proc = subprocess.run(
            [wkhtml, "--enable-local-file-access", "-", str(path)],
            input=html_text.encode("utf-8"), capture_output=True, check=False)
        if proc.returncode == 0 and path.is_file():
            return path
        raise RuntimeError(
            f"wkhtmltopdf failed: {proc.stderr.decode('utf-8', 'replace')[:500]}")
    raise RuntimeError(
        "No PDF backend available. Install WeasyPrint "
        "(`pip install weasyprint`) or wkhtmltopdf, "
        "or export HTML/JSON instead.")
