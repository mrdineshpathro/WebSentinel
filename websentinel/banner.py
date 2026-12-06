"""WebSentinel startup banner (Prompt 2: standalone, < 80 lines).

Usage:
    python -m websentinel.banner            # show banner
    python -m websentinel.banner --quiet    # suppress banner
    from websentinel.banner import print_banner; print_banner()
"""
import os
import sys

GITHUB_URL = "https://github.com/mrdineshpathro"
INSTAGRAM_URL = "https://www.instagram.com/mr_dineshpatro"
COFFEE_URL = "https://buymeacoffee.com/mrdineshpathro"


def detect_platform() -> str:
    """Return 'Termux' on Termux, else 'Kali Linux' / detected Linux distro."""
    if os.environ.get("TERMUX_VERSION"):
        return "Termux"
    try:
        with open("/etc/os-release", encoding="utf-8") as fh:
            text = fh.read().lower()
    except OSError:
        text = ""
    if "kali" in text:
        return "Kali Linux"
    if "termux" in text or os.path.isdir("/data/data/com.termux"):
        return "Termux"
    return "Kali Linux" if sys.platform.startswith("linux") else sys.platform


def banner_text() -> str:
    """Return the rich-markup banner body (without the Panel frame)."""
    return (
        "[bold cyan]WEBSENTINEL[/bold cyan]\n"
        "[dim]Website Security Configuration Auditor[/dim]\n\n"
        f"GitHub:           [link={GITHUB_URL}]{GITHUB_URL}[/link]\n"
        f"Instagram:        [link={INSTAGRAM_URL}]{INSTAGRAM_URL}[/link]\n"
        f"Buy Me a Coffee:  [link={COFFEE_URL}]{COFFEE_URL}[/link]\n\n"
        f"[bold green]Platform:[/bold green] {detect_platform()}\n"
        "[dim]Passive auditor — authorised targets only.[/dim]"
    )


def print_banner(quiet: bool = False, stderr: bool = False) -> None:
    """Print the banner unless ``quiet`` is set (``stderr`` for JSON mode)."""
    if quiet:
        return
    from rich.console import Console
    from rich.panel import Panel

    Console(stderr=stderr).print(
        Panel(banner_text(), title="[bold cyan]WEBSENTINEL[/bold cyan]",
              subtitle="Website Security Configuration Auditor",
              border_style="cyan", expand=False)
    )


def main(argv=None) -> int:
    """Standalone entry point: ``python -m websentinel.banner [--quiet]``."""
    quiet = bool(argv and "--quiet" in argv) or (
        argv is None and "--quiet" in sys.argv[1:])
    print_banner(quiet=quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
