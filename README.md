<p align="center">
  <img src="logo.png" alt="WebSentinel Logo" width="220">
</p>

<h1 align="center">🛡️ WebSentinel</h1>

<p align="center">
  <a href="https://www.python.org/downloads/"><img alt="Python 3.10+" src="https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square&logo=python&logoColor=white"></a>
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-green?style=flat-square"></a>
  <a href="#-install"><img alt="Platform Kali | Termux" src="https://img.shields.io/badge/Platform-Kali%20%7C%20Termux-orange?style=flat-square&logo=linux&logoColor=white"></a>
  <a href="https://github.com/mrdineshpathro/WebSentinel"><img alt="Status Active" src="https://img.shields.io/badge/Status-Active-brightgreen?style=flat-square"></a>
</p>

<p align="center"><b>🔍 Website Security Configuration Auditor</b> for Kali Linux &amp; Termux</p>

## 👨‍💻 Author

- 🐙 **GitHub:** [@mrdineshpathro](https://github.com/mrdineshpathro)
- 📸 **Instagram:** [@mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- ☕ **Buy Me a Coffee:** [Support the project](https://buymeacoffee.com/mrdineshpatro)

**WebSentinel** is a passive security configuration auditor that checks a website's HTTPS enforcement, security headers, cookie flags, redirect chain, TLS certificate, and mixed content, then scores the result from **A to F** — built for **Kali Linux** and **Termux** terminals, storing every scan in a local SQLite history, and exporting rich terminal tables, JSON, HTML, and PDF reports you can compare over time.

> ⚠️ **Authorised use only:** WebSentinel is a *passive configuration auditor*. Only scan websites you own or have explicit permission to test. It performs **no exploitation, fuzzing, or brute force** — one GET per page plus TLS handshakes. Unauthorised scanning may be illegal. On startup the tool prints this notice and asks you to confirm permission.

---

## 📑 Table of Contents

- [✨ Features](#-features)
- [📦 Install](#-install)
- [🚀 Usage](#-usage)
- [📊 Scoring](#-scoring)
- [🏗️ Architecture](#️-architecture)
- [🗺️ Roadmap](#️-roadmap)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

---

## ✨ Features

1. 🔒 **HTTPS enforcement** — `http://` → `https://` redirect probe, HSTS presence, `max-age`, `includeSubDomains`, `preload`.
2. 🛡️ **Security-header analysis** — Content-Security-Policy (flags `unsafe-inline`, `unsafe-eval`, wildcards), Strict-Transport-Security, X-Frame-Options / CSP `frame-ancestors`, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy, and Server / X-Powered-By disclosure.
3. 🍪 **Cookie flags** — `Secure`, `HttpOnly`, `SameSite`, plus `__Host-` / `__Secure-` prefix rules.
4. 🔀 **Redirect-chain inspection** — hop list, max-hop limit (default 10), loop detection, HTTPS-to-HTTP downgrade detection.
5. 🔐 **TLS certificate checks** — expiry date & days remaining, hostname match, self-signed detection, key size, supported protocol versions (TLS 1.0/1.1 flagged).
6. ⚠️ **Mixed-content checks** — `http://` scripts, stylesheets, iframes, images, and form actions on an HTTPS page, parsed with BeautifulSoup.
7. 🏆 **A–F scoring** — weighted formula, normalised to 0–100 (see [Scoring](#-scoring)).
8. 🆚 **Report comparison** — compare two scans and see regressions vs improvements.
9. 📤 **Export** — rich terminal table, JSON, HTML report, and PDF report (WeasyPrint, with `wkhtmltopdf` as fallback).
10. 🗄️ **Scan history** — SQLite storage (`~/.websentinel/history.db`) so you can compare against past scans.

The terminal banner (shown on startup and on `--about`; hide with `--quiet`) carries clickable links to the author's [GitHub](https://github.com/mrdineshpathro), [Instagram](https://www.instagram.com/mr_dineshpatro), and [Buy Me a Coffee](https://buymeacoffee.com/mrdineshpathro) pages, and automatically detects Termux vs Kali Linux.

---

## 📦 Install

### 🐉 Kali Linux

```bash
sudo apt update && sudo apt install -y python3 python3-pip openssl
pip install -r requirements.txt
```

### 📱 Termux

```bash
pkg update && pkg install -y python openssl clang
pip install -r requirements.txt
```

### 🪟 Windows

```powershell
powershell -ExecutionPolicy Bypass -File scripts/install.ps1
```

### ⚙️ Optional components

The Python version works alone. If their toolchains exist, the installer (`bash scripts/install.sh --optional`) also builds:

- ⚡ `websentinel/native/tlscheck.c` → fast OpenSSL TLS expiry checker (Python falls back to `cryptography` when absent)
- 🕷️ `websentinel/tools/crawler.go` → concurrent same-host link crawler (JSON output)
- 🦀 `websentinel/plugins/` (Rust) → dependency-free header checker binary

For PDF export install WeasyPrint (`pip install weasyprint`) or `wkhtmltopdf`; HTML/JSON/table exports need neither.

---

## 🚀 Usage

```bash
# 🔍 Interactive legal-notice confirmation (default)
websentinel scan https://example.com

# 📄 HTML report file
websentinel scan https://example.com --format html -o report.html

# 📋 JSON to stdout (banner goes to stderr, so the JSON stays parseable)
websentinel scan https://example.com --format json > scan.json

# 📑 PDF report
websentinel scan https://example.com --format pdf -o report.pdf

# 🆚 Compare two scans (regressions / improvements), optionally fail CI on regression
websentinel compare old.json new.json
websentinel compare old.json new.json --fail-on-regression

# 🗄️ Scan history for a host
websentinel history example.com

# 🔄 Re-render an existing scan JSON as HTML/PDF/table (no rescan)
websentinel report --input scan.json --format pdf -o report.pdf

# ℹ️ Banner + about, version, quiet mode
websentinel --about
websentinel --version
websentinel scan https://example.com --quiet
```

Useful scan options: `--timeout`, `--user-agent`, `--retries`, `--max-hops`, `--db PATH` (history database), `--no-history`, `--no-verify` (skip TLS verification for the GET only).

Run without installing via the launcher wrapper or module form:

```bash
./scripts/run.sh scan https://example.com
python3 -m websentinel scan https://example.com
```

### 💻 Example terminal output

```
╭─ WEBSENTINEL ───────────────────────────────────────────────╮
│ WEBSENTINEL                                                 │
│ Website Security Configuration Auditor                      │
│ GitHub:           https://github.com/mrdineshpathro         │
│ Instagram:        https://www.instagram.com/mr_dineshpatro  │
│ Buy Me a Coffee:  https://buymeacoffee.com/mrdineshpathro   │
│ Platform: Kali Linux                                        │
╰─────────────────────────────────────────────────────────────╯
WebSentinel is a passive security configuration auditor for AUTHORISED
targets only. ... I have permission to scan this target. Continue? [y/N]: y
╭─ WebSentinel scan ─╮
│ Score: 92.4 / 100   Grade: A                                │
│ URL: https://example.com                                    │
╰────────────────────╯
        Security configuration checks
┏━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check          ┃ Status ┃ Points  ┃ Detail                   ┃
┡━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ HTTPS enforc…  │ PASS   │ 10 / 10 │ HTTP redirects to HTTPS… │
│ Strict-Trans…  │ PASS   │ 10 / 10 │ max-age=63072000 …       │
│ Content-Secur… │ PASS   │ 15 / 15 │ No issues found.         │
│ Cookie flags   │ WARN   │  5 / 10 │ session: missing SameSite│
│ TLS expiry     │ PASS   │ 10 / 10 │ Certificate valid for …  │
└────────────────┴────────┴─────────┴──────────────────────────┘
TLS: expires 2027-03-15 … (99 days left), hostname_match=True, …
```

### 🧪 Tests

```bash
python3 -m pytest tests/ -q
```

---

## 📊 Scoring

Every check has a weight and earns a fraction of it (`pass` = 1.0, `warn` = 0.5, `fail` = 0.0, with finer partial credit inside modules — e.g. CSP deductions for `unsafe-inline`/`unsafe-eval`/wildcards, HSTS credit for long `max-age` + `includeSubDomains` + `preload`, cookie credit per flag). The score is normalised to 0–100:

```
score = 100 × Σ(weight × fraction) / Σ(weight)
```

| Check | Weight |
|---|---:|
| 🔒 HTTPS redirect / enforcement | 10 |
| 🛡️ HSTS | 10 |
| 📜 Content-Security-Policy | 15 |
| 🖼️ X-Frame-Options / frame-ancestors | 5 |
| 📄 X-Content-Type-Options | 5 |
| 🔗 Referrer-Policy | 5 |
| 🎛️ Permissions-Policy | 5 |
| 🪟 Cross-Origin-Opener-Policy | 5 |
| 🌐 Cross-Origin-Resource-Policy | 5 |
| 🏷️ Server/version disclosure | 5 |
| 🍪 Cookie flags | 10 |
| 📅 TLS certificate expiry | 10 |
| 🔐 TLS configuration (hostname, self-signed, key size, protocols) | 10 |
| ⚠️ Mixed content | 5 |
| **Total (normalised to 100)** | **105** |

Grades: 🟢 **A** ≥ 90 · 🟢 **B** ≥ 80 · 🟡 **C** ≥ 70 · 🟠 **D** ≥ 60 · 🔴 **F** below 60.

---

## 🏗️ Architecture

```
websentinel/
├── cli.py                  # Typer CLI: scan, compare, history, report, --about
├── banner.py               # rich startup banner (<80 lines, Termux/Kali aware)
├── models.py               # CheckResult/ScanResult + weighted A-F scoring
├── scanner.py              # scan orchestration (fetch + all modules)
├── core/
│   ├── __init__.py
│   └── http.py             # httpx client, timeouts, retries, redirect tracing, UA
├── modules/
│   ├── __init__.py
│   ├── headers.py          # security header analysis
│   ├── tls.py              # certificate and protocol checks (cryptography + ssl)
│   ├── cookies.py          # cookie flag analysis
│   ├── redirects.py        # redirect-chain inspection and downgrade detection
│   └── mixed_content.py    # mixed-content detection (BeautifulSoup)
├── reports/
│   ├── __init__.py
│   ├── html.py             # Jinja2 HTML and PDF export
│   └── compare.py          # diff between two JSON scans
├── templates/
│   └── report.html.j2
├── db/
│   ├── schema.sql          # SQLite schema for scan history
│   └── store.py
├── native/                 # OPTIONAL C fast TLS expiry checker (OpenSSL)
│   └── tlscheck.c
├── tools/                  # OPTIONAL Go concurrent link crawler
│   └── crawler.go
├── plugins/                # OPTIONAL Rust checker, compiled to a binary
│   ├── Cargo.toml
│   └── src/main.rs
├── extras/
│   ├── banner.asm          # NASM x86-64 stub that prints the banner text
│   ├── logparse.pl         # Perl: parse web server logs for http->https hits
│   ├── Rakefile            # Ruby: tasks for test, lint, and build
│   └── viewer.php          # PHP: simple local read-only report viewer
├── scripts/
│   ├── install.sh          # Bash: detect Kali (apt) or Termux (pkg), install all deps
│   ├── run.sh              # Bash: launcher wrapper
│   └── install.ps1         # PowerShell: Windows installer
├── tests/
│   ├── test_headers.py     # pytest tests for header scoring logic
│   ├── test_cookies.py
│   ├── test_redirects_mixed_tls.py
│   └── test_compare_store_cli.py
├── requirements.txt
├── pyproject.toml
├── logo.png                # dark icon (1024×1024) · logo-light.png · logo-wordmark.png
├── README.md
└── LICENSE (MIT)
```

| Language | Role |
|---|---|
| 🐍 Python | All core logic, CLI, reports, database (`httpx`, `BeautifulSoup`, `cryptography`, `Rich`, `Typer`, `Jinja2`) |
| 🐚 Bash | Installer (Kali `apt` / Termux `pkg`) and launcher |
| 💻 PowerShell | Windows installer |
| ⚙️ C | Optional native TLS expiry checker (`native/tlscheck.c`), called via subprocess; Python falls back to `cryptography` |
| 🐹 Go | Optional concurrent crawler (`tools/crawler.go`) outputting URLs as JSON |
| 🦀 Rust | Optional checker (`plugins/`) compiled to a binary, std-only |
| 🗄️ SQL | Scan-history schema and comparison queries (`db/schema.sql`) |
| 🐪 Perl | Log parser for `http://` → `https://` redirect statistics (`extras/logparse.pl`) |
| 💎 Ruby | Rakefile for test, lint, and build tasks (`extras/Rakefile`) |
| 🐘 PHP | Read-only local report viewer (`extras/viewer.php`) |
| 🔧 Assembly | NASM x86-64 stub writing the banner via syscall (`extras/banner.asm`) |

Every optional component is skipped gracefully when its toolchain is missing — the Python version works alone. Python 3.10+, type hints, docstrings, PEP 8.

---

## 🗺️ Roadmap

Planned passive security, remediation, and automation enhancements:

- **🧠 Smart Remediation & Config Generation:** `websentinel fix` (ready-to-paste Nginx, Apache, Caddy, Cloudflare, Vercel, Netlify, Express configs), automatic starter CSP builder, effort-vs-impact quick wins.
- **🌐 Cloud, CDN & Edge Intelligence:** Cloudflare/Akamai/Fastly/CloudFront posture checks, linked cloud-storage CORS audit, HTTP/2 vs HTTP/3 (`Alt-Svc`) & IPv4/IPv6 parity.
- **🔍 Passive Recon & Surface Mapping:** `/.well-known/security.txt` (RFC 9116), `robots.txt`, `sitemap.xml`, `manifest.json`, tech-stack fingerprinting, `--crawl` multi-page scanning via `tools/crawler.go`.
- **📊 Continuous Monitoring & Team Workflows:** `websentinel ui` local web dashboard, `websentinel watch` with Slack/Discord/Teams alerts, `.websentinel.yml` policy-as-code, SARIF output for GitHub Security.
- **⚡ Performance & Extensibility:** Async `httpx.AsyncClient` batch engine (`--targets-file`), drop-in Python/Rust plugin API, official Docker image with WeasyPrint.

---

## 🤝 Contributing

Contributions are welcome: fork, branch, add tests with your change, and open a pull request. Keep checks passive and authorised-use only — no exploitation, fuzzing, or brute-force features will be accepted. Run `python3 -m pytest tests/ -q` before submitting.

---

## 📄 License

MIT — see [LICENSE](LICENSE). Author: [Dinesh Patro](https://github.com/mrdineshpathro) · [Instagram](https://www.instagram.com/mr_dineshpatro) · [Buy Me a Coffee](https://buymeacoffee.com/mrdineshpathro)
