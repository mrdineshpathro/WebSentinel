"""TLS certificate and protocol checks (``cryptography`` + ``ssl``).

Network part: one TLS handshake to fetch the peer certificate, plus one
handshake per probed protocol version. Scoring part (``analyze_tls``) is a
pure function over a cert-info dict so it can be unit-tested offline.

If the optional native checker (``native/tlscheck``, OpenSSL/C) is compiled
it is tried first via subprocess and its JSON output is used; any failure
falls back silently to the Python implementation.
"""

from __future__ import annotations

import fnmatch
import json
import socket
import ssl
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from websentinel.models import CheckResult, make_check, status_for_fraction

PROTOCOLS = ["TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]
MIN_KEY_BITS = 2048
EXPIRY_WARN_DAYS = 30


def _native_binary() -> Path | None:
    """Locate the optional compiled native TLS checker, if present."""
    here = Path(__file__).resolve().parent.parent / "native"
    for name in ("tlscheck", "tlscheck.exe"):
        candidate = here / name
        if candidate.is_file():
            return candidate
    return None


def try_native(host: str, port: int = 443, timeout: float = 5.0) -> dict | None:
    """Ask the native checker for cert info; ``None`` if unavailable/fails."""
    binary = _native_binary()
    if binary is None:
        return None
    try:
        proc = subprocess.run(
            [str(binary), host, str(port)], capture_output=True, text=True,
            timeout=timeout + 2, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        data = json.loads(proc.stdout.strip().splitlines()[-1])
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def hostname_matches(names: list[str], hostname: str) -> bool:
    """True if ``hostname`` matches any cert name (wildcard-aware)."""
    host = hostname.lower()
    for name in names:
        pattern = name.lower().strip()
        if pattern == host or fnmatch.fnmatch(host, pattern):
            return True
    return False


def _cert_names(cert: dict[str, Any]) -> list[str]:
    """Extract dNSName entries from a ``getpeercert()`` dict."""
    names: list[str] = []
    for kind, value in cert.get("subjectAltName", ()):
        if kind == "DNS":
            names.append(value)
    if not names:
        for rdn in cert.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    names.append(value)
    return names


def _is_self_signed(cert: dict[str, Any]) -> bool:
    """Heuristic: subject == issuer means self-signed."""
    return bool(cert.get("subject")) and cert.get("subject") == cert.get("issuer")


def _parse_cert_time(value: str) -> datetime | None:
    """Parse an ssl cert time string (``Dec  6 10:00:00 2026 GMT``)."""
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            continue
    return None


def probe_protocols(
    host: str, port: int = 443, timeout: float = 5.0
) -> dict[str, bool]:
    """Probe which TLS versions the server accepts (one handshake each)."""
    versions = {
        "TLSv1.0": ssl.TLSVersion.TLSv1,
        "TLSv1.1": ssl.TLSVersion.TLSv1_1,
        "TLSv1.2": ssl.TLSVersion.TLSv1_2,
        "TLSv1.3": ssl.TLSVersion.TLSv1_3,
    }
    supported: dict[str, bool] = {}
    for label, version in versions.items():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.minimum_version = version
            ctx.maximum_version = version
        except (ValueError, ssl.SSLError):
            supported[label] = False
            continue
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host):
                    supported[label] = True
        except (OSError, ssl.SSLError):
            supported[label] = False
    return supported


def fetch_certificate_info(
    host: str, port: int = 443, timeout: float = 5.0
) -> dict[str, Any]:
    """Fetch and summarise the peer certificate for ``host:port``.

    Returns a dict with expiry/days_remaining, hostname_match, self_signed,
    key_size, subject/issuer, dns_names and ``protocol_version``. Network
    failures return ``{"error": ...}`` instead of raising.
    """
    native = try_native(host, port, timeout)
    if native is not None and "error" not in native:
        native.setdefault("host", host)
        native.setdefault("port", port)
        return native
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                der_bytes = tls_sock.getpeercert(binary_form=True)
                protocol = tls_sock.version() or ""
                cipher = tls_sock.cipher()
    except (OSError, ssl.SSLError) as exc:
        return {"host": host, "port": port,
                "error": f"{type(exc).__name__}: {exc}"}
    # NOTE: with CERT_NONE, ssl getpeercert() returns {} — so the DER
    # bytes are parsed with `cryptography` as the primary source, falling
    # back to the ssl dict when a verified-context dict is available.
    parsed = _parse_der_certificate(der_bytes)
    if parsed is not None:
        parsed.update({
            "host": host, "port": port,
            "hostname_match": hostname_matches(parsed["dns_names"], host),
            "protocol_version": protocol,
            "cipher": cipher[0] if cipher else None,
            "error": None,
        })
        return parsed
    names = _cert_names(cert)
    not_after = _parse_cert_time(cert.get("notAfter", ""))
    not_before = _parse_cert_time(cert.get("notBefore", ""))
    now = datetime.now(timezone.utc)
    days_remaining = (not_after - now).days if not_after else None
    return {
        "host": host,
        "port": port,
        "subject": str(cert.get("subject", "")),
        "issuer": str(cert.get("issuer", "")),
        "dns_names": names,
        "hostname_match": hostname_matches(names, host),
        "self_signed": _is_self_signed(cert),
        "not_before": not_before.isoformat() if not_before else None,
        "not_after": not_after.isoformat() if not_after else cert.get("notAfter"),
        "days_remaining": days_remaining,
        "key_size": _key_size_from_der(der_bytes),
        "protocol_version": protocol,
        "cipher": cipher[0] if cipher else None,
        "error": None,
    }


def _parse_der_certificate(der_bytes: bytes | None) -> dict[str, Any] | None:
    """Summarise a DER certificate via ``cryptography`` (SANs incl. IPs)."""
    if not der_bytes:
        return None
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID

        cert = x509.load_der_x509_certificate(der_bytes)
    except Exception:
        return None
    names: list[str] = []
    try:
        san = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        names.extend(str(n) for n in san.get_values_for_type(x509.DNSName))
        names.extend(str(n) for n in san.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        pass
    if not names:  # fall back to CN
        cn_attrs = cert.subject.get_attributes_for_oid(
            x509.NameOID.COMMON_NAME)
        names.extend(a.value for a in cn_attrs)
    try:
        not_before = cert.not_valid_before_utc
        not_after = cert.not_valid_after_utc
    except AttributeError:  # cryptography < 42: naive UTC datetimes
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    try:
        key_size = int(cert.public_key().key_size)  # type: ignore[attr-defined]
    except Exception:
        key_size = None
    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "dns_names": names,
        "self_signed": cert.subject == cert.issuer,
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": (not_after - datetime.now(timezone.utc)).days,
        "key_size": key_size,
    }


def _key_size_from_der(der_bytes: bytes | None) -> int | None:
    """RSA/EC public-key size from DER cert bytes via ``cryptography``."""
    if not der_bytes:
        return None
    try:
        from cryptography import x509

        parsed = x509.load_der_x509_certificate(der_bytes)
        return int(parsed.public_key().key_size)  # type: ignore[attr-defined]
    except Exception:
        return None


def analyze_tls(info: dict[str, Any], url: str = "") -> list[CheckResult]:
    """Score a cert-info dict into ``tls_expiry`` + ``tls_config`` checks.

    Pure function — feed it hand-built dicts in tests. ``info`` keys:
    error, days_remaining, not_after, hostname_match, self_signed,
    key_size, protocols (dict label->bool), protocol_version.
    """
    if url.lower().startswith("http://"):
        return [
            make_check("tls_expiry", "TLS certificate expiry", "tls", "fail",
                       "No TLS: target URL is plain HTTP.",
                       "Serve over HTTPS with a valid certificate."),
            make_check("tls_config", "TLS configuration", "tls", "fail",
                       "No TLS: target URL is plain HTTP.",
                       "Serve over HTTPS with TLS 1.2+."),
        ]
    if info.get("error"):
        return [
            make_check("tls_expiry", "TLS certificate expiry", "tls", "fail",
                       f"TLS handshake failed: {info['error']}",
                       "Fix the TLS endpoint (valid cert on port 443)."),
            make_check("tls_config", "TLS configuration", "tls", "fail",
                       f"TLS handshake failed: {info['error']}",
                       "Fix the TLS endpoint (valid cert on port 443)."),
        ]

    # --- Expiry -----------------------------------------------------------
    days = info.get("days_remaining")
    not_after = info.get("not_after")
    if days is None:
        expiry = make_check("tls_expiry", "TLS certificate expiry", "tls",
                            "warn", f"Expiry unknown (not_after={not_after}).",
                            "Ensure the certificate expiry is readable.",
                            fraction=0.5)
    elif days < 0:
        expiry = make_check(
            "tls_expiry", "TLS certificate expiry", "tls", "fail",
            f"Certificate expired {-days} day(s) ago (expires {not_after}).",
            "Renew the certificate immediately (e.g. Let's Encrypt).",
            fraction=0.0)
    elif days <= EXPIRY_WARN_DAYS:
        expiry = make_check(
            "tls_expiry", "TLS certificate expiry", "tls", "warn",
            f"Certificate expires in {days} day(s) ({not_after}).",
            "Renew soon; automate renewal before the last 30 days.",
            fraction=0.5)
    else:
        expiry = make_check(
            "tls_expiry", "TLS certificate expiry", "tls", "pass",
            f"Certificate valid for {days} more day(s) (expires {not_after}).")

    # --- Configuration: hostname, self-signed, key size, protocols --------
    sub_checks: list[tuple[bool | None, str]] = []  # (ok, label)
    if info.get("hostname_match") is True:
        sub_checks.append((True, "hostname matches certificate"))
    elif info.get("hostname_match") is False:
        sub_checks.append((False, "hostname mismatch"))
    if info.get("self_signed"):
        sub_checks.append((False, "self-signed certificate"))
    else:
        sub_checks.append((True, "not self-signed"))
    key_size = info.get("key_size")
    if key_size is None:
        sub_checks.append((None, "key size unknown"))
    elif int(key_size) >= MIN_KEY_BITS:
        sub_checks.append((True, f"key size {key_size}-bit"))
    else:
        sub_checks.append((False, f"weak key size {key_size}-bit"))
    protocols: dict[str, bool] = info.get("protocols") or {}
    legacy = [p for p in ("TLSv1.0", "TLSv1.1") if protocols.get(p)]
    if legacy:
        sub_checks.append((False, f"legacy protocol enabled: {', '.join(legacy)}"))
    elif protocols:
        sub_checks.append((True, "only TLS 1.2+ enabled"))
    if info.get("protocol_version") in ("TLSv1.2", "TLSv1.3"):
        sub_checks.append((True, f"negotiated {info['protocol_version']}"))

    scored = [ok for ok, _ in sub_checks if ok is not None]
    fraction = (sum(1 for ok in scored if ok) / len(scored)) if scored else 0.5
    detail = "; ".join(label for _, label in sub_checks)
    config = make_check(
        "tls_config", "TLS configuration", "tls", status_for_fraction(fraction),
        detail,
        "Use a CA-issued cert matching the hostname, >=2048-bit keys, "
        "disable TLS 1.0/1.1." if fraction < 1.0 else "",
        fraction=fraction)
    return [expiry, config]


def scan_tls(url: str, timeout: float = 5.0) -> tuple[dict[str, Any], list[CheckResult]]:
    """Full network TLS scan for a URL: cert info + protocol probe + checks."""
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or ""
    port = parsed.port or 443
    if parsed.scheme == "http":
        info: dict[str, Any] = {"host": host, "port": port, "error": None,
                                "is_http": True}
        return info, analyze_tls(info, url="http://x")
    info = fetch_certificate_info(host, port, timeout)
    if not info.get("error"):
        info["protocols"] = probe_protocols(host, port, timeout)
    return info, analyze_tls(info, url=url)
