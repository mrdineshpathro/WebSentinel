#!/usr/bin/env bash
# WebSentinel installer for Kali Linux (apt) and Termux (pkg).
# Usage:  bash scripts/install.sh [--optional]
#   --optional also builds the native/Go/Rust helpers when toolchains exist.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ "${TERMUX_VERSION:-}" != "" ] || [ -d /data/data/com.termux ]; then
    echo "==> Termux detected: updating packages..."
    pkg update -y
    pkg install -y python openssl clang
    [ "${1:-}" = "--optional" ] && pkg install -y golang rust || true
elif command -v apt-get >/dev/null 2>&1; then
    echo "==> Debian/Kali detected: updating packages..."
    sudo apt update
    sudo apt install -y python3 python3-pip openssl
    [ "${1:-}" = "--optional" ] && sudo apt install -y golang cargo ruby perl php || true
else
    echo "!! Neither pkg (Termux) nor apt-get (Kali/Debian) found." >&2
    echo "   Install Python 3.10+ and OpenSSL manually, then:" >&2
    echo "   pip install -r requirements.txt" >&2
    exit 1
fi

echo "==> Installing Python dependencies..."
python3 -m pip install --upgrade pip || pip install --upgrade pip
pip install -r requirements.txt

if [ "${1:-}" = "--optional" ]; then
    echo "==> Building optional components (skipped gracefully if missing)..."
    if command -v cc >/dev/null 2>&1; then
        cc -O2 -o websentinel/native/tlscheck websentinel/native/tlscheck.c -lssl -lcrypto \
            && echo "    native tlscheck built" || echo "    tlscheck build failed (Python fallback OK)"
    fi
    if command -v go >/dev/null 2>&1; then
        go build -o websentinel/tools/crawler websentinel/tools/crawler.go \
            && echo "    Go crawler built" || echo "    crawler build failed (optional)"
    fi
    if command -v cargo >/dev/null 2>&1; then
        cargo build --release --manifest-path websentinel/plugins/Cargo.toml \
            && echo "    Rust checker built" || echo "    Rust build failed (optional)"
    fi
fi

echo "==> Done. Try:  ./scripts/run.sh scan https://example.com"
