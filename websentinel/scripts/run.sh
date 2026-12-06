#!/usr/bin/env bash
# WebSentinel launcher wrapper. Usage: ./scripts/run.sh <command> [args...]
# Examples:
#   ./scripts/run.sh scan https://example.com
#   ./scripts/run.sh --about
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ -x "$ROOT/.venv/bin/python" ]; then
    exec "$ROOT/.venv/bin/python" -m websentinel "$@"
else
    exec python3 -m websentinel "$@"
fi
