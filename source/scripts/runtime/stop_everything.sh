#!/usr/bin/env bash
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "$ROOT/venv/bin/python" -B "$ROOT/scripts/runtime/semi_control.py" down "$@"
