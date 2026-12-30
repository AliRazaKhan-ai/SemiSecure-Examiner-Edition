#!/usr/bin/env bash
# Explicit offline-copy operations; never load the application or select a live restore target.
set -Eeuo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec "$ROOT/venv/bin/python" -B "$ROOT/scripts/maintenance/recovery_archive.py" "$@"
