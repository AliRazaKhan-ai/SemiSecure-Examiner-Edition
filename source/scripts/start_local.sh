#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
set -a
[[ -f .env ]] && source .env
set +a
if [[ -z "${VENV:-}" ]]; then
  if [[ -x "$ROOT/venv/bin/python" ]]; then VENV="$ROOT/venv"; else VENV="$ROOT/.venv"; fi
fi
if [[ ! -x "$VENV/bin/python" ]]; then
  printf 'Python environment missing: %s/bin/python. Set VENV to an existing environment. Nothing installed.\n' "$VENV" >&2
  exit 1
fi
exec "$VENV/bin/python" -B "$ROOT/scripts/runtime/local_process.py" start "$@"
