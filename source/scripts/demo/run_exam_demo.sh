#!/usr/bin/env bash
# Exam launcher: only the verified isolated runtime workflow, never live startup.
set -Eeuo pipefail
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
case "${1:-}" in
  -h|--help)
    printf 'Usage: bash scripts/demo/run_exam_demo.sh [--all]\nRuns all eight copied fixtures and disposable HTTP checks. Does not activate the live dashboard.\n'
    exit 0 ;;
  ''|--all) ;;
  *) printf 'Unsupported argument. Use --help. No operation performed.\n' >&2; exit 2 ;;
esac
if [[ $# -gt 1 ]]; then
  printf 'Only --all or no arguments are supported. No operation performed.\n' >&2
  exit 2
fi
cd "$PROJECT_ROOT"
if [[ ! -x venv/bin/python ]]; then
  printf 'Existing venv/bin/python is unavailable. Stop and inspect the environment; nothing was installed.\n' >&2
  exit 2
fi
printf '%s\n' \
  'Isolated examination validation: copied fixtures and temporary services only.' \
  'A test pass does not validate independent chip expectations or a positive ledger deployment.' \
  'The oracle remains NOT_VALIDATED; missing ledger dependencies must prevent deployment.' \
  'This does not start, restart or update the existing dashboard. Evidence is in the printed ISOLATED_RUN directory.'
exec "$PROJECT_ROOT/venv/bin/python" -B scripts/testing/run_isolated_suite.py scripts/testing/runtime_validation.py -q
