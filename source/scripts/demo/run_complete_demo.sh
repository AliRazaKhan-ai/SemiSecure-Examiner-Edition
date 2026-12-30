#!/usr/bin/env bash
# Compatibility entry point: use the isolated exam workflow, without live mutations.
set -Eeuo pipefail
PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
exec bash "$PROJECT_ROOT/scripts/demo/run_exam_demo.sh" "$@"
