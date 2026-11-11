#!/usr/bin/env bash
# Preparation-only gate: intentionally no sensor launch path in Phase 11A.
set -euo pipefail
script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$script_dir/lab_telemetry_tools.py" prepare "$@"
