#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
exec /usr/bin/python3 -I -B "$PWD/campaign_tests/run_offline_validation.py" "$@"
