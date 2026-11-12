#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
printf 'Checking package file checksums...\n'
sha256sum --check --quiet SHA256SUMS
exec /usr/bin/python3 -I -B "$PWD/run_launcher.py" verify \
  --output "$PWD/scratch/owner-verification-001"
