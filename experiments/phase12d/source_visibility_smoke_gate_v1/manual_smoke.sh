#!/usr/bin/bash
# Human terminal only. Never pass credentials to this script.
set -eu
if [[ ! -t 0 || ! -t 1 ]]; then
    echo 'Use an interactive human terminal; never pipe a password.' >&2
    exit 2
fi
umask 077
cd /home/whitehat/Desktop/evidence-first-soc
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -c 'from pathlib import Path; from evidence_first_soc.smoke_gate.protocol import verify; verify(Path.cwd())'
/usr/bin/sudo -v
exec env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase12d/manual_smoke.py --human-authorized-smoke-only
