#!/usr/bin/bash
set -eu
[[ -t 0 && -t 1 ]] || { echo 'Human terminal required' >&2; exit 2; }
cd /home/whitehat/Desktop/evidence-first-soc
export PYTHONDONTWRITEBYTECODE=1
.venv/bin/python -c 'from pathlib import Path; from evidence_first_soc.smoke_gate.privilege import verify_freeze; verify_freeze(Path.cwd())'
/usr/bin/sudo -v
/usr/bin/sudo -n -- /usr/bin/true
exec .venv/bin/python scripts/phase12d_r1/capture_preflight.py --human-permission-preflight
