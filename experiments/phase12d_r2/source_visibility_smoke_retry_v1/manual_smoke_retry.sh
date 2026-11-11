#!/usr/bin/bash
set -eu
[[ -t 0 && -t 1 ]] || { echo 'Human terminal required' >&2; exit 2; }
cd /home/whitehat/Desktop/evidence-first-soc
export PYTHONDONTWRITEBYTECODE=1
.venv/bin/python scripts/phase12d_r2/verify_handoff.py
/usr/bin/sudo -v || { echo 'SMOKE_RETRY = NOT_STARTED_PRIVILEGE_AUTHORIZATION_UNAVAILABLE'; exit 1; }
/usr/bin/sudo -n -- /usr/bin/true || { echo 'SMOKE_RETRY = NOT_STARTED_PRIVILEGE_AUTHORIZATION_UNAVAILABLE'; exit 1; }
exec .venv/bin/python scripts/phase12d_r2/manual_smoke.py --human-authorized-smoke-only
