#!/usr/bin/bash
set -eu
[[ -t 0 && -t 1 ]] || { echo 'Human controlling terminal required' >&2; exit 2; }
[[ $# == 2 && ( "$1" == '--execute' || "$1" == '--custody-only' ) ]] || { echo 'Usage: manual_campaign.sh --execute|--custody-only AUTHORIZED_PROTOCOL_HASH' >&2; exit 2; }
cd /home/whitehat/Desktop/evidence-first-soc
export PYTHONDONTWRITEBYTECODE=1
export PYTHONPATH=.:src
.venv/bin/python -m scripts.phase12e.verify_handoff "$2"
/usr/bin/sudo -v
/usr/bin/sudo -n -- /usr/bin/true
if [[ "$1" == '--execute' ]]; then
    .venv/bin/python -m scripts.phase12e.manual_campaign --collect "$2"
    # Authentication can expire during the schedule. Only the human terminal renews it.
    /usr/bin/sudo -v
    /usr/bin/sudo -n -- /usr/bin/true
fi
# Result is outside authoritative evidence; existing success or partial output is never overwritten.
set -C
/usr/bin/sudo -n -- /usr/bin/python3 -m scripts.phase12e.human_custody --human-custody-only "$2" > build/phase12e/phase12e-four-family-controlled-validation-v1-primary-001/researcher_custody.json
echo 'Custody complete. No automatic analysis. Preserve raw files and run the prepared offline analysis only under its authorization.'
