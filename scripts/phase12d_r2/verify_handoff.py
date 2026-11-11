"""Read-only handoff verification; no capture, service, action or privilege calls."""
import hashlib
import json
from pathlib import Path
from evidence_first_soc.smoke_gate.privilege import verify_freeze
ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'experiments/phase12d_r2/source_visibility_smoke_retry_v1'

def verify_handoff():
    verify_freeze(ROOT)
    for filename, key in [('protocol_verification.json', 'unchanged_files'),
                          ('integrity_manifest.json', 'files')]:
        for relative, expected in json.loads((OUT / filename).read_text())[key].items():
            if hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() != expected:
                raise ValueError('R2 integrity failure: ' + relative)
    result = json.loads((OUT / 'repaired_preflight_result.json').read_text())
    assert result['SUCCESSOR_LOOPBACK_PREFLIGHT'] == 'PASS'
    return 'PASS'

if __name__ == '__main__':
    print(verify_handoff())
