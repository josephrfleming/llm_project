"""One-time pre-real-evaluation freeze. Refuses to overwrite a prior freeze."""
import json
from datetime import datetime,timezone
from pathlib import Path
from evidence_first_soc.zeek_native.layer import canonical,digest
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase11f/zeek_native_detection_contracts_v1'
paths=sorted([*(ROOT/'src/evidence_first_soc/zeek_detection/rules').glob('*.yml'),
    *(ROOT/'tests/fixtures/zeek_detection').glob('*.json'),OUT/'rule_contracts.json',
    OUT/'synthetic_fixture_manifest.json',OUT/'rule_selection_protocol.md'])
files={str(p.relative_to(ROOT)):digest(p.read_bytes()) for p in paths}
manifest=dict(version='zeek-native-detection/1.0.0',state='FROZEN_BEFORE_REAL_EVALUATION',
    rule_set_sha256=digest(canonical(files).encode()),files=files,frozen_at=datetime.now(timezone.utc).isoformat(),
    baseline='36970f307020984e66ea8761b59e8c505fd8252b',real_results_inspected=False,
    subsequent_change_requires='Successor rule version and new preregistration; never tune against the existing real capture')
with (OUT/'rule_set_integrity.json').open('x') as f:json.dump(manifest,f,indent=2);f.write('\n')
print(json.dumps({'state':manifest['state'],'rule_set_sha256':manifest['rule_set_sha256'],'files':len(files)}))
