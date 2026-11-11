"""Read-only offline preservation and credential scan for the V4 preflight."""
import json
import os
import re
import subprocess
from pathlib import Path
from evidence_first_soc.custody_preflight_v4 import verify as v4

m = json.loads((v4.OUT/'manifest.json').read_bytes())
v4.verify_files(Path('.'), m['historical_file_sha256'])
assert v4.sha((v4.OUT/'manifest.json').read_bytes()) == (v4.OUT/'manifest.sha256').read_text().strip()
assert m['scientific_manifest_v3'] == json.loads((v4.V3/'manifest.json').read_bytes())
assert v4.sha((v4.V3/'manifest.json').read_bytes()) == v4.V3_SHA256
baseline = v4.tag_snapshot()
baseline.pop(v4.ANCHOR, None)
assert baseline == m['BASELINE_TAG_SNAPSHOT']
# Check original Git bytes as well as the V4 inventory. Only the documented
# historical regression-test replay may differ from the failed-start HEAD.
changed = []
for name in v4.git('.', 'ls-tree', '-r', '--name-only', v4.START).splitlines():
    original = subprocess.check_output(['git', 'show', v4.START+':'+name])
    if Path(name).read_bytes() != original:
        changed.append(name)
assert changed == [v4.TEST_AMENDMENT], changed
run = Path('experiments/phase4b/live_pilot_v1')
records = json.loads((run/'integrity_manifest.json').read_bytes())['files']
v4.verify_files(run, records)
assert {str(p.relative_to(run)) for p in run.rglob('*') if p.is_file()} == set(records) | {'integrity_manifest.json'}
delivery = json.loads((run/'delivery_accounting.json').read_bytes())
assert delivery['assigned_attempts'] == 6 and delivery['transmitted_attempts'] == 0
assert all(a['transmitted'] is False and a['delivery_state'] is None for a in delivery['assignments'])
assert json.loads((run/'run_metadata.json').read_bytes())['provider_calls'] == 0
for name in ('cases.json', 'capability_cases.json'):
    assert all(not r['queried'] for r in json.loads(Path('experiments/phase4', name).read_bytes()))
# Scan tracked and nonignored candidate files without emitting matched values.
files = subprocess.check_output(['git', 'ls-files', '-z', '--cached', '--others', '--exclude-standard']).split(b'\0')
secrets = [v.encode() for k, v in os.environ.items()
           if k.endswith(('API_KEY', 'API_TOKEN', 'ACCESS_TOKEN', 'SECRET', 'PASSWORD')) and len(v) >= 8]
patterns = [rb'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----',
            rb'\bsk-[A-Za-z0-9_-]{20,}', rb'\bgh[pousr]_[A-Za-z0-9]{30,}',
            rb'(?i)authorization["\s:]+bearer\s+[A-Za-z0-9._-]{20,}']
hits = 0
for raw in files:
    if raw and Path(os.fsdecode(raw)).is_file():
        data = Path(os.fsdecode(raw)).read_bytes()
        hits += int(any(secret in data for secret in secrets) or any(re.search(p, data) for p in patterns))
assert hits == 0, 'credential scan failed; matched values suppressed'
print(json.dumps(dict(historical_files_verified=len(m['historical_file_sha256']),
    V1_V2_V3_ARTIFACTS='UNCHANGED', FAILED_START_AUDIT='UNCHANGED',
    BASELINE_TAG_SNAPSHOT='PASS', EVALUATION_CONTAMINATION='NO', PROVIDER_CALLS=0,
    credential_scan='PASS', credential_scan_scope='tracked and nonignored candidate files; available environment secret exact matches and credential patterns',
    credential_values_printed=False), sort_keys=True))
