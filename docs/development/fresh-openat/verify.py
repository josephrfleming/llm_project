"""Future Arch verification; IDs and positions are obtained from actual receipts."""
import json
from pathlib import Path
import sys
from evidence_first_soc.endpoint_v1.handoff import replay_acceptance
from evidence_first_soc.endpoint_v1.adapter import Observation, trace_raw

root = Path(sys.argv[1])
report = json.loads((root / 'accept.json').read_bytes())
entries = report['entries']
assert len(entries) == 1 and entries[0]['status'] == 'ACCEPTED', entries
entry = entries[0]
accepted, routed = replay_acceptance(entry['acceptance'])
source = root / 'store/endpoint' / accepted.source_key
observations = sorted((Observation.model_validate(o) for o in routed['input']['observations']),
                      key=lambda o: o.raw.byte_offset)
recovered = b''.join(trace_raw(o, source) for o in observations)
assert recovered == (root / 'inbox/fresh-001.ready/tracee.jsonl').read_bytes()
(root / 'recovered.jsonl').write_bytes(recovered)
workload = json.loads((root / 'workload-completed.json').read_bytes())
policy = json.loads((root / 'watchlist.json').read_bytes())
path = policy['watchlisted_pathnames'][0]
matches = [c for c in routed['candidates'] if c['routing_decision'] == 'INVESTIGATE']
assert len(matches) == 1, 'Missing or ambiguous policy evidence'
selected = matches[0]
loc = selected['provenance'][0]
obs = next(o for o in observations if o.source_record_id == loc['source_record_id'])
assert obs.original_fields['hostProcessId'] == workload['pid']
assert {a['name']: a['value'] for a in obs.original_fields['args']}['pathname'] == path  # Further request validation is in replay.
assert workload['started_ns'] <= obs.timestamp_ns <= workload['finished_ns']
print(json.dumps(dict(candidate_id=selected['candidate_id'], acceptance=entry['acceptance'],
    routing_manifest=entry['routing_manifest'], outcome=selected['outcome_claim'],
    recovered_bytes=len(recovered)), indent=2))
