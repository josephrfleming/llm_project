"""Offline Phase-2 fixture replay and evidence integrity report."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from evidence_first_soc.storage import Store
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.routing.sigma import load_rules, DEFAULT_RULES
from evidence_first_soc.routing.engine import route
from evidence_first_soc.routing.artifacts import save_run, replay
from evidence_first_soc.routing.cases import build_candidate_cases


def validate():
    fixture = Path(__file__).resolve().parents[1] / 'tests/fixtures/routing/sysmon.jsonl'
    with TemporaryDirectory(prefix='soc-routing-integrity-') as directory:
        store = Store(directory)
        refs = ingest_file(fixture,'sysmon','fixture',store)
        events = [normalize(ref,store.read_raw(ref.raw_record_id)) for ref in refs]
        before = b''.join(store.read_raw(ref.raw_record_id) for ref in refs)
        run = route(events,load_rules(),store)
        if route(list(reversed(events)),load_rules(),store) != run:
            raise RuntimeError('input order changed routing')
        manifest = save_run(run,DEFAULT_RULES,store)
        if replay(manifest,store) != run:
            raise RuntimeError('persisted replay mismatch')
        if before != fixture.read_bytes() or before != b''.join(store.read_raw(ref.raw_record_id) for ref in refs):
            raise RuntimeError('raw evidence changed')
        return dict(run.metrics, rules_loaded=len(run.rules), candidate_cases=len(build_candidate_cases(run)),
                    deterministic_replay_agreement=1.0, raw_records_verified=len(refs), raw_bytes_unchanged=True)


if __name__ == '__main__':
    print(json.dumps(validate(),indent=2,sort_keys=True))
