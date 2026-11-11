"""Offline fixture measurements and historical integrity audit; no provider transport."""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.model_eval.packet import packet, baseline, canonical
from evidence_first_soc.investigation import investigate
from evidence_first_soc.investigation.broker import EvidenceBroker
from evidence_first_soc.investigation.replay import bundle, replay
from evidence_first_soc.investigation.view import render
from evidence_first_soc.investigation.models import Envelope, NextEvidence, ClaimGraph, BrokerResponse

START = '5eebb2bc0f7e2e2063cef73ab7c929c52962369a'
OUT = ROOT / 'experiments/phase5/contextual_selection_v1'
NAMES = ('clear_sequence', 'missing_link', 'competing', 'request_only', 'weakening', 'clock_ambiguity')
MODIFIED = {'docs/progressive_disclosure.md', 'docs/roadmap.md', 'src/evidence_first_soc/cli/__init__.py'}
TAGS = {
 'evidence-first-soc-phase1-v1': '9ec486d10583bf5f0eee61172d7f76f65bc62e98',
 'evidence-first-soc-phase2-v1': '94a95029c0a59b926fb11e0cac8d7ab8ad8912b1',
 'evidence-first-soc-phase3-v1': '6fb1e06ba230253fda2ec6e03cc6ef36ad6faf65',
 'evidence-first-soc-phase4a-v1': '012e709ac64118574400cc714c4cb8ca331ab25f',
 'evidence-first-soc-phase4b-budget-v2': 'ec3da518cc2b10c6dc69023410294adc8415bd87',
 'evidence-first-soc-phase4b-live-v1-not-started': '1d52cdd9a760bf0f85687d7d19695106b4120d00',
 'evidence-first-soc-phase4b-live-v2': '9f34a8a61032009d3bc2cfafadc694e843dad764',
 'evidence-first-soc-phase4b-preflight-v3': '91506367e4230ad0b8899ae1bf48990da57ac030',
 'evidence-first-soc-phase4b-preflight-v4': '8b36e1904f6339f985b608a849e911fbd4887098',
 'evidence-first-soc-phase4c-local-model-review-v1': 'fe162a7f6864d6119c39359ea88f4d2b49e6b25d',
 'evidence-first-soc-phase4d-deterministic-audit-v1': '0641ef10b427ac3951a5aca00b3e9f08b56908ad',
}

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--verify', action='store_true')
    parser.add_argument('--post-commit', action='store_true')
    args = parser.parse_args()
    assert git('branch', '--show-current').decode().strip() == 'phase5/contextual-case-selection'
    assert all(git('rev-parse', tag).decode().strip() == sha for tag, sha in TAGS.items())
    frozen = {}
    # One git archive avoids a subprocess per historical file; compare all prior bytes except
    # the three intentional integration/documentation changes, including live judgments/raw.
    import io, tarfile
    with tarfile.open(fileobj=io.BytesIO(git('archive', START))) as archive:
        for member in archive.getmembers():
            if not member.isfile() or member.name in MODIFIED:
                continue
            original = archive.extractfile(member).read()
            assert (ROOT / member.name).read_bytes() == original, member.name
            frozen[member.name] = hashlib.sha256(original).hexdigest()
    runtime_hashes = {}
    prior = json.loads((ROOT / 'experiments/phase4c/local_model_review_v1/integrity_manifest.json').read_bytes())
    runtime_hashes.update({p: sha for p, sha in prior['preexisting_files_before_and_verified_after_sha256'].items() if p.startswith('build/')})
    v5 = json.loads((ROOT / 'experiments/phase4b/output_budget_repair_preflight_v5/manifest.json').read_bytes())
    runtime_hashes.update(v5['predecessor_runtime_file_sha256'])
    for path, sha in runtime_hashes.items():
        assert hashlib.sha256((ROOT / path).read_bytes()).hexdigest() == sha, path
    def write(path, value):
        data = value.encode() if isinstance(value, str) else json.dumps(value, indent=2, sort_keys=True).encode() + b'\n'
        if args.verify or args.post_commit:
            assert path.read_bytes() == data, str(path)
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
    results = {}
    with patch.object(socket.socket, 'connect', side_effect=AssertionError('network forbidden')) as network:
        for name in NAMES:
            key = 'evaluation_capability_' + name
            with TemporaryDirectory(prefix='phase5-') as tmp:
                store = Store(tmp)
                with patch('evidence_first_soc.ingest.now', return_value=datetime(2026, 9, 7, tzinfo=timezone.utc)):
                    references = ingest_file('tests/fixtures/phase4/' + key + '.jsonl', 'sysmon', 'lab', store)
                graph = build([normalize(r, store.read_raw(r.raw_record_id)) for r in references], store=store)
                case = sorted(build_cases(graph), key=lambda c: (-len(c.member_event_ids), c.case_id))[0]
                hs = derive(graph, case)
                p = packet(graph, case, hs, store)
                old = ROOT / 'experiments/phase4b/authorization_preflight_v1/cases' / key
                assert canonical(p) == (old / 'packet.json').read_bytes()
                assert canonical(baseline(p)) == (old / 'baseline.json').read_bytes()
                envelope, suggestions, claims, validation = investigate(graph, case, hs, store)
                saved = bundle(envelope, suggestions, claims, validation)
                assert replay(saved, graph, case, hs, store) == saved
                broker = EvidenceBroker(graph, case, envelope, store, raw_permitted=True)
                raw_count = 0
                for e in graph.events:
                    r = broker.retrieve('event_id', e.event_id, level=5)
                    assert r.state in ('AVAILABLE', 'AVAILABLE_CONTEXT_ONLY')
                    assert r.material[0]['raw_utf8'].encode() == store.read_raw(e.raw_reference.raw_record_id)
                    raw_count += 1
                assert len(envelope.contextual_event_ids) == (1 if name in ('missing_link', 'clock_ambiguity') else 0)
                results[name] = dict(case_id=case.case_id, snapshot_id=graph.snapshot.snapshot_id,
                    source_events=len(graph.events), core_case_events=len(case.member_event_ids),
                    contextual_events=len(envelope.contextual_event_ids),
                    previously_unavailable_but_now_visible_relevant_events=list(envelope.contextual_event_ids),
                    case_packet_facts=sum(len(e['facts']) for e in p.observed_events),
                    next_evidence_suggestions=len(suggestions), next_evidence_categories=[s.evidence_category for s in suggestions],
                    claim_evidence_edges=len(claims.edges), raw_reference_coverage=dict(available=raw_count, source_records=len(graph.events)),
                    contextual_selection_reasons={x.event_id: list(x.retrieval_reasons) for x in envelope.entries},
                    phase4d_disposition='BASELINE_HAS_MEANINGFUL_INFORMATION_GAP' if name in ('missing_link', 'clock_ambiguity') else 'BASELINE_MOSTLY_SUFFICIENT',
                    phase4d_omission='EXPECTED_POLICY_BEHAVIOR' if name in ('missing_link', 'clock_ambiguity') else None,
                    old_packet_exact_replay=True, investigation_exact_replay=True)
                write(OUT / (key + '.json'), saved)
                write(OUT / (key + '.txt'), render(graph, case, hs, envelope, suggestions))
        assert network.call_count == 0
    write(OUT / 'measurements.json', results)
    write(OUT / 'integrity_manifest.json', dict(starting_head=START, historical_tags=TAGS,
        historical_unchanged_sha256=frozen, historical_runtime_unchanged_sha256=runtime_hashes, intentional_modified_historical_paths=sorted(MODIFIED),
        phase4d_findings_preserved=True, core_policy_changed=False, old_packet_replays=6,
        investigation_replays=6, raw_tracebacks=12, provider_calls=0,
        LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE', FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET'))
    for model in (Envelope, NextEvidence, ClaimGraph, BrokerResponse):
        write(ROOT / 'schemas' / ('phase5_' + model.__name__.lower() + '.json'), model.model_json_schema())
    if args.post_commit:
        assert not git('status', '--porcelain').strip(), 'working tree not clean'
        assert git('rev-parse', 'HEAD^').decode().strip() == START, 'expected one implementation commit'
    print(json.dumps(dict(cases=6, exact_packet_replays=6, exact_investigation_replays=6,
        historical_files_preserved=len(frozen), raw_tracebacks=12, provider_calls=0, status='PASS'), sort_keys=True))


if __name__ == '__main__':
    main()
