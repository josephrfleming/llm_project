"""Offline audit integrity and reference checks; never imports provider code."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path.cwd()
OUT = ROOT / 'experiments/phase4d/deterministic_evidence_audit_v1'
def read(name):
    return json.loads((OUT / name).read_text())
def git(*args):
    return subprocess.check_output(['git', *args], text=True).strip()
def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

m = read('integrity_manifest.json')
assert git('branch', '--show-current') == m['branch']
assert set(git('tag', '--list').splitlines()) == set(m['historical_tags'])
for tag, values in m['historical_tags'].items():
    assert git('rev-parse', tag) == values['object'], tag
    assert git('rev-parse', tag + '^{commit}') == values['commit'], tag
for name, expected in m['baseline_tracked_sha256'].items():
    assert sha(ROOT / name) == expected, name
    assert (ROOT / name).read_bytes() == subprocess.check_output(
        ['git', 'show', m['starting_head'] + ':' + name]), name
for name, expected in m['audit_artifact_sha256'].items():
    assert sha(ROOT / name) == expected, name
assert set(m['audit_artifact_sha256']) == {
    str(p.relative_to(ROOT)) for p in OUT.rglob('*')
    if p.is_file() and p.name != 'integrity_manifest.json'}
ledger = read('investigative_requirement_ledger.json')['requirements']
matrix = read('information_availability_matrix.json')
ids = [x['requirement_id'] for x in ledger]
assert len(ids) == len(set(ids))
assert set(ids) == {x['requirement_id'] for x in matrix['requirements']}
categories = {'requested behavior', 'observed process behavior', 'network behavior',
              'file behavior', 'authentication behavior', 'temporal ordering',
              'entity relationships', 'support for active hypotheses',
              'evidence weakening active hypotheses', 'important unknowns'}
assert len(matrix['cases']) == 6
for key, summary in matrix['cases'].items():
    report = read(summary['lineage_report'])
    events = {e['event_id']: e for e in report['graph']['events']}
    edges = {e['edge_id']: e for e in report['graph']['edges']}
    source = ROOT / report['source_file']
    source_bytes = source.read_bytes()
    inv = report['source_inventory']
    assert len(inv) == len(source_bytes.splitlines()) == len(events)
    members = set(report['cases'][0]['member_event_ids'])
    p = json.loads((ROOT / report['packet_file']).read_text())
    b = json.loads((ROOT / report['baseline_file']).read_text())
    assert members == {e['event_id'] for e in p['observed_events']}
    assert p['observed_events'] == b['observed_facts']
    assert p['hard_relations'] == b['hard_relationships']
    assert p['soft_relations'] == b['soft_relationships']
    assert p['current_hypotheses'] == b['active_deterministic_hypotheses']
    assert p['contradicting_evidence'] == b['contradicting_evidence']
    assert p['missing_evidence'] == b['missing_evidence']
    assert {e['event_id'] for c in report['cases'] for e in report['graph']['events']
            if e['event_id'] in c['member_event_ids']} == set(events)
    for entry in inv:
        r = entry['provenance']
        raw = source_bytes[r['byte_offset']:r['byte_offset'] + r['byte_length']]
        assert hashlib.sha256(raw).hexdigest() == r['sha256']
        assert json.loads(raw) == entry['relevant_raw_fields']
        assert entry['normalized_ir'] == events[entry['normalized_event_id']]
        assert entry['disposition'] == ('INCLUDED_IN_CASE' if
            entry['normalized_event_id'] in members else 'EXCLUDED_BY_CASE_GROUPING')
        assert set(entry['graph_edge_ids']) <= set(edges)
    rows = [x for x in matrix['requirements'] if x['case_key'] == key]
    assert categories <= {x['category'] for x in rows}
    for row in rows:
        assert set(row['event_ids']) <= set(events), row['requirement_id']
        assert set(row['edge_ids']) <= set(edges), row['requirement_id']
        for ref in row['sources']:
            assert (ROOT / ref['file']).is_file(), ref
    for check in read('deterministic_next_evidence.json')[key]['candidates']:
        assert set(check['event_ids']) <= set(events)
        assert set(check['edge_ids']) <= set(edges)
    assert not report['graph']['candidates']
assert m['validation']['provider_calls'] == 0
if '--post-commit' in sys.argv:
    assert git('rev-parse', 'HEAD^') == m['starting_head']
    changed = git('diff-tree', '--no-commit-id', '--name-only', '-r', 'HEAD').splitlines()
    assert changed and all(n.startswith(str(OUT.relative_to(ROOT)) + '/') for n in changed)
    assert not git('status', '--porcelain'), 'working tree not clean'
print('PASS: baseline bytes, all historical tags, audit hashes, six inventories, '
      'raw byte custody, requirement/category coverage, reference IDs and frozen views')
if '--post-commit' in sys.argv:
    print('PASS: one audit-only commit and clean working tree; HEAD=' + git('rev-parse', 'HEAD'))
