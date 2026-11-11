"""Offline amendment tests. Never execute the human capture helper or sudo."""
import json
import shlex
from pathlib import Path
import pytest
from evidence_first_soc.capture_amendment.protocol import *
from evidence_first_soc.campaign_execution.audit import EXPECTED,verify_protocol
from evidence_first_soc.campaign_preflight.protocol import order
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/NEW

def read(name):return json.loads((OUT/name).read_text())

def test_original_required_hashes():
    assert verify_protocol(ROOT)['required_hashes']==EXPECTED

def test_original_randomization_and_manifest():
    manifest=json.loads((ROOT/OLD/'trial_manifest.json').read_text())
    stored=json.loads((ROOT/OLD/'randomized_trial_order.json').read_text())
    frozen=json.loads((ROOT/OLD/'campaign_integrity_manifest.json').read_text())
    for name in ('trial_manifest.json','randomized_trial_order.json','trial_conditions.json','analysis_plan.md'):
        assert digest(ROOT/OLD/name)==frozen['files'][OLD+'/'+name]
    assert order(manifest['primary_trials'])==stored['order']
    assert stored['seed']=='phase12a-20260914-v1'
    assert manifest['total']==50 and manifest['positive']==25 and manifest['negative']==25

def test_only_authorized_argv_change():
    delta=derive(ROOT);old=delta['original_primary_argv'];new=delta['successor_primary_argv']
    i=old.index('/usr/bin/zeek')
    assert new[:i]==old[:i] and new[i:i+2]==['sudo','--'] and new[i+2:]==old[i:]
    assert set(delta['CHANGED'])=={'capture process privilege wrapper only'}
    assert delta['UNCHANGED']==UNCHANGED and not delta['scientific_semantics_changed']
    assert delta==read('protocol_delta.json')

def test_smoke_timeout_and_sensor_arguments_preserved():
    delta=derive(ROOT);smoke=delta['successor_smoke_argv'];primary=delta['successor_primary_argv']
    assert smoke[3]=='600s' and primary[3]=='3600s'
    assert smoke[:3]+smoke[4:]==primary[:3]+primary[4:]
    assert smoke[smoke.index('-i')+1]=='lo'
    assert '-E' not in smoke and '-S' not in smoke

def test_successor_deterministic_serialization_and_hash():
    a=derive(ROOT);b=derive(ROOT)
    assert canonical(a)==canonical(b)
    assert sha(a)==sha(dict(reversed(list(a.items()))))
    manifest=read('integrity_manifest.json')
    assert verify_v2(ROOT)==manifest['CAMPAIGN_PROTOCOL_V2_HASH']
    assert digest(OUT/'capture_protocol_v2.md')==manifest['CAPTURE_PROTOCOL_V2_HASH']

def test_rules_605_and_606_unchanged():
    rows=json.loads((ROOT/OLD/'rule_campaign_eligibility.json').read_text())['rules']
    assert next(r for r in rows if r['rule_id'].endswith('605'))['CAMPAIGN_ELIGIBLE']=='NO'
    assert next(r for r in rows if r['rule_id'].endswith('606'))['CAMPAIGN_ELIGIBLE']=='CONDITIONAL'

def test_no_performed_trials_or_fabricated_capture():
    m=read('integrity_manifest.json');d=read('privilege_diagnosis.json')
    assert m['manual_permission_result'] is None
    assert m['new_telemetry_collection']==m['campaign_trials_executed']==0
    assert d['capture_permission_result'] is None and d['privileged_capture_started'] is False
    assert d['persistent_capabilities_added'] is False and d['file_capabilities']==[]

def test_historical_gate_preserved():
    f=read('phase12b_failure_reference.json')
    assert f['result']['CONTROLLED_LABELED_CAMPAIGN']=='NOT_EVALUATED'
    assert set(f['result']['rules'].values())=={'FAIL_SENSOR_ERROR'}
    assert f['smoke_planned']==10 and f['primary_planned']==50
    assert f['smoke_executed']==f['primary_executed']==0
    assert not f['source_semantics_evaluated']
    for path,h in f['files'].items():assert digest(ROOT/path)==h

def test_manual_helper_exact_derived_command():
    shell=(OUT/'manual_permission_preflight.sh').read_text()
    line=next(l for l in shell.splitlines() if l.startswith('/usr/bin/timeout '))
    actual=shlex.split(line.removesuffix(' &'));expected=derive(ROOT)['successor_smoke_argv']
    expected=[str(ROOT/a[5:]) if a.startswith('ROOT/') else a for a in expected]
    expected[0]='/usr/bin/timeout';expected[expected.index('sudo')]='/usr/bin/sudo'
    assert actual==expected
    assert 'sudo -S' not in shell and 'sudo -E' not in shell and 'setcap' not in shell
    assert 'lab_io.py' not in shell and 'curl ' not in shell and 'nginx ' not in shell
    assert 'permission-preflight' in shell and 'trap' in shell
    assert '/usr/bin/sudo -v' in shell and 'kill -INT' in shell and 'wait' in shell
