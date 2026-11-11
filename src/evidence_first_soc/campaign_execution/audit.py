"""Phase12B audit helpers. Frozen Phase12A labels and analysis are imported unchanged."""
import hashlib
import json
from decimal import Decimal
from pathlib import Path
from evidence_first_soc.campaign_preflight.protocol import classify, order, verify_freeze
from evidence_first_soc.zeek_detection.rules import frozen_hash
from evidence_first_soc.zeek_native.layer import trace_raw

VERSION='controlled-campaign-execution-audit/1.0.0'
RULES=('601','602','603','604','606')
PREFIX='a841b770-e7d6-4e86-ae28-c261dba0f'
EXPECTED={
 'rule_set':'59b13387a0905518dea1af4a4aff9727ce3ddbea160299be6e91c142dba3395a',
 'campaign_protocol':'3f562a79c2bb4fc98651024b5c45d1af00d1611d43872fb567c27bf56aebfb5d',
 'sensor_configuration':'acaa62773670efe115fd9d60d4501c46f95009c72976bd65ab37d97205911589',
 'capture_protocol':'f31c74f253b0918f1406f001804fd8ba8b2e23e723bf9bad4cc6e1d4c8cb79b0',
}
def file_hash(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def verify_protocol(root):
    root=Path(root);p=root/'experiments/phase12a/labeled_campaign_preflight_v1'
    actual=dict(rule_set=frozen_hash(),campaign_protocol=verify_freeze(root),
        sensor_configuration=file_hash(p/'assets/campaign.zeek'),capture_protocol=file_hash(p/'capture_protocol.md'))
    if actual!=EXPECTED:raise ValueError('NOT_STARTED_PROTOCOL_INTEGRITY_FAILURE')
    trials=json.loads((p/'trial_manifest.json').read_text())['primary_trials']
    stored=json.loads((p/'randomized_trial_order.json').read_text())
    if stored['seed']!='phase12a-20260914-v1' or order(trials)!=stored['order']:
        raise ValueError('randomized order integrity failure')
    if len(trials)!=50 or {t['rule_id'] for t in trials}!={PREFIX+r for r in RULES}:
        raise ValueError('trial population integrity failure')
    return dict(required_hashes=actual,randomized_order_sha256=file_hash(p/'randomized_trial_order.json'),
        analysis_code_sha256=file_hash(root/'src/evidence_first_soc/campaign_preflight/protocol.py'),status='PASS')

def all_five_gates(gates):
    """Missing, unknown or source-ineligible rules can never satisfy the gate."""
    return set(gates)==set(RULES) and all(gates[r]=='PASS' for r in RULES)

def attribute(trial,observations):
    """Exact frozen metadata filter. Never inspect a predicate-bearing field to select evidence."""
    start=Decimal(str(trial['start_epoch']))-2
    end=Decimal(str(trial['end_epoch']))+12
    if end-12<start+2:raise ValueError('reversed trial window')
    found=[]
    for o in observations:
        if o.raw.scope.capture!=trial['capture_session_id'] or o.raw.family!=trial['family']:continue
        if o.timestamp_numeric is None:continue
        if not start<=Decimal(o.timestamp_numeric)<=end:continue
        endpoints={e.role:e for e in o.endpoints}
        orig=endpoints.get('originator');resp=endpoints.get('responder')
        if not orig or not resp:continue
        if orig.address!=trial['owned_source'] or resp.address!=trial['owned_destination']:continue
        if orig.port!=trial['client_source_port']:continue
        # Do not filter by destination-port predicate, DNS query, URI, SNI or rule output.
        found.append(o)
    return sorted(found,key=lambda o:o.source_record_id)

def trace_bindings(observations,authoritative_root):
    """Retrieve and validate actual raw bytes, not just locator existence."""
    return [dict(source_record_id=o.source_record_id,raw_sha256=hashlib.sha256(trace_raw(o,authoritative_root)).hexdigest(),
                 file_sha256=o.raw.file_sha256) for o in observations]

def concordance(trials):
    """Preserve every ID, including invalid originals and separate replacements."""
    ids=[t['TRIAL_ID'] for t in trials]
    if len(ids)!=len(set(ids)):raise ValueError('duplicate trial ID')
    rows=[dict(TRIAL_ID=t['TRIAL_ID'],**classify(t['truth'],t['evidence'])) for t in trials]
    evaluable=sum(r['evaluable'] for r in rows);concordant=sum(r['concordant'] for r in rows)
    return dict(trials=rows,concordant=concordant,evaluable=evaluable,
        fraction=concordant/evaluable if evaluable else None)
