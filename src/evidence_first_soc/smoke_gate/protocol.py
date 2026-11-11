"""Frozen smoke planning; no capture or traffic on import."""
import json
from pathlib import Path

from evidence_first_soc.capture_amendment.protocol import OLD, NEW, derive, digest, verify_v2
from evidence_first_soc.campaign_execution.audit import RULES, verify_protocol, all_five_gates
from evidence_first_soc.campaign_preflight.protocol import action_label

SUCCESSOR_CAMPAIGN = '5be04dd609bf6466a96329a5e35c3af9f25c0c606fd91ef48980ca63a9c8a9e2'
SUCCESSOR_CAPTURE = '55f3152c4f0544e74aa67e457281ceac9f86a5c48657ff8fc60b3a320eb4afbc'


def verify(root):
    result = verify_protocol(root)
    campaign = verify_v2(root)
    capture = digest(Path(root) / NEW / 'capture_protocol_v2.md')
    if (campaign, capture) != (SUCCESSOR_CAMPAIGN, SUCCESSOR_CAPTURE):
        raise ValueError('NOT_STARTED_PROTOCOL_INTEGRITY_FAILURE')
    return dict(result, successor_campaign_sha256=campaign, successor_capture_sha256=capture)


def permission_pass(*, opened, processing, clean, exit_status, packets):
    """Packet count is recorded, never used as a positive-traffic requirement."""
    return 'PASS' if opened and processing and clean and exit_status == 0 else 'FAIL'


def plan(root):
    conditions = json.loads((Path(root) / OLD / 'trial_conditions.json').read_text())
    indexed = {c['CONDITION_ID']: c for c in conditions}
    rows = []
    for rule in RULES:
        for label in ('POSITIVE', 'NEGATIVE'):
            c = indexed[rule + '-' + label]
            rows.append(dict(c, SMOKE_ACTION_ID='SMOKE-' + c['CONDITION_ID'],
                             RULE_ID=rule, client_source_port=43001 + len(rows)))
    return rows


def capture_argv(root):
    argv = derive(root)['successor_smoke_argv']
    return [str(Path(root) / a[5:]) if a.startswith('ROOT/') else
            '/usr/bin/' + a if a in ('timeout', 'sudo') else a for a in argv]


def client_argv(root, session, row):
    """Only the ten fixed smoke IDs/ports; no primary or replacement entry point."""
    if row not in plan(root):
        raise ValueError('not a frozen smoke action')
    port = str(row['client_source_port'])
    rule = row['RULE_ID']
    value = row['action']['principal_value']
    helper = ['python3', str(Path(root) / OLD / 'assets/lab_io.py'), '--phase12b-authorized']
    if rule == '601':
        return helper + ['tcp-client', '--port', str(value), '--source-port', port]
    if rule == '602':
        return helper + ['dns-client', '--port', '53535', '--source-port', port,
                         '--name', value, '--txid', '12001']
    curl = ['curl', '--noproxy', '*', '--retry', '0', '--connect-timeout', '3',
            '--max-time', '8', '--local-port', port]
    if rule == '603':
        return curl + ['--http1.1', '--request', 'POST', '--data-binary', 'phase12b harmless fixture',
                       '--output', '/dev/null', '--fail', 'http://127.0.0.1:18080/' + value.lstrip('/')]
    tls = ['--http1.1', '--tlsv1.2', '--tls-max', '1.2'] if rule == '604' else ['--http3-only']
    dest = '18443' if rule == '604' else '18444'
    return curl + tls + ['--resolve', value + ':' + dest + ':127.0.0.1', '--cacert',
                         str(Path(session) / 'server/cert.pem'), '--output', '/dev/null',
                         '--fail', 'https://' + value + ':' + dest + '/']


def require_custody(authoritative_failures, replay_mismatches, complete):
    if not complete or authoritative_failures != 0 or replay_mismatches != 0:
        raise ValueError('custody incomplete or mismatched; source analysis forbidden')


def source_gate(requirement, records, *, action_valid, sensor_ok, unambiguous, custody_valid):
    """Input records must already be attributed using the frozen audit.attribute contract.

    Predicate outcomes are deliberately not an input. Pending execution is not a failure.
    """
    if not custody_valid:
        raise ValueError('custody must pass before source evaluation')
    if not sensor_ok:
        return 'FAIL_SENSOR_ERROR'
    if not action_valid:
        return 'FAIL_ACTION_INVALID'
    if not unambiguous:
        return 'FAIL_ATTRIBUTION'
    if not records:
        return 'FAIL_SOURCE_ABSENT'
    if any(any(f not in r or r[f] is None for f in requirement['required_fields']) for r in records):
        return 'FAIL_REQUIRED_FIELD_ABSENT'
    return 'PASS'


def primary_decision(gates, *, executed, custody_valid):
    passed = executed and custody_valid and all_five_gates(gates)
    return dict(ALL_FIVE_SOURCE_GATES_PASS='YES' if passed else 'NO',
                SOURCE_VISIBILITY_SMOKE_GATE=('PASS' if passed else 'FAIL') if executed else 'NOT_EXECUTED',
                PRIMARY_CAMPAIGN_TRIALS_EXECUTED=0, primary_execution_authorized=False,
                next_direction=('AUTHORIZE_FROZEN_PHASE12E_PRIMARY_CAMPAIGN' if passed else
                                'REFREEZE_CAMPAIGN_AFTER_SOURCE_VISIBILITY_FAILURE') if executed else
                               'COMPLETE_MANUAL_PHASE12D_SMOKE_EXECUTION')
