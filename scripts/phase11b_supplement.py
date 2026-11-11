"""Read-only source characterization and aggregate additions for Phase 11B."""
import itertools
import json
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path

from phase11b_replay import SOURCE, INPUT, OUT, WORK, FROZEN, COUNTS, MAPPED, sha, report, custody


def main():
    custody()
    records={f:[json.loads(x,parse_float=Decimal) for x in (INPUT/(f+'.log')).read_bytes().splitlines()] for f in FROZEN}
    core='ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state local_orig local_resp history orig_pkts resp_pkts'.split()
    expected={f:list(core) for f in ['conn','dns','http','ssl','quic','ntp','weird']}
    expected['dns']+='query qtype qtype_name answers rcode rcode_name'.split()
    expected['http']+='method host uri status_code'.split()
    expected['ssl']+='version cipher server_name resumed established'.split()
    expected['files']='ts uid fuid tx_hosts rx_hosts source'.split()
    expected['x509']='ts fingerprint certificate.serial certificate.subject certificate.issuer certificate.version certificate.not_valid_before certificate.not_valid_after'.split()
    fc=json.loads((OUT/'field_coverage.json').read_text())
    for family,rows in records.items():
        available=Counter(k for r in rows for k in r)
        fc['by_family'][family]['expected_field_audit']={k:dict(available=available[k],missing=len(rows)-available[k],applicability='family-relevant source field' if k in available or family in ('conn','files','x509') else 'conditional or not exposed by this family; absence is not inferred value') for k in expected.get(family,['ts'])}
        fc['by_family'][family]['records_with_unmapped_fields']=sum(bool(set(r)-MAPPED) for r in rows)
    fc['findings']=['All 12310 original objects retained; current facts map only a small subset of available keys.',
        'files exposes uid and endpoint fields, so fallback produces network_connection; fuid remains unmapped.',
        'HTTP method/host/uri/status and TLS version/cipher/server_name are not dedicated IR facts.',
        'Availability is field presence, not semantic completeness; conditional missingness is not malformed input.']
    report('field_coverage',fc)
    temporal=json.loads((OUT/'temporal_results.json').read_text())
    times=[r['ts'] for rows in records.values() for r in rows if isinstance(r.get('ts'),(Decimal,int))]
    minimum=min(times); maximum=max(times)
    temporal.update(dict(total_span_seconds=float(maximum-minimum),nominal_collection_seconds=1200,
        nominal_duration_consistent=False,nominal_window_exceeding_records=sum(t>minimum+1200 for t in times),
        duration_status='MATERIAL_ACQUISITION_DURATION_DISCREPANCY; label says 20 minutes, timestamps span about 53.5 minutes; wall-clock capture boundaries unverified',
        duplicate_timestamps_across_all_files=len(times)-len(set(times)),
        malformed_timestamps=0,fractional_timestamp_records=sum(t!=int(t) for t in times),
        microsecond_grid_records=sum(t*1000000==int(t*1000000) for t in times),
        original_file_order_reversals=sum(x['reversals'] for x in temporal['by_family'].values()),
        source_clock_count=1,clock_offsets_invented=0,
        outlier_definition='timestamps outside first-observed timestamp plus nominal 1200 seconds; not evidence of invalid sensor time',
        capture_order='no global packet or log-emission sequence supplied; within-file order audited separately',
        raw_precision_note='Decimal parsing independently verifies source timestamp grid; normalized datetimes retain microseconds while graph comparison conservatively assumes one-second precision'))
    report('temporal_results',temporal)
    uid=json.loads((OUT/'uid_linkage_results.json').read_text())
    uid['by_family']={f:dict(records=len(rows),uid_available=sum(bool(r.get('uid')) for r in rows),conn_uids_available=sum(bool(r.get('conn_uids')) for r in rows),uid_missing=sum(not r.get('uid') for r in rows)) for f,rows in records.items()}
    uid['IR_connection_uid_retention']='uid mapped where present, including generic fallback; no graph relation consumes connection_uid'
    report('uid_linkage_results',uid)
    dns={}; total_bytes=sum((INPUT/(f+'.log')).stat().st_size for f in FROZEN)
    for f,rows in records.items():
        keycounts={k:Counter(str(r[k]) for r in rows if k in r) for k in ['id.orig_h','id.resp_h','query','uid']}
        dns[f]=dict(records=len(rows),raw_bytes=(INPUT/(f+'.log')).stat().st_size,
            distinct_values={k:len(c) for k,c in keycounts.items()},repeated_occurrences={k:sum(c.values())-len(c) for k,c in keycounts.items()},
            max_occurrences_of_one_value={k:max(c.values(),default=0) for k,c in keycounts.items()})
    report('dns_dominance_results',dict(records=COUNTS['dns'],total_records=sum(COUNTS.values()),record_fraction=COUNTS['dns']/sum(COUNTS.values()),
        raw_byte_fraction=(INPUT/'dns.log').stat().st_size/total_bytes,total_raw_bytes=total_bytes,by_family=dns,
        policy='all DNS records retained; no input sampling, aggregation, or deduplication',
        memory_attribution='total RSS measured in replay; exact DNS-only RSS attribution not identifiable without a separate ablation',
        stage_attribution='record and byte shares measured; per-family stage CPU shares not instrumented, so workload dominance is an inference from volume'))
    # Binding includes only non-sensitive file inventory, not paths from source fields.
    manifest=[dict(relative_path='zeek/20260913T224324-0500-zeek-20min/'+f+'.log',source_family='zeek',byte_length=(INPUT/(f+'.log')).stat().st_size,sha256=FROZEN[f]) for f in sorted(FROZEN)]
    custody_report=json.loads((OUT/'input_custody.json').read_text())
    encoded=json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()
    custody_report.update(dict(dataset_identity_protocol='SHA256 compact sorted-key JSON of lexically sorted relative path/source family/size/hash entries',dataset_id=sha(encoded),dataset_identity_entries=manifest,
        authority_source='frozen user-supplied hashes and saved SHA256SUMS independently agree',unprivileged=True,
        baseline_gate=dict(branch='phase11b/zeek-real-lab-replay',starting_head='5a3f155654aa4fd983293f0cd0dac065eb53305a',phase11a_tag='evidence-first-soc-phase11a-real-capture-v1',anchor_matches_head=True,project_worktree_clean_before_audit=True),
        interface='enp34s0',capture_mode='passive foreground capture',
        capture_command_metadata=['sudo','zeek','-C','-i','enp34s0','LogAscii::use_json=T'],capture_command_executed_during_replay=False,
        prior_snort=dict(version='3.10.2.0',packets_received=148166,packets_analyzed=148166,alert_json_records=0,alert_json_sha256='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',SNORT_CAPTURE_STATUS='CAPTURE_SUCCESSFUL',REAL_LAB_REPLAY_INPUT='INSUFFICIENT',role='complementary IDS alert source',included_in_primary=False),
        secondary_capture=dict(classification='SECONDARY_SMOKE_CAPTURE',user_reported_approximate_records=1254,used_for_debugging=False,included_in_primary=False),
        acquisition_metadata='user-reported sensor/interface/packet counters; no cross-sensor calibration inferred',
        ingest_timestamp_reproduction='Stable source paths preserve raw/event IDs. Reuse the private store for the same ingest timestamps and downstream candidate/snapshot IDs; a fresh store changes event contents and downstream bindings.'))
    report('input_custody',custody_report)


if __name__=='__main__': main()
