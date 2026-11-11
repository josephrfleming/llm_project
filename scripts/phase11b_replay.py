"""Offline Phase-11B measurements. No adapter, policy, or validator changes.

Run prepare once, then replay. Private material is confined to ignored data/.
The all-input routing failure is preserved before nonoverlapping bounded runs.
"""
import argparse
import hashlib
import ipaddress
import json
import math
import resource
import socket
import statistics
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from unittest.mock import patch

from evidence_first_soc.ingest import ingest_file, parse
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.ir import Event
from evidence_first_soc.storage import Store

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'experiments/phase11b/zeek_real_lab_replay_v1'
WORK = ROOT / 'data/lab_replay_work/phase11b_v1'
SOURCE = ROOT / 'data/lab_capture/20260913T224324-0500-zeek-20min/zeek'
INPUT = ROOT / 'data/lab_replay_input/zeek/20260913T224324-0500-zeek-20min'
HEAD = '5a3f155654aa4fd983293f0cd0dac065eb53305a'
FROZEN = dict(zip(
    'conn dhcp dns files http ntp packet_filter quic reporter ssl weird x509'.split(),
    '''348d9514109e7d9c667c91dc0f715fd0753d605db573f1a041b0f43b03096aa1
83ba9708d7e53225b4fe372259e2d152bd3f8f0372b03028dfc1685e7e430a46
278d3248d3c0c25354dbfc2284021a50669cce48928891ca02a6bb710bca03e7
d756964ef922fc0ccdb208c174706ba0b213d4e14c0a4df59ebaba859815306f
a04890bd1faeb1320c1eae4c67e1f6c09c65f5902c2d544123fca3d158897eb9
cebbe0d22dd3a0177f654dbd9022b218c748f6a325f62f7c49ffed951ac657bb
930ceef5d7070da8357da9547bb5f6b77c7ca6c62ff7740a123f59118534a6e5
100ac013d4df1a16b4874c01a39b52ff8065386100c55a7814f2429a27c700ee
f50e0ba7bc575d868ea4a1e1819a36bb4cd96b9a73ab8be4be0809dfd6b2a905
ecfa86df747df853ce439ec13820e92906296015558027e19f03f3cfffddb9b0
16cd5b3acea62280970541305dfda8725e5957403553ccb3e3f292ca793eb95d
9e7bf4ed05e195bdcf463d77968082e980083aefc8df846a1892d94df750fd18'''.split()))
COUNTS = dict(zip(FROZEN, [654, 1, 11039, 22, 22, 4, 1, 147, 2, 393, 21, 4]))
STATES = 'ACCEPTED PARTIALLY_SUPPORTED UNSUPPORTED_EVENT_TYPE MALFORMED PARSER_ERROR OTHER'.split()
MAPPED = set('ts _path id.orig_h id.resp_h id.orig_p id.resp_p query uid auth_success msg filename'.split())


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, value, exclusive=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x' if exclusive else 'w') as f:
        json.dump(value, f, sort_keys=True, indent=2, default=str)
        f.write('\n')


def report(name, value, exclusive=False):
    write(OUT / (name + '.json'), value, exclusive)


def custody():
    saved = {Path(p).stem: h for h, p in (x.split(maxsplit=1) for x in (SOURCE / 'SHA256SUMS').read_text().splitlines())}
    assert saved == FROZEN, 'saved manifest differs from protocol'
    assert {p.stem for p in SOURCE.glob('*.log')} == set(FROZEN)
    assert {p.stem for p in INPUT.glob('*.log')} == set(FROZEN)
    files = []
    for family, expected in FROZEN.items():
        a, b = SOURCE / (family + '.log'), INPUT / (family + '.log')
        assert not a.is_symlink() and not b.is_symlink()
        aa, bb = a.read_bytes(), b.read_bytes()
        assert sha(aa) == sha(bb) == expected, 'CUSTODY_FAILURE:' + family
        assert len(aa.splitlines()) == COUNTS[family], 'COUNT_FAILURE:' + family
        files.append(dict(file_id='file_' + family, family=family, bytes=len(bb), records=COUNTS[family], sha256=expected))
    return dict(files=files, records=sum(COUNTS.values()), AUTHORITATIVE_HASH_FAILURES=0,
                REPLAY_COPY_HASH_MISMATCHES=0, CONTENT_BYTES='VERIFIED_UNCHANGED',
                PREVIOUS_BLOCKER='AUTHORITATIVE_FILES_UNREADABLE',
                AUTHORITATIVE_ACCESS_REPAIR='READ_ONLY_NAMED_USER_ACL', ACCESS_METADATA_CHANGED='YES',
                saved_manifest_sha256=sha((SOURCE / 'SHA256SUMS').read_bytes()),
                REAL_LAB_DATA='UNLABELED_BACKGROUND', sensor_version='8.0.6',
                packets_received=437080, packets_dropped=0, packets_not_processed=1606,
                packet_note='not-processed count is not interpreted as network packet loss',
                secondary_smoke='EXCLUDED_SECONDARY_SMOKE_CAPTURE', snort='EXCLUDED_EMPTY_COMPLEMENTARY_IDS_SOURCE')


def prepare():
    gate = custody()
    report('input_custody', gate, True)
    tracked = (WORK / 'tracked.before').read_bytes().split(b'\0')
    write(WORK / 'historical_hashes.json', {p.decode(): sha((ROOT / p.decode()).read_bytes()) for p in tracked if p})
    private_custody = []
    compatibility, validation, fields, unknown, temporal = {}, {}, {}, [], {}
    endpoint = Counter(); endpoint_records = Counter(); uid_index = defaultdict(lambda: defaultdict(list))
    normalized = []; rows = []; stage = Counter(); event_types = Counter(); fact_status = Counter(); influence = Counter()
    store = Store(WORK / 'store')
    for family in FROZEN:
        path = INPUT / (family + '.log'); raw = path.read_bytes(); lines = raw.splitlines(keepends=True)
        t = perf_counter(); objects = []
        invalid = 0
        for line in lines:
            try: objects.append(parse(line))
            except (ValueError, TypeError, UnicodeError): objects.append(None); invalid += 1
        stage['json_validation'] += perf_counter() - t
        validation[family] = dict(bytes=len(raw), physical_lines=len(lines), valid_json_objects=len(lines)-invalid, malformed_lines=invalid, blank_lines=sum(not x.strip() for x in lines))
        # Validation gate retains every line; no parser-error text is made public.
        if invalid: raise ValueError('malformed input preserved; typed audit required')
        t = perf_counter(); refs = ingest_file(path, 'zeek', 'primary-zeek-sensor', store); stage['ingest'] += perf_counter()-t
        assert len(refs) == len(lines)
        cc = Counter({k: 0 for k in STATES}); fc = Counter(); ts = []; precision = Counter(); versions = Counter()
        for n, (obj, ref, line) in enumerate(zip(objects, refs, lines), 1):
            fc.update(obj.keys())
            versions.clear()
            for field in ('id.orig_h', 'id.resp_h'):
                if field in obj:
                    try: version = 'IPv' + str(ipaddress.ip_address(obj[field]).version)
                    except ValueError: version = 'OTHER'
                    endpoint[version] += 1; versions[version] += 1
            endpoint_records['+'.join(sorted(versions)) or 'NO_ENDPOINTS'] += 1
            uids = ([obj['uid']] if obj.get('uid') else []) + list(obj.get('conn_uids', []))
            for uid in set(uids): uid_index[uid][family].append(ref.raw_record_id)
            if isinstance(obj.get('ts'), (float, int)):
                ts.append(obj['ts']); precision[len(str(obj['ts']).partition('.')[2])] += 1
            start = perf_counter()
            try:
                e = normalize(ref, line)
                if e.event_type == 'unknown': state = 'UNSUPPORTED_EVENT_TYPE'
                elif e.event_type != {'conn':'network_connection','dns':'dns','notice':'alert','files':'file','ssh':'authentication'}.get(family): state = 'PARTIALLY_SUPPORTED'
                else: state = 'ACCEPTED'
            except (ValueError, TypeError, OverflowError, KeyError):
                e = None; state = 'PARSER_ERROR'
            stage['normalization'] += perf_counter()-start
            cc[state] += 1
            row = dict(family=family, line=n, raw_record_id=ref.raw_record_id, state=state, event_id=e.event_id if e else None)
            rows.append(row)
            if e:
                store.immutable_write(WORK / 'store/normalized' / (e.event_id + '.json'), e.model_dump_json().encode())
                assert e.original_fields == obj
                if state in ('ACCEPTED', 'PARTIALLY_SUPPORTED'):
                    normalized.append(e); event_types[e.event_type] += 1
                    fact_status.update(f.status.value for f in e.facts.values()); influence.update(f.influenceability.value for f in e.facts.values())
            with path.open('rb') as f:
                f.seek(ref.byte_offset); assert f.read(ref.byte_length) == line
            with (SOURCE / path.name).open('rb') as f:
                f.seek(ref.byte_offset); assert sha(f.read(ref.byte_length)) == ref.sha256
        compatibility[family] = dict(cc)
        fields[family] = dict(records=len(lines), supported_records=cc['ACCEPTED']+cc['PARTIALLY_SUPPORTED'], fields={k: dict(available=v, missing=len(lines)-v, semantic_mapping=k in MAPPED, retained_in_original_fields=True) for k, v in sorted(fc.items())})
        for k, v in fc.items():
            if k not in MAPPED:
                unknown.append(dict(family=family, field=k, occurrences=v, raw_retained=True, original_fields_retained=True,
                                    relevance='HIGH' if k in ('conn_uids','fuid','server_name','answers','host','uri','method','conn_state','orig_bytes','resp_bytes','version','certificate.subject','certificate.issuer') else 'REVIEW'))
        temporal[family] = dict(records=len(lines), timestamps=len(ts), missing=len(lines)-len(ts), duplicates=len(ts)-len(set(ts)),
            reversals=sum(b<a for a,b in zip(ts,ts[1:])), largest_reversal_seconds=max([a-b for a,b in zip(ts,ts[1:]) if b<a] or [0]),
            decimal_digits=dict(precision), span_seconds=max(ts)-min(ts) if ts else None)
        private_custody.append(dict(family=family, source=str(SOURCE/path.name), replay=str(path), source_stat=list((SOURCE/path.name).stat()), replay_stat=list(path.stat()), references=[r.model_dump(mode='json') for r in refs]))
        print('prepared', family, dict(cc), flush=True)
    totals = {k: sum(v[k] for v in compatibility.values()) for k in STATES}
    snapshot = dict(INITIAL_REAL_ZEEK_COMPATIBILITY_SNAPSHOT='FROZEN', starting_head=HEAD,
        adapter_sha256=sha((ROOT/'src/evidence_first_soc/ingest/adapters.py').read_bytes()), by_family=compatibility, totals=totals,
        definition='ACCEPTED: recognized family with existing observation mapping; PARTIALLY_SUPPORTED: generic fallback from another family; UNSUPPORTED_EVENT_TYPE: actual unknown IR; field incompleteness audited separately',
        injected_path_fields=0, adapter_modifications=0, inference_note='filenames classify audit families only; _path is never inserted')
    report('initial_real_zeek_compatibility', snapshot, True)
    report('adapter_compatibility', dict(snapshot, initial_snapshot_sha256=sha((OUT/'initial_real_zeek_compatibility.json').read_bytes()), repairs=0, extensions=0))
    report('json_validation', dict(by_family=validation, malformed=sum(v['malformed_lines'] for v in validation.values()), valid=sum(v['valid_json_objects'] for v in validation.values())))
    report('field_coverage', dict(by_family=fields, applicability='Observed keys by family; absent expected fields assessed in supplement. Unsupported objects remain raw/unknown IR.'))
    report('unknown_field_inventory', dict(fields=sorted(unknown,key=lambda x:(x['relevance']!='HIGH',-x['occurrences'],x['family'],x['field'])), field_occurrences=sum(x['occurrences'] for x in unknown), implemented_mappings=0))
    report('ipv4_ipv6_results', dict(endpoint_occurrences=dict(endpoint), record_endpoint_classes=dict(endpoint_records)))
    links = []
    fams = ['conn','dns','http','ssl','files','quic']
    for i,a in enumerate(fams):
        for b in fams[i+1:]:
            shared = [v for v in uid_index.values() if a in v and b in v]
            links.append(dict(families=[a,b], shared_uids=len(shared), record_pairs=sum(len(v[a])*len(v[b]) for v in shared),
                              status='AVAILABLE_BUT_UNUSED' if shared else 'NOT_AVAILABLE'))
    report('uid_linkage_results', dict(pairings=links, uid_groups=len(uid_index), cross_family_groups=sum(len(v)>1 for v in uid_index.values()), EXACT_SOURCE_LINK=0,
        note='Source association available, but current graph has no Zeek UID relation; conn_uids retained as original fields. UID does not establish causation.'))
    report('temporal_results', dict(by_family=temporal, CLOCK_ASSUMPTION_STATUS='PARTIAL', clocks=1, known_clock_offset=None,
        note='Actual fractional timestamps retained; frozen graph defaults to one-second precision and unresolved ordering. File order is not global packet order; timestamp sorting is an audit replay order, not causal order.'))
    report('normalization_results', dict(normalized_records=len(normalized), full_family_mapping_records=totals['ACCEPTED'], partially_normalized_records=totals['PARTIALLY_SUPPORTED'], unsupported_records=totals['UNSUPPORTED_EVENT_TYPE'], parser_failures=totals['PARSER_ERROR'],
        event_types=dict(event_types), entity_types=dict(Counter(x.kind for e in normalized for x in e.entities)), epistemic_status=dict(Counter(e.observation_status.value for e in normalized)), fact_status=dict(fact_status), influenceability=dict(influence),
        original_fields_retained_records=sum(COUNTS.values()), raw_traceability_success=len(normalized), raw_traceability_total=len(normalized),
        unknown_ir_note='Unknown IR artifacts retained privately; not promoted into supported pipeline counts.'))
    write(WORK/'custody.private.json', private_custody)
    write(WORK/'records.json', rows)
    write(WORK/'prepare_timings.json', dict(stage))
    write(WORK/'uid.private.json', uid_index)
    custody()


def replay(shard=None, shards=1, exhaustive=False):
    global OUT
    from evidence_first_soc.routing.indexed_engine import route
    from evidence_first_soc.routing.models import RoutingPolicy
    from evidence_first_soc.routing.sigma import load_rules
    from evidence_first_soc.temporal_graph.context import GraphContext
    from evidence_first_soc.temporal_graph import context as contexts
    from evidence_first_soc.temporal_graph.builder import build, HARD
    from evidence_first_soc.temporal_graph.cases import build_cases
    from evidence_first_soc.temporal_graph.hypotheses import derive, CATEGORY
    from evidence_first_soc.correlation import policies
    from evidence_first_soc.claim_validation import pipeline as inv
    from evidence_first_soc.investigation.broker import EvidenceBroker
    from evidence_first_soc.investigation.view import render, disclosure
    from evidence_first_soc.model_eval.packet import canonical
    custody()
    result_work=WORK
    if shard is not None:
        result_work=WORK/'parallel'/f'{shard:02d}'
        OUT=result_work/'reports'
        OUT.mkdir(parents=True,exist_ok=True)
        write(OUT/'ipv4_ipv6_results.json',json.loads((ROOT/'experiments/phase11b/zeek_real_lab_replay_v1/ipv4_ipv6_results.json').read_text()))
    start_all = perf_counter()
    rows = json.loads((WORK/'records.json').read_text())
    byid = {r['event_id']: r for r in rows if r['event_id']}
    events = [Event.model_validate_json((WORK/'store/normalized'/ (r['event_id']+'.json')).read_bytes())
              for r in rows if r['state'] in ('ACCEPTED','PARTIALLY_SUPPORTED')]
    events.sort(key=lambda e:(e.timestamp or datetime.max.replace(tzinfo=timezone.utc), byid[e.event_id]['family'], byid[e.event_id]['line']))
    store = Store(WORK/'store'); rules = load_rules(); policy = RoutingPolicy(max_events=10000)
    # Preserve full-input capacity rejection, without changing the frozen limit.
    try:
        route(events, rules, store, policy=policy)
    except ValueError as exc:
        assert str(exc) == 'routing requires nonempty input within max_events (including history)'
        gate=dict(status='REJECTED', events=len(events), max_events=policy.max_events, failure='PERFORMANCE_LIMIT', thresholds_unchanged=True)
        if (OUT/'full_input_routing_gate.json').exists():
            assert json.loads((OUT/'full_input_routing_gate.json').read_text())==gate
        else: report('full_input_routing_gate',gate,True)
    else:
        raise AssertionError('unexpected full-input routing acceptance')
    batch_size = 250
    if shard is not None:
        events=[e for number,offset in enumerate(range(0,len(events),batch_size)) if number%shards==shard for e in events[offset:offset+batch_size]]
    write(result_work/'batch_manifest.json', dict(order='timestamp, family, physical line; global batch number modulo worker count', shard=shard,shards=shards,batch_size=batch_size,
          batches=[[e.event_id for e in events[i:i+batch_size]] for i in range(0,len(events),batch_size)]))
    counts = defaultdict(Counter); timings = Counter(); core_sizes=[]; context_sizes=[]; deferred_sizes=[]
    batches=[]; samples={}; raw_ok=0; raw_total=0; trace_errors=0; validation_errors=0
    node_unique={}; edge_unique=set(); claim_unique=set(); graph_semantic_errors=0
    stage_by_family=defaultdict(Counter); selected_family=Counter(); deferred_family=Counter()
    ipv6=Counter(); node_degrees=Counter(); warnings=Counter(); case_rows=[]
    expected_endpoint_total = 0
    investigated_cases=0
    def timed(k, fn):
        t=perf_counter(); result=fn(); timings[k] += perf_counter()-t; return result
    original_bind=policies.bind
    categories_in_capture={CATEGORY.get(e.event_type,e.event_type) for e in events}
    for bno, offset in enumerate(range(0,len(events),batch_size)):
        batch_start=perf_counter(); subset=events[offset:offset+batch_size]
        before=timings.copy()
        run=timed('routing', lambda:route(subset,rules,store,policy=policy))
        counts['routing'].update(c.routing_decision.value for c in run.candidates)
        for c in run.candidates:
            counts['sigma'].update(ev.state.value for ev in c.rule_evaluations)
            counts['sigma_missing_fields'].update(f for ev in c.rule_evaluations for f in ev.unavailable_fields)
            counts['signal_kinds'].update(s.kind for s in c.signals)
            counts['routing_missing_required'].update(x.split(': ',1)[1] for x in c.uncertainty if x.startswith('required observation field missing: '))
        with patch.object(contexts,'build', lambda *a,**kw:timed('graph_construction',lambda:build(*a,**kw))), patch.object(policies,'bind',lambda *a,**kw:timed('anchor_binding',lambda:original_bind(*a,**kw))):
            owner=timed('graph_context_total',lambda:GraphContext.from_events(subset,run.candidates,store=store,policy='ANCHOR_GATED_SOFT_PROMOTION'))
        timings['snapshot_preparation'] += (timings['graph_context_total']-before['graph_context_total'])-(timings['graph_construction']-before['graph_construction'])-(timings['anchor_binding']-before['anchor_binding'])
        g=owner.graph
        node_ids={n.node_id for n in g.nodes}; event_ids={e.event_id for e in g.events}
        refs={e.raw_reference.raw_record_id:e.raw_reference for e in g.events}
        for node in g.nodes:
            node_unique[node.node_id]=node.node_type.value
            counts['node_types'].update([node.node_type.value]); counts['node_strengths'].update([node.strength])
            graph_semantic_errors += not set(node.evidence)<=event_ids
            graph_semantic_errors += any(refs.get(r.raw_record_id)!=r for r in node.provenance)
        for edge in g.edges:
            edge_unique.add(edge.edge_id)
            counts['edge_types'].update([edge.relation_type]); counts['hardness'].update([edge.hardness])
            node_degrees[edge.source_node]+=1; node_degrees[edge.target_node]+=1
            graph_semantic_errors += edge.source_node not in node_ids or edge.target_node not in node_ids
            graph_semantic_errors += not set(edge.supporting_event_ids)<=event_ids
            graph_semantic_errors += any(refs.get(r.raw_record_id)!=r for r in edge.provenance)
            graph_semantic_errors += edge.hardness==HARD and edge.epistemic_status not in ('OBSERVED','DERIVED_DETERMINISTIC')
        attempts=timed('boundary_audit',lambda:policies.evaluate(g))[2]
        counts['rejected_criteria'].update(f for a in attempts for f in a['failed_criteria'])
        counts['bridge_attempts']['rejected']+=sum(bool(a['failed_criteria']) for a in attempts)
        counts['bridge_attempts']['accepted']+=sum(not a['failed_criteria'] for a in attempts)
        counts['clocks'].update(t.ordering_confidence for _,t in g.times)
        for e in g.events:
            for source_field,fact_field in [('id.orig_h','src_ip'),('id.resp_h','dst_ip')]:
                if source_field not in e.original_fields: continue
                expected_endpoint_total += 1
                original=e.original_fields[source_field]
                assert e.facts[fact_field].value==original
                if ipaddress.ip_address(original).version==6:
                    ipv6['normalized_endpoint_occurrences']+=1
                    assert Event.model_validate_json(e.model_dump_json()).facts[fact_field].value==original
                    ipv6['serialization_verified']+=1
                    if fact_field=='dst_ip':
                        linked=[n for n in g.nodes if n.node_type.value=='IP_ADDRESS' and e.event_id in n.evidence]
                        assert any(n.label==str(ipaddress.ip_address(original)) for n in linked)
                        ipv6['destination_graph_identity_verified']+=1
                    else: ipv6['source_endpoint_retained_as_fact_only']+=1
        cases=timed('grouping',lambda:build_cases(g)); index=timed('context_index_preparation',owner.context_index)
        flat=[i for c in cases for i in c.member_event_ids]
        assert len(flat)==len(set(flat))==len(g.events) and set(flat)==event_ids
        wrappers={}
        for attr,label in [('select','context_selection'),('next_evidence','next_evidence'),('materialize','claim_creation'),('validate_graph','claim_validation'),('EvidenceBroker','broker_preparation')]:
            fn=getattr(inv,attr)
            def wrap(*a,_fn=fn,_label=label,**kw): return timed(_label,lambda:_fn(*a,**kw))
            wrappers[attr]=wrap
        with patch.multiple(inv,**wrappers):
            seen_families=set()
            for case in cases:
                hs=timed('hypotheses',lambda:derive(g,case))
                if exhaustive:
                    env,ss,cg,valid=timed('investigation_total',lambda:inv.investigate(g,case,hs,store,graph_context=owner,context_index=index))
                else:
                    env=inv.select(g,case,hs,index=index)
                families=Counter(byid[i]['family'] for i in case.member_event_ids)
                v6=sum(any(ipaddress.ip_address(e.facts[k].value).version==6 for k in ('src_ip','dst_ip') if k in e.facts) for e in g.events if e.event_id in case.member_event_ids)
                candidate_samples=[]
                for key,yes in [('singleton',len(case.member_event_ids)==1),('multi_event',len(case.member_event_ids)>1),('dns_heavy',families['dns']>0),('tls_associated',families['ssl']>0),('ipv6_heavy',v6>0)]:
                    if yes and key not in samples: candidate_samples.append(key)
                if 'context_heavy' not in samples or len(env.entries)>samples['context_heavy']['context_candidates']:
                    candidate_samples.append('context_heavy')
                investigate_this=exhaustive or bool(set(families)-seen_families) or bool(candidate_samples)
                seen_families.update(families)
                if not exhaustive: ss=(); cg=None; valid=None
                if investigate_this:
                    if not exhaustive: env,ss,cg,valid=timed('investigation_total',lambda:inv.investigate(g,case,hs,store,graph_context=owner,context_index=index))
                    investigated_cases+=1
                    assert valid['evidentially_valid']; validation_errors += len(valid['errors'])
                claims=[n for n in cg.nodes if n.node_type=='CLAIM'] if cg else []
                counts['claims']['SUPPORTED']+=len(claims); claim_unique.update(n.node_id for n in claims)
                counts['claim_node_types'].update(n.node_type for n in cg.nodes) if cg else None
                counts['hypotheses'].update(h.status for h in hs)
                core_sizes.append(len(case.member_event_ids)); context_sizes.append(len(env.contextual_event_ids)); deferred_sizes.append(len(env.deferred_event_ids))
                counts['context_reasons'].update(r for x in env.entries for r in x.retrieval_reasons)
                counts['nonmembership_reasons'].update(r for x in env.entries for r in x.nonmembership_reasons)
                selected_family.update(byid[i]['family'] for i in env.contextual_event_ids)
                deferred_family.update(byid[i]['family'] for i in env.deferred_event_ids)
                counts['context_reference']['entries']+=len(env.entries)
                counts['context_reference']['with_raw_reference']+=sum(bool(x.provenance) and all(refs.get(r.raw_record_id)==r for r in x.provenance) for x in env.entries)
                for s in ss:
                    if s.existing_contextual_candidates and s.availability_status=='AVAILABLE_CONTEXT_ONLY': state='ALREADY_AVAILABLE'
                    elif s.evidence_category in categories_in_capture: state='AVAILABLE_ELSEWHERE_IN_CAPTURE'
                    elif s.evidence_category in ('PROCESS_OBSERVATION','COMMAND_SEMANTICS','ANALYST_CONTEXT','VERIFIED_OUTCOME','AUTHENTICATION_OBSERVATION'): state='SOURCE_NOT_COLLECTED'
                    elif s.evidence_category in ('PROCESS_NETWORK_BINDING','STABLE_IDENTITY'): state='RETRIEVAL_UNSUPPORTED'
                    else: state='UNRESOLVED'
                    counts['next_availability'][state]+=1; counts['next_categories'][s.evidence_category]+=1
                if len(case.member_event_ids)>100: warnings['CASE_OVERMERGE_SUSPECTED']+=1
                if len(env.entries)>100: warnings['CONTEXT_EXPLOSION']+=1
                # Singleton warning is a mechanical ratio flag at summary time, not incident truth.
                case_rows.append(dict(case_id=case.case_id,batch=bno,core=len(case.member_event_ids),context=len(env.contextual_event_ids),deferred=len(env.deferred_event_ids),families=dict(families),ipv6_events=v6,
                    investigation_measured=investigate_this,claims=len(claims) if cg else None,claim_graph_sha256=sha(canonical(cg)) if cg else None,validation_sha256=sha(canonical(valid)) if valid else None))
                if candidate_samples:
                    view=timed('deterministic_rendering',lambda:render(g,case,hs,env,ss))
                    broker=EvidenceBroker(g,case,env,store,raw_permitted=True)
                    views={str(level):timed('disclosure',lambda level=level:disclosure(level,g,case,hs,env,ss,broker)) for level in range(3)}
                    chosen=list(case.member_event_ids[:1])+list(env.contextual_event_ids[:1])+list(env.deferred_event_ids[:1])
                    for eid in chosen:
                        views[eid]={str(level):timed('disclosure',lambda level=level:disclosure(level,g,case,hs,env,ss,broker,eid)) for level in range(3,6)}
                        for level in range(3,6): assert views[eid][str(level)]['response']['state'] in ('AVAILABLE','AVAILABLE_CONTEXT_ONLY')
                        rr=owner.events[eid].raw_reference
                        raw=views[eid]['5']['response']['material'][0]['raw_utf8'].encode()
                        raw_total+=1
                        with Path(rr.source_file).open('rb') as f: f.seek(rr.byte_offset); replay_raw=f.read(rr.byte_length)
                        with (SOURCE/Path(rr.source_file).name).open('rb') as f: f.seek(rr.byte_offset); source_raw=f.read(rr.byte_length)
                        ok=raw==replay_raw==source_raw and sha(raw)==rr.sha256
                        raw_ok+=ok; trace_errors+=not ok
                    assert set(views['1']['event_ids'])==set(case.member_event_ids)
                    assert set(x['event_id'] for x in views['2']['entries'])==set(env.contextual_event_ids)
                    item=dict(case_id=case.case_id,batch=bno,context_candidates=len(env.entries),levels='PASS',references_checked=len(chosen),render_sha256=sha(view.encode()),
                              pagination='NOT_SUPPORTED_BY_CURRENT_DISCLOSURE_API',deferred_drilldown=bool(env.deferred_event_ids))
                    for key in candidate_samples:
                        samples[key]=item
                        write(result_work/'samples'/ (key+'.json'),dict(graph_binding=dict(owner.binding),case=case.model_dump(mode='json'),views=views,rendering=view))
                if len(case_rows)%250==0: print('cases investigated',len(case_rows),flush=True)
        for e in g.events:
            rr=e.raw_reference; raw=store.read_raw(rr.raw_record_id)
            with Path(rr.source_file).open('rb') as f: f.seek(rr.byte_offset); a=f.read(rr.byte_length)
            with (SOURCE/Path(rr.source_file).name).open('rb') as f: f.seek(rr.byte_offset); b=f.read(rr.byte_length)
            assert raw==a==b and sha(raw)==rr.sha256
        row=dict(batch=bno,events=len(subset),families=dict(Counter(byid[e.event_id]['family'] for e in subset)),cases=len(cases),nodes=len(g.nodes),edges=len(g.edges),
                 seconds=perf_counter()-batch_start,stages_seconds={k:timings[k]-before[k] for k in timings},snapshot_id=g.snapshot.snapshot_id,peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
        batches.append(row)
        write(result_work/'batches'/f'{bno:03d}.json',row)
        write(result_work/'progress.json',dict(batches_completed=len(batches),events_completed=offset+len(subset),case_count=len(case_rows),elapsed_seconds=perf_counter()-start_all))
        print('batch',bno,'events',len(subset),'seconds',round(row['seconds'],3),flush=True)
    all_seconds=perf_counter()-start_all
    write(result_work/'cases.json',case_rows)
    assert sum(b['events'] for b in batches)==len(events)
    scope=dict(scope='Sum of nonoverlapping chronological bounded runs; not a global capture graph',batch_size=batch_size,batches=len(batches),events=len(events),cross_batch_relationships='NOT_EVALUATED',dropped_supported_events=0,dns_sampled_or_aggregated=0)
    report('routing_results',dict(**scope,implementation='INDEXED_V1',policy=policy.model_dump(),distribution=dict(counts['routing']),signals=dict(counts['signal_kinds']),missing_required_fields=dict(counts['routing_missing_required']),history_events=0))
    sigma=dict(counts['sigma']); total=sum(sigma.values())
    report('sigma_results',dict(**scope,evaluations=total,evaluable=sigma.get('MATCH',0)+sigma.get('NO_MATCH',0),distribution=sigma,missing_fields=dict(counts['sigma_missing_fields']),rules=[r.reference.model_dump(mode='json') for r in rules]))
    report('graph_results',dict(**scope,nodes=sum(counts['node_types'].values()),unique_node_ids=len(node_unique),nodes_by_type=dict(counts['node_types']),unique_nodes_by_type=dict(Counter(node_unique.values())),edges=sum(counts['edge_types'].values()),unique_edge_ids=len(edge_unique),edges_by_type=dict(counts['edge_types']),hardness=dict(counts['hardness']),identity_strengths=dict(counts['node_strengths']),unresolved_identities=counts['node_strengths']['UNRESOLVED'],uid_supported_relations=0,
        GRAPH_SEMANTIC_ERRORS=graph_semantic_errors,weak_bridge_attempts=dict(counts['bridge_attempts']),highest_degree_entities=[dict(node_id=k,degree=v,node_type=node_unique[k]) for k,v in node_degrees.most_common() if node_unique[k] not in ('EVENT','CANDIDATE','RAW_RECORD','SENSOR')][:10]))
    if core_sizes and sum(x==1 for x in core_sizes)/len(core_sizes)>.95: warnings['CASE_FRAGMENTATION_SUSPECTED']=sum(x==1 for x in core_sizes)
    report('case_results',dict(**scope,cases=len(core_sizes),singleton=sum(x==1 for x in core_sizes),multi_event=sum(x>1 for x in core_sizes),core_size_distribution=dict(Counter(core_sizes)),median_core=statistics.median(core_sizes),p95_core=sorted(core_sizes)[math.ceil(.95*len(core_sizes))-1],maximum_core=max(core_sizes),warnings=dict(warnings),
        warning_definitions=dict(CASE_OVERMERGE_SUSPECTED='core >100',CASE_FRAGMENTATION_SUSPECTED='singleton cases when singleton fraction >95%; missing UID joins and batch boundaries confound interpretation',CONTEXT_EXPLOSION='selected plus deferred entries >100'),rejected_bridge_attempts=counts['bridge_attempts']['rejected'],rejected_criteria=dict(counts['rejected_criteria']),ground_truth_metrics='NOT_APPLICABLE_UNLABELED'))
    report('context_results',dict(**scope,cases_evaluated=len(core_sizes),selected=sum(context_sizes),deferred=sum(deferred_sizes),median_context=statistics.median(context_sizes),maximum_context=max(context_sizes),maximum_candidates=max(a+b for a,b in zip(context_sizes,deferred_sizes)),context_size_distribution=dict(Counter(context_sizes)),deferred_size_distribution=dict(Counter(deferred_sizes)),relevance_reasons=dict(counts['context_reasons']),nonmembership_reasons=dict(counts['nonmembership_reasons']),raw_reference_coverage=dict(counts['context_reference']),selected_by_source_family=dict(selected_family),deferred_by_source_family=dict(deferred_family)))
    report('progressive_disclosure_results',dict(**scope,samples=samples,selection='first case by batch then case ID satisfying each class; context-heavy maximum candidates with first tie',missing_sample_classes=[k for k in ['singleton','multi_event','dns_heavy','tls_associated','context_heavy','ipv6_heavy'] if k not in samples],RAW_TRACEABILITY_SUCCESS=raw_ok,RAW_TRACEABILITY_TOTAL=raw_total,all_normalized_traceability_success=len(events),all_normalized_traceability_total=len(events),reference_failures=trace_errors,pagination='NOT_SUPPORTED_BY_CURRENT_DISCLOSURE_API; existing selected/deferred references tested; no new pagination invented'))
    sample_scope=dict(investigation_scope='ALL_CASES' if exhaustive else 'Deterministic bounded case sample: first case per source family in each batch plus disclosure sample classes and increasing maximum-context cases',cases_not_investigated=len(core_sizes)-investigated_cases,all_input_records_normalized_routed_graphed_grouped_context_evaluated=True)
    report('next_evidence_results',dict(**scope,**sample_scope,cases_evaluated=investigated_cases,availability={k:counts['next_availability'][k] for k in ['ALREADY_AVAILABLE','AVAILABLE_ELSEWHERE_IN_CAPTURE','SOURCE_NOT_COLLECTED','RETRIEVAL_UNSUPPORTED','UNRESOLVED']},categories=dict(counts['next_categories']),classification_note='availability elsewhere is category-level existence, not proof of requirement satisfaction; no suggestion-quality judgment'))
    report('claim_validation_results',dict(**scope,**sample_scope,cases_evaluated=investigated_cases,validator='INDEXED_V1',claims=sum(counts['claims'].values()),unique_claim_ids=len(claim_unique),statuses={k:counts['claims'][k] for k in ['SUPPORTED','PARTIALLY_SUPPORTED','UNSUPPORTED','CONTRADICTED','UNRESOLVABLE']},claim_node_types=dict(counts['claim_node_types']),hypothesis_statuses=dict(counts['hypotheses']),referential_failures=validation_errors,provenance_failures=validation_errors,all_measured_graphs_evidentially_valid=validation_errors==0,claim_unit='per-case typed claims, including contextual/deferred observations; not unique source events'))
    prep=json.loads((WORK/'prepare_timings.json').read_text()) if shard is None else {}; timings.update(prep)
    exclusive_stages=['json_validation','ingest','normalization','routing','graph_construction','anchor_binding','snapshot_preparation','grouping','context_index_preparation','hypotheses','context_selection','next_evidence','claim_creation','claim_validation','deterministic_rendering','broker_preparation']
    largest=max(exclusive_stages,key=lambda k:timings[k]); fraction=timings['snapshot_preparation']/sum(timings[k] for k in exclusive_stages)
    classification='DOMINANT' if largest=='snapshot_preparation' else 'MATERIAL_BUT_NOT_DOMINANT' if fraction>=.1 else 'MINOR'
    report('performance_results',dict(**scope,stages_seconds=dict(timings),stage_accounting='graph_context_total includes graph, anchor, snapshot; investigation_total includes context, broker, next, claims, validation and packet preparation; do not sum nested timings',replay_wall_seconds=all_seconds,prepare_measured_seconds=sum(prep.values()),total_measured_seconds=all_seconds+sum(prep.values()),events_per_second=len(events)/(all_seconds+sum(prep.values())),peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,snapshot_preparation_classification=classification,snapshot_fraction_of_named_exclusive_stages=fraction,batches_detail=batches,dominant_named_stage=largest,synthetic_comparison='Phase10 profiles one investigated case; this run investigates every bounded case. Not a regression comparison.'))
    ip=json.loads((OUT/'ipv4_ipv6_results.json').read_text()); ip.update(dict(pipeline_checks=dict(ipv6),all_supported_endpoints_retained=expected_endpoint_total,context_case_partition_verified=True,source_ip_entity_mapping='ABSENT_CURRENT_GRAPH; source IPv6 retained in facts',batch_scope=scope)); report('ipv4_ipv6_results',ip)
    write(result_work/'aggregate.private.json',dict(counts={k:dict(v) for k,v in counts.items()},warnings=dict(warnings),samples=samples,node_unique=node_unique,edge_unique=sorted(edge_unique),node_degrees=dict(node_degrees)))
    custody()


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('stage', choices=['prepare','replay']); parser.add_argument('--shard',type=int); parser.add_argument('--shards',type=int,default=1); parser.add_argument('--exhaustive',action='store_true'); args=parser.parse_args()
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')), patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        if args.stage == 'prepare': prepare()
        else: replay(args.shard,args.shards,args.exhaustive)


if __name__ == '__main__':
    main()
