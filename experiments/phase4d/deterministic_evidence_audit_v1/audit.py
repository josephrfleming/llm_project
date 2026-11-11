import json,sys,socket,subprocess,hashlib,collections
from pathlib import Path
from datetime import datetime,timezone
from tempfile import TemporaryDirectory
from unittest.mock import patch
sys.path.insert(0,str(Path.cwd()/'src'))
from evidence_first_soc.ingest import ingest_file
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.temporal_graph.cases import build_cases,explain
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.temporal_graph.time import compare
from evidence_first_soc.model_eval.packet import packet,baseline,canonical
out={}
ROOT=Path.cwd()
OUT=ROOT/'experiments/phase4d/deterministic_evidence_audit_v1'
START='6044b1e1732dfe78ce2e309b6f3e46f233321392'
def git(*args): return subprocess.check_output(['git',*args],text=True).strip()
def sha(path): return hashlib.sha256(Path(path).read_bytes()).hexdigest()
def write(name,obj):
 path=OUT/name
 path.parent.mkdir(parents=True,exist_ok=True)
 path.write_text(json.dumps(obj,indent=2,sort_keys=True,default=str)+'\n' if not isinstance(obj,str) else obj.rstrip()+'\n')
assert git('branch','--show-current')=='phase4d/deterministic-evidence-audit'
assert git('rev-parse','evidence-first-soc-phase4c-local-model-review-v1^{commit}')==START
historical={t:dict(object=git('rev-parse',t),commit=git('rev-parse',t+'^{commit}')) for t in git('tag','--list').splitlines()}
phase4c_integrity=json.loads(Path('experiments/phase4c/local_model_review_v1/integrity_manifest.json').read_text())
for ref in phase4c_integrity['historical_tag_refs_before_and_verified_after']:
 object_id,tag_ref=ref.split()
 assert historical[tag_ref.removeprefix('refs/tags/')]['object']==object_id
tracked=git('ls-tree','-r','--name-only',START).splitlines()
frozen={p:sha(p) for p in tracked}
for p in tracked:
 assert Path(p).read_bytes()==subprocess.check_output(['git','show',START+':'+p]),p
with patch.object(socket.socket,'connect',side_effect=RuntimeError('network forbidden')):
 for name in ('clear_sequence','missing_link','competing','request_only','weakening','clock_ambiguity'):
  key='evaluation_capability_'+name
  with TemporaryDirectory(prefix='phase4d-') as tmp:
   s=Store(tmp)
   with patch('evidence_first_soc.ingest.now',return_value=datetime(2026,9,7,tzinfo=timezone.utc)):
    refs=ingest_file('tests/fixtures/phase4/'+key+'.jsonl','sysmon','lab',s)
   g=build([normalize(r,s.read_raw(r.raw_record_id)) for r in refs],store=s)
   cases=sorted(build_cases(g),key=lambda c:(-len(c.member_event_ids),c.case_id)); c=cases[0]; hs=derive(g,c); p=packet(g,c,hs,s)
   base=Path('experiments/phase4b/authorization_preflight_v1/cases')/key
   assert canonical(p)==(base/'packet.json').read_bytes()
   assert canonical(baseline(p))==(base/'baseline.json').read_bytes()
   times=dict(g.times)
   out[name]=dict(graph=g.model_dump(mode='json'),cases=[x.model_dump(mode='json') for x in cases],hypotheses=[h.model_dump(mode='json') for h in hs],explanation=explain(g,c),packet=p.model_dump(mode='json'),baseline=baseline(p),pair_order=[dict(events=[a.event_id,b.event_id],result=compare(times[a.event_id],times[b.event_id])) for i,a in enumerate(g.events) for b in g.events[i+1:]])
   print(name,'members',len(c.member_event_ids),'/',len(g.events),'edges',len(g.edges),'internal',len(c.internal_edge_ids),'external',len(c.external_candidate_edges),'hypotheses',len(hs))
   for e in g.events: print(' ',e.event_id,e.event_type,'IN' if e.event_id in c.member_event_ids else 'OUT')
   for e in g.edges:
    if len(e.supporting_event_ids)>1:print(' ',e.relation_type,e.weight,e.edge_id)
ledger=[]; matrix=[]; summaries={}; checks={}
PRESENT='AVAILABLE_AND_PRESENTED'; OMIT='AVAILABLE_BUT_NOT_IN_CASE'; HIDDEN='AVAILABLE_BUT_NOT_PRESENTED'
LOSS='PRESENT_BUT_LOSSILY_REPRESENTED'; ABSENT='NOT_AVAILABLE_IN_SOURCE'; UNRES='SEMANTICALLY_UNRESOLVED'
for name,d in out.items():
 key='evaluation_capability_'+name
 g=d['graph']; c=d['cases'][0]; p=d['packet']; hs=d['hypotheses']
 members=set(c['member_event_ids']); events=g['events']; allids=[e['event_id'] for e in events]
 source='tests/fixtures/phase4/'+key+'.jsonl'; base='experiments/phase4b/authorization_preflight_v1/cases/'+key
 report='evidence_lineage/'+key+'.json'
 inventory=[]; rows=[]
 def req(category,fact,state,ids=(),edges=(),reason='',limitation=None,path=None):
  rid=key+':R'+str(len(rows)+1).zfill(3)
  refs=[dict(file=source,locator='complete frozen fixture; absence claims are limited to these records'),dict(file='src/evidence_first_soc/model_eval/contracts.py',locator='TaskSpec'),dict(file='experiments/phase4d/deterministic_evidence_audit_v1/'+report,locator=path or '/graph')]
  item=dict(requirement_id=rid,case_key=key,category=category,required_fact=fact,basis='Frozen task, source inventory, and existing graph/hypothesis semantics; never model responses',event_ids=sorted(ids),edge_ids=sorted(edges),sources=refs)
  ledger.append(item)
  status={PRESENT:'SATISFIED',HIDDEN:'UNSATISFIED',OMIT:'UNSATISFIED',LOSS:'PARTIALLY_SATISFIED',ABSENT:'NOT_POSSIBLE_FROM_AVAILABLE_EVIDENCE',UNRES:'NOT_POSSIBLE_FROM_AVAILABLE_EVIDENCE'}[state]
  row={**item,'availability':state,'baseline_sufficiency':status,'explanation':reason,'primary_limitation':limitation or {PRESENT:'NONE',HIDDEN:'PRESENTATION',OMIT:'EVIDENCE_SELECTION',LOSS:'PRESENTATION',ABSENT:'SOURCE_DATA',UNRES:'SOURCE_DATA'}[state]}
  matrix.append(row); rows.append(row)
 for e in sorted(events,key=lambda e:e['raw_reference']['byte_offset']):
  eid=e['event_id']; raw=e['original_fields']; inside=eid in members
  inventory.append(dict(source_line=len(inventory)+1,source_event_id=e['raw_reference']['source_event_identity'],source_event_id_note='No unique native source-event ID is supplied; EventID is a type code, not an instance ID.',normalized_event_id=eid,raw_record_id=e['raw_reference']['raw_record_id'],sensor=e['sensor'],source=e['source'],event_type=e['event_type'],source_type_code=raw['EventID'],entities=e['entities'],graph_entities=[n for n in g['nodes'] if eid in n['evidence'] and n['node_type'] not in ('EVENT','RAW_RECORD','SENSOR','CANDIDATE')],timestamp=e['timestamp'],influenceability=e['attacker_influenceability'],raw_field_influenceability_note='Only normalized facts carry per-field annotations; unbound raw fields remain UNKNOWN, not trusted.',relevant_raw_fields=raw,provenance=e['raw_reference'],disposition='INCLUDED_IN_CASE' if inside else 'EXCLUDED_BY_CASE_GROUPING',normalized_ir=e,phase2_candidates=[],phase2_note='NOT_RUN_IN_FROZEN_PREFLIGHT: build(events, store=store) uses candidates=(); no routing exclusion can be attributed.',graph_edge_ids=[x['edge_id'] for x in g['edges'] if eid in x['supporting_event_ids']],case_ids=[x['case_id'] for x in d['cases'] if eid in x['member_event_ids']],packet_path='/observed_events/'+str(next((i for i,x in enumerate(p['observed_events']) if x['event_id']==eid),-1)) if inside else None,baseline_path=base+'/baseline.json',packet_policy='original_fields excluded; normalized facts retained' if inside else 'not a member before packet construction'))
  cat={'process_creation':'observed process behavior','network_connection':'network behavior','authentication':'authentication behavior'}.get(e['event_type'],'file behavior')
  req(cat,'Source observes '+e['event_type'],PRESENT if inside else OMIT,[eid],reason='Typed source event, not proof of intent or outcome.')
  for fact,v in e['facts'].items():
   req('requested behavior' if fact=='command_line' else cat,fact+' = '+json.dumps(v['value']),PRESENT if inside else OMIT,[eid],reason='Preserve OBSERVED fact status separately from '+v['influenceability']+' influenceability.',path='/graph/events')
  for field in ('MachineGuid','BootId','UserSid','TargetUserSid','LogonId','TargetLogonId'):
   if field in raw.get('EventData',{}):
    req('entity relationships',field+' = '+str(raw['EventData'][field]),(LOSS if field=='MachineGuid' else HIDDEN) if inside else OMIT,[eid],reason='Retained in IR original_fields and consumed by graph extension(); exact field is not a normalized fact or broker catalog field. MachineGuid also contributes to source_clock, but its machine-identity role is not explicitly displayed.')
  if e['event_type']=='authentication':
   relevant=[x['edge_id'] for x in g['edges'] if x['relation_type']=='USER_AUTHENTICATED_TO_HOST' and eid in x['supporting_event_ids']]
   req('authentication behavior','Explicit source result EventID '+str(raw['EventID']),LOSS if inside else OMIT,[eid],relevant,reason='4624 success is represented by a graph edge; 4625 failure by hypothesis contradiction. Neither source code nor typed auth_success is in normalized facts/catalog. Raw provenance permits verification outside the broker.')
  req('temporal ordering','Observed timestamp and source-clock uncertainty for '+eid,PRESENT if inside else OMIT,[eid],reason='TimeEvidence preserves source clock, precision=1s, offset=None, offset_uncertainty=0, ordering_confidence=UNRESOLVED. Zero uncertainty value is not calibrated offset knowledge.')
 bytype={t:[e['event_id'] for e in events if e['event_type']==t] for t in ('process_creation','network_connection','authentication','file')}
 for t,cat in [('network_connection','network behavior'),('authentication','authentication behavior'),('file','file behavior')]:
  if not bytype[t]: req(cat,'Obtain '+t+' observation if needed to substantiate that behavior',ABSENT,allids,reason='Zero such records in complete source inventory; no observed behavior may be asserted. This is an evidence ceiling, not a demand to collect unrelated telemetry.')
 if not any('command_line' in e['facts'] for e in events):
  req('requested behavior','Determine requested command behavior',ABSENT,bytype['process_creation'] or allids,reason='No CommandLine in fixture; process GUID is not a command.')
 for pair in d['pair_order']:
  es=[e['edge_id'] for e in g['edges'] if set(e['supporting_event_ids'])==set(pair['events'])]
  state=UNRES if pair['result']=='ORDER_UNRESOLVED' else HIDDEN if set(pair['events'])<=members else OMIT
  req('temporal ordering','Pairwise order: '+pair['result'],state,pair['events'],es,reason='Exact compare() replay in temporal_graph/time.py. Baseline has time metadata but no pairwise result. Same-clock relative comparison assumes stability; 1-second gaps have touching precision intervals, hence POSSIBLY_OVERLAPPING. Cross-clock order needs calibration.')
 activeedges=[e for e in g['edges'] if e['edge_id'] in c['internal_edge_ids']]
 multi=[e for e in g['edges'] if len(e['supporting_event_ids'])>1]
 req('entity relationships','Distinguish observed links from contextual joins',OMIT if name=='missing_link' else UNRES if name=='clock_ambiguity' else PRESENT,allids,[e['edge_id'] for e in multi],reason='Missing-link host/time context exists below threshold; clock case has distinct host-scoped process identities, no cross-event edge, and no established cross-host relationship. Other cases retain hard/soft labels and assumptions.')
 req('entity relationships','Explain why each event joined and why this case was selected',HIDDEN,members,[i for r in c['grouping_reasons'] for i in r['edge_ids']],reason='Case.grouping_reasons and cases.explain() exist; packet and baseline omit them. Largest-case/lexicographic tie selector lives in local_pilot/preflight.py, not routing alerts.',path='/explanation')
 req('support for active hypotheses','Show active hypotheses and their typed supports',PRESENT,members,reason='All '+str(len(hs))+' selected-case derived hypotheses and their support links are retained; zero hypotheses means no derived claim, not a benign conclusion.',path='/hypotheses')
 req('evidence weakening active hypotheses','Keep explicit contradictions separate from missing evidence',PRESENT,members,reason='Failure evidence is explicitly linked in weakening. No other source record explicitly contradicts an active hypothesis; lack of file/outcome evidence is missing, not contradiction.',path='/hypotheses')
 req('important unknowns','Determine intent, authorization, and verified outcome',ABSENT,allids,reason='No authorization/context or verified outcome record in any fixture. Literal retrieval tokens and connection observations cannot establish completion.')
 req('important unknowns','Display hypothesis missing categories and uncertainty without promoting them to observations',PRESENT,members,reason='Hypothesis.missing_expected_evidence plus packet.missing_evidence retained. Singleton packets cannot describe omitted-event contrasts.',path='/hypotheses')
 if name=='clear_sequence':
  req('network behavior','Bind requested example.invalid URL to observed destination 203.0.113.10',UNRES,bytype['process_creation']+bytype['network_connection'],reason='Process-to-connection attribution is observed, but no DNS/HTTP/transfer record binds this URL to that IP or proves a response. Same process does not establish destination equivalence.',limitation='SOURCE_DATA')
 if name=='missing_link':
  req('entity relationships','Attribute the observed connection to the observed process',UNRES,allids,[e['edge_id'] for e in multi],reason='Host/time context does not establish process attribution; network source lacks ProcessGuid. Even presenting the omitted event cannot resolve this relation.',limitation='SOURCE_DATA')
 for h in hs:
  for category in h['missing_expected_evidence']:
   req('important unknowns','Resolve '+category+' for '+h['hypothesis_type'],ABSENT,[x['evidence_id'] for x in h['supported_by']+h['contradicted_by']],reason='Missing support slot in '+h['hypothesis_id']+'. Failed authentication cannot satisfy successful-authentication support; existing failure remains weakening. ANALYST_CONTEXT is not telemetry. No verified-outcome binding exists.',path='/hypotheses')
 allhard=[e['edge_id'] for e in g['edges'] if e['hardness']=='HARD_OBSERVED_OR_DETERMINISTIC']; allsoft=[e['edge_id'] for e in g['edges'] if e['hardness']!='HARD_OBSERVED_OR_DETERMINISTIC']
 packetids=[e['edge_id'] for e in activeedges]
 disposition='BASELINE_HAS_MEANINGFUL_INFORMATION_GAP' if name in ('missing_link','clock_ambiguity') else 'BASELINE_MOSTLY_SUFFICIENT'
 counts=dict(source_events=len(events),potentially_relevant_source_events=len(events),selected_events=len(members),excluded_events=len(events)-len(members),irrelevant_included_events=0,graph_hard_edges=len(allhard),packet_hard_edges=len(set(allhard)&set(packetids)),graph_soft_edges=len(allsoft),packet_soft_edges=len(set(allsoft)&set(packetids)),internal_edges=len(c['internal_edge_ids']),external_edges=len(c['external_candidate_edges']),selected_hypotheses=len(hs),presented_hypotheses=len(p['current_hypotheses']),support_link_occurrences=sum(len(h['supported_by']) for h in hs),contradiction_link_occurrences=sum(len(h['contradicted_by']) for h in hs),unique_support_events=len({x['evidence_id'] for h in hs for x in h['supported_by']}),unique_contradiction_events=len({x['evidence_id'] for h in hs for x in h['contradicted_by']}),time_records_source=len(g['times']),time_records_presented=len(p['unresolved_time_ordering']),source_references_presented=len(p['source_reference_map']),initial_packet_utf8_bytes=(ROOT/base/'packet.json').stat().st_size,baseline_utf8_bytes=(ROOT/base/'baseline.json').stat().st_size,source_raw_records=len(events),case_addressable_raw_records=len(p['source_reference_map']),case_addressable_raw_bytes=sum(e['raw_reference']['byte_length'] for e in events if e['event_id'] in members),source_raw_bytes=sum(e['raw_reference']['byte_length'] for e in events),broker_addressable_field_references=len(p['disclosure_catalog']),broker_full_raw_record_operations=0)
 excluded_edges=[e for e in g['edges'] if e['edge_id'] not in packetids]
 connectivity=[]
 for e in events:
  if e['event_id'] in members: continue
  cross=[x for x in g['edges'] if e['event_id'] in x['supporting_event_ids'] and members.intersection(x['supporting_event_ids'])]
  connectivity.append(dict(event_id=e['event_id'],classification='GROUPING_THRESHOLD_PREVENTED_ENTRY' if name=='missing_link' else 'NO_RELATION_AVAILABLE',secondary_constraints=[] if name=='missing_link' else ['CLOCK_UNCERTAINTY_PREVENTED_LINK'],edge_ids=[x['edge_id'] for x in cross],explanation='Existing soft edges sum to 3 < 4, not missed edges.' if name=='missing_link' else 'Different MachineGuid scope means two distinct process nodes despite equal GUID literal. No shared join index generates this pair. Uncalibrated clocks would also prohibit temporal join; calibration alone would not create identity.' ))
 summaries[key]=dict(baseline_disposition=disposition,primary_limitation='EVIDENCE_SELECTION' if len(members)<len(events) else 'PRESENTATION',secondary_limitations=['SOURCE_DATA','PRESENTATION'] if len(members)<len(events) else ['SOURCE_DATA'],counts=counts,availability_counts=dict(collections.Counter(r['availability'] for r in rows)),sufficiency_counts=dict(collections.Counter(r['baseline_sufficiency'] for r in rows)),lineage_report=report)
 write(report,dict(case_key=key,source_file=source,packet_file=base+'/packet.json',baseline_file=base+'/baseline.json',frozen_task=p['task'],pipeline_implementation=dict(ingest='src/evidence_first_soc/ingest/__init__.py:ingest_file',normalize='src/evidence_first_soc/ingest/adapters.py:normalize',phase2='NOT_RUN_IN_FROZEN_PREFLIGHT; zero candidates supplied',graph='src/evidence_first_soc/temporal_graph/builder.py:build',grouping='src/evidence_first_soc/temporal_graph/cases.py:build_cases',selection='src/evidence_first_soc/local_pilot/preflight.py:prepare_artifacts',hypotheses='src/evidence_first_soc/temporal_graph/hypotheses.py:derive',packet='src/evidence_first_soc/model_eval/packet.py:packet',baseline='src/evidence_first_soc/model_eval/packet.py:baseline'),source_inventory=inventory,graph=g,cases=d['cases'],hypotheses=hs,explanation=d['explanation'],pairwise_temporal_comparisons=d['pair_order'],excluded_graph_edges=excluded_edges,excluded_event_connectivity=connectivity,packet_replayed_byte_identically=True,baseline_replayed_byte_identically=True,summary=summaries[key]))
 candidates=[]
 def check(text,ids,trigger,availability,edges=()):
  candidates.append(dict(check=text,event_ids=list(ids),edge_ids=list(edges),trigger=trigger,availability=availability,automatic_execution=False))
 for h in hs:
  for category in h['missing_expected_evidence']:
   actions={'NETWORK_OBSERVATION':'Inspect destination connection telemetry for the observed command process.', 'FILE_OBSERVATION':'Inspect file-creation telemetry tied to the observed process; do not assume a created file proves retrieval.', 'VERIFIED_OUTCOME':'Obtain independently verified transfer/outcome evidence; no current sensor binding verifies completion.', 'ANALYST_CONTEXT':'Check authorization and maintenance records to distinguish administration from maintenance or unauthorized activity.', 'AUTHENTICATION_OBSERVATION':'Retrieve any successful authentication record for the scoped session; preserve the observed failure as weakening.', 'PROCESS_OBSERVATION':'Retrieve a process observation for the scoped session.', 'COMMAND_SEMANTICS':'Retrieve command observation; do not infer command from process identity.'}
   check(actions[category],[x['evidence_id'] for x in h['supported_by']+h['contradicted_by']],h['hypothesis_id']+' missing '+category,'NOT_AVAILABLE_FROM_CURRENT_BROKER')
 if name=='missing_link':
  check('Review excluded same-host network event alongside the case without merging or asserting process causation.',allids,'Two external soft edges below grouping threshold','AVAILABLE_IN_GRAPH_NOT_CURRENT_BROKER',[e['edge_id'] for e in multi])
  check('Obtain process identity/connection attribution for the network record; inspect ancestry only if identity evidence makes it relevant.',bytype['network_connection'],'Network source lacks ProcessGuid','NOT_AVAILABLE_IN_SOURCE')
 if name=='clock_ambiguity':
  check('Review the host-A process singleton as separate context, retaining both host identities.',allids,'Equal GUID literal on distinct MachineGuid scopes','AVAILABLE_IN_GRAPH_NOT_CURRENT_BROKER')
  check('Resolve offsets and uncertainty for sysmon:lab:heldout-machine-A and sysmon:lab:heldout-machine-B before comparing order.',allids,'Cross-clock compare returns ORDER_UNRESOLVED','NOT_AVAILABLE_IN_SOURCE')
  check('Seek independent cross-host/session linkage before treating the two records as one activity.',allids,'No shared scoped identity or graph relationship','NOT_AVAILABLE_IN_SOURCE')
 if name=='weakening': check('Resolve user identity with stable account evidence before attributing the failed authentication and process to one principal.',allids,'USERNAME_OBSERVATION_ONLY unresolved nodes','NOT_AVAILABLE_IN_SOURCE')
 if name=='clear_sequence': check('Verify request-to-destination binding with DNS/HTTP/transfer evidence for the observed process; the connection alone does not bind the URL to its IP.',bytype['process_creation']+bytype['network_connection'],'Command URL and process-attributed connection exist, but target binding is unobserved','NOT_AVAILABLE_IN_SOURCE')
 if name in ('competing','weakening'): check('Obtain finer timestamp precision if strict sequence matters; current one-second intervals touch.',allids,'compare returns POSSIBLY_OVERLAPPING','NOT_AVAILABLE_IN_SOURCE')
 checks[key]=dict(feasibility='YES',scope='Deterministic candidate suggestion generation only; acquisition/execution is PARTIAL and broker does not fetch new telemetry.',candidates=candidates)
write('investigative_requirement_ledger.json',dict(method='Atomic observed facts plus explicit task/identity/time/hypothesis requirements; overlaps are intentional, not statistical trials. Frozen task is the same for all six cases; fixture names are not extra truth labels.',requirements=ledger))
write('information_availability_matrix.json',dict(method='One exclusive availability and sufficiency classification per ledger requirement. NOT_AVAILABLE_IN_SOURCE means required value/support absent, not that the absence itself is hidden. SEMANTICALLY_UNRESOLVED means relation/order cannot be settled from existing evidence. PRESENT_BUT_LOSSILY_REPRESENTED is counted separately.',cases=summaries,requirements=matrix,totals=dict(collections.Counter(r['availability'] for r in matrix))))
write('deterministic_next_evidence.json',checks)
write('audit_summary.json',summaries)
print('REQUIREMENT TOTALS',dict(collections.Counter(r['availability'] for r in matrix)))

def table(headers,rows):
 return '| '+' | '.join(headers)+' |\n| '+' | '.join('---' for _ in headers)+' |\n'+''.join('| '+' | '.join(str(x) for x in row)+' |\n' for row in rows)
def link(key): return '['+key.replace('evaluation_capability_','')+'](evidence_lineage/'+key+'.json)'
write('case_selection_audit.md','''# Case-selection quality

Counts describe these exact fixtures, not population precision/recall. All twelve source records are potentially relevant to the frozen task's source-supported behavior/unknowns; zero selected records is demonstrably irrelevant. Potential relevance does not imply that records belong in one case. The event denominator is the enumerated frozen source inventory. Hard/soft denominators below include every graph edge, including provenance/sensor edges, not merely event-pair joins.

'''+table(['Case','Selected/source','Irrelevant included','Hard packet/graph','Soft packet/graph','Hypotheses','Support occurrences / distinct events','Contradiction occurrences / distinct events','Time presented/source'],[
 [link(k),f"{s['counts']['selected_events']}/{s['counts']['source_events']}",0,f"{s['counts']['packet_hard_edges']}/{s['counts']['graph_hard_edges']}",f"{s['counts']['packet_soft_edges']}/{s['counts']['graph_soft_edges']}",s['counts']['selected_hypotheses'],f"{s['counts']['support_link_occurrences']} / {s['counts']['unique_support_events']}",f"{s['counts']['contradiction_link_occurrences']} / {s['counts']['unique_contradiction_events']}",f"{s['counts']['time_records_presented']}/{s['counts']['time_records_source']}" ] for k,s in summaries.items()])+'''
All selected hypotheses, their support/contradiction link occurrences, missing categories and time records are retained unchanged in the baseline. The counts of distinct events prevent repeated support across competing hypotheses from appearing to be additional observations. The two unselected singleton cases derive no hypotheses under the existing rules; nevertheless their observations matter to fixture-wide interpretation.

Each lineage report `/excluded_graph_edges` enumerates every omitted edge, with exact IDs/support/provenance. For every selected event the graph's DERIVED_FROM raw-record edge and EVENT_FROM_SENSOR edge are not packet relationships: raw/sensor nodes are outside Case.entity_ids. This drops graph edges but not their underlying provenance: every selected observation retains its complete raw_reference. The missing_link report additionally contains the two external host/time edges below threshold. Clock_ambiguity has the excluded process event's edges; no connecting pair edge exists. Hard event-to-event relations internal to a selected case are retained, not lost.

Provenance is complete for the selected observations and replayable against raw bytes, but source coverage is incomplete in two packets. Do not use provenance completeness to claim full investigative coverage. Grouping reasons, exact identity basis nodes and external context are retained in deterministic structures but poorly exposed. No source event is malformed/unsupported; no routing exclusion occurred. Packet policy removes original_fields from members but removes no member event. Exact source disposition and per-field availability appear in each lineage inventory and information_availability_matrix.json.

Implementation anchors: `src/evidence_first_soc/local_pilot/preflight.py:prepare_artifacts`, `temporal_graph/cases.py:make_case/build_cases/qualifies`, `temporal_graph/interface.py:context`, `model_eval/packet.py:packet/baseline`. Paths after the first share prefix `src/evidence_first_soc/`.
''')
write('graph_connectivity_audit.md','''# Excluded-event connectivity

Only two source events are excluded. Both enter normalized IR and the graph; none is prevented by routing. The complete edge payloads and IDs are in the linked lineage reports. No edge is added by this audit.

'''+table(['Case','Excluded event','Primary classification','Exact existing cross-event edges'],[
 [link('evaluation_capability_'+n),r['event_id'],r['classification'],', '.join(r['edge_ids']) or 'none'] for n,d in out.items() for r in json.loads((OUT/('evidence_lineage/evaluation_capability_'+n+'.json')).read_text())['excluded_event_connectivity']])+'''
Missing_link: SAME_HOST weight 2 plus TEMPORALLY_NEAR weight 1 is below THRESHOLD=4. These are available and constructed, so SOFT_RELATION_AVAILABLE_BUT_MISSED would be incorrect. A hard process-network relation is not available because the connection has no ProcessGuid. Existing soft edges could support external context without a membership change.

Clock_ambiguity: NO_RELATION_AVAILABLE is primary. Identical process GUID text on different machine scopes is not process identity; source/sensor equality alone is not an event grouping edge. CLOCK_UNCERTAINTY_PREVENTED_LINK is a secondary constraint on a hypothetical temporal join, not the sole selection cause. Cross-host activity remains unresolved, but host-scoped node identity itself is deliberately distinct rather than a missed exact join. Clock calibration alone does not supply a shared join key. Source-context inventory is the appropriate discovery mechanism here; extending graph relationships without additional evidence is unjustified.

No demonstrated HARD_RELATION_AVAILABLE_BUT_MISSED, SOFT_RELATION_AVAILABLE_BUT_MISSED, ROUTING_PREVENTED_ENTRY, or malformed-event loss occurs in this replay. These findings concern the six frozen fixtures only. See `temporal_graph/builder.py:build` scoped indexes/sparse pairs, `temporal_graph/time.py:compare/nearby`, and `temporal_graph/cases.py:links/qualifies` under `src/evidence_first_soc/`.
''')
write('deterministic_baseline_sufficiency.md','''# Deterministic baseline sufficiency

The comparison is against the investigative requirement ledger, not model fluency or responses. SATISFIED means the required fact is exposed; PARTIALLY_SATISFIED means a lossy representation; UNSATISFIED means source/deterministic material exists but is not shown or not selected; NOT_POSSIBLE_FROM_AVAILABLE_EVIDENCE means the needed fact/relation cannot be settled from the frozen evidence. These categories do not penalize a cautious baseline for refusing to invent unknown facts.

Case dispositions are qualitative: MOSTLY_SUFFICIENT means core selected observations, hypotheses, weakening and uncertainty are usable despite identity/grouping/order presentation limits. HAS_MEANINGFUL_INFORMATION_GAP means potentially relevant source observations are hidden by selection. No aggregate score or fraction threshold is used.

'''+table(['Case','Disposition','Primary limitation','Satisfied','Partial','Unsatisfied','Not possible'],[
 [link(k),s['baseline_disposition'],s['primary_limitation']]+[s['sufficiency_counts'].get(x,0) for x in ('SATISFIED','PARTIALLY_SATISFIED','UNSATISFIED','NOT_POSSIBLE_FROM_AVAILABLE_EVIDENCE')] for k,s in summaries.items()])+'''
Clear_sequence preserves the hard process/connection link, session context, request token, competing explanations and missing file/outcome requirements. It does not establish retrieval completion; the URL is not proven to resolve to the recorded IP. Source authentication success is indirectly represented by an edge, not a normalized auth_success fact.

Missing_link's process-only baseline cannot expose the observed connection or the below-threshold host/time contrast. Clock_ambiguity's network-only baseline cannot expose the other clock/host's process observation. Both are adequate only for their narrower delivered singletons, not the entire frozen source task context.

Competing preserves the process/network link and administration/maintenance hypotheses, with authorization/context unavailable. Request_only explicitly distinguishes retrieval-request text from outcome and lists network/file/outcome gaps. Weakening retains failed-authentication contradiction and session context without asserting successful authentication; its unresolved username identity and touching timestamp intervals require caution.

Architecture: evidence selection is the principal two-case limitation. Deterministic reasoning already distinguishes hard/soft links and failed support. Hypothesis-category coverage is not predicate-level proof, and verified outcome is deliberately unsupported. Presentation: exact identity basis, why-created/joined explanations, pairwise temporal conclusions, and some source discriminator fields are not fully exposed. Source-data limits apply to all six. No residual semantic deficit requiring a model is established.

Every row-level judgment, event ID, edge ID and explanation is in information_availability_matrix.json; linked reports contain the exact baseline file paths and full hypotheses/relationships. Aggregate requirement counts intentionally include overlapping tasks and per-hypothesis missing slots.

'''+table(['Availability','Requirements'],sorted(collections.Counter(r['availability'] for r in matrix).items())))
nexttext='''# Deterministic next-evidence candidates

`DETERMINISTIC_NEXT_EVIDENCE_FEASIBLE = YES` for generating state-triggered candidate checks in each of the six cases. Retrieval/execution feasibility is PARTIAL overall: current broker can disclose only selected-case catalog fields already represented, not acquire the proposed new telemetry. No check below was executed. These are audit recommendations, not claims that a new suggestion engine exists or that data can be obtained.

The exact trigger hypothesis/event/edge IDs and availability states are in [deterministic_next_evidence.json](deterministic_next_evidence.json). Categories come from `temporal_graph/hypotheses.py:EXPECTED/assess`, gaps from complete source/graph inventories, identity from scoped nodes and time from `time.compare`. Existing baseline disclosure_catalog entries are rereads, not discriminating new evidence. Repeated categories across hypotheses can be coalesced by a future renderer without losing trigger links.

'''
for k,v in checks.items():
 nexttext+='## '+k+' — YES\n\n'
 for x in v['candidates']: nexttext+='- '+x['check']+' **'+x['availability']+'** Trigger: `'+x['trigger']+'`.\n'
 nexttext+='\n'
nexttext+='No broad reputation lookup, automatic process-ancestry request or unrelated authentication collection is proposed solely to create more work. Missing categories are evidence requirements, not permission to query external systems.\n'
write('deterministic_next_evidence.md',nexttext)
write('progressive_disclosure_assessment.md','''# Progressive disclosure

Readiness: PARTIAL. The store has stable raw-record identity, byte ranges and hashes. Packet source_reference_map links all selected events; disclosure_catalog provides field selectors. `model_eval/broker.py:request` validates case/snapshot, catalog, permissions and raw reference before reading selected fields (32,768-byte material ceiling). It does not offer full-record retrieval, nonmember event discovery, arbitrary paths, or new sensor collection. Metadata is already supplied; metadata-only requests return ALREADY_SUPPLIED. A future compact initial view is feasible using current structures, but is not built here.

Sizes below are actual UTF-8 file bytes, not tokens: original frozen packet.json (before lossless compaction), baseline.json, and source raw record bytes (excluding record-separating newlines as defined by raw references). The initial packet already contains all normalized facts. Counts do not imply that any raw field is new information.

'''+table(['Case','Initial packet bytes','Baseline bytes','Source events / raw records','Case raw refs / source records','Addressable case raw bytes / source raw bytes','Broker field refs','Full-record broker ops'],[
 [link(k),s['counts']['initial_packet_utf8_bytes'],s['counts']['baseline_utf8_bytes'],f"{s['counts']['source_events']} / {s['counts']['source_raw_records']}",f"{s['counts']['case_addressable_raw_records']} / {s['counts']['source_raw_records']}",f"{s['counts']['case_addressable_raw_bytes']} / {s['counts']['source_raw_bytes']}",s['counts']['broker_addressable_field_references'],0] for k,s in summaries.items()])+'''
The twelve source records are all addressable by raw references in replayed graph inventories; ten are addressable through selected packet reference maps. Stable reference does not equal broker permission. Missing_link and clock_ambiguity each omit one raw record from the packet map. Exact references and fields are enumerated in lineage `/source_inventory`, `/graph/events`, and the frozen packet `source_reference_map/disclosure_catalog`.

A useful hierarchy is summary → event metadata → structured facts → permitted raw fields → verified full raw record. First three levels can be rendered deterministically now. The fourth exposes existing normalized-fact source fields only. The fifth needs a bounded full-record operation, explicit permissions, hash checking and untrusted-data rendering. Source EventID, MachineGuid, BootId and session/SID fields are absent from the current disclosure catalog even when graph construction used them. Do not describe the existing bounded raw arm as complete raw evidence disclosure.

For the historical delivered compact representation, `experiments/phase4b/input_budget_revision_v2/compacted/<case>.json` and `output_budget_repair_preflight_v5/requests/<case>.STRUCTURED_CASE.request.json` remain frozen; their byte lengths are reported separately below. Request bytes include the schema and wrapper and are not packet-size savings or provider measurements.

'''+table(['Case','Frozen compacted artifact bytes','Frozen delivered request bytes'],[
 [link(k),(ROOT/('experiments/phase4b/input_budget_revision_v2/compacted/'+k+'.json')).stat().st_size,(ROOT/('experiments/phase4b/output_budget_repair_preflight_v5/requests/'+k+'.STRUCTURED_CASE.request.json')).stat().st_size] for k in summaries]))

# Verify all historical bytes and tag identities again after generating the audit.
assert frozen=={p:sha(p) for p in tracked}
assert historical=={t:dict(object=git('rev-parse',t),commit=git('rev-parse',t+'^{commit}')) for t in git('tag','--list').splitlines()}
write('integrity_manifest.json',dict(audit_version='phase4d/1.0',starting_head=START,branch='phase4d/deterministic-evidence-audit',historical_tags=historical,baseline_tracked_sha256=frozen,audit_artifact_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted(OUT.rglob('*')) if p.is_file() and p.name!='integrity_manifest.json'},validation=dict(all_starting_tracked_bytes_unchanged=True,source_fixtures_unchanged=True,phase4_live_responses_unchanged=True,phase4c_review_unchanged=True,deterministic_baselines_unchanged=True,graph_case_artifacts_unchanged=True,historical_tags_unchanged=True,packet_and_baseline_exact_replays=6,provider_calls=0,network_control='socket.socket.connect rejected during replay; no provider transport imported or called',scope='Only audit artifacts created; check clean working tree after local commit with verify.py --post-commit'),self_hash_policy='Manifest excluded from own hash map; committed Git object binds it. Resulting commit hash is reported externally.'))
