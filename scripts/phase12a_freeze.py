"""Offline protocol construction and custody verification. Does not run services or traffic."""
import hashlib,json,subprocess
from pathlib import Path
from evidence_first_soc.campaign_preflight.protocol import *
from evidence_first_soc.zeek_detection.rules import frozen_hash
from evidence_first_soc.bounded_history.executor import policy_binding
from evidence_first_soc.zeek_native.contract import VERSION as MAPPING
from phase11c_validate import custody
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase12a/labeled_campaign_preflight_v1'
OLD=ROOT/'experiments/phase11f/zeek_native_detection_contracts_v1'
def write(name,obj): (OUT/name).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
def doc(name,s): (OUT/name).write_text(s.strip()+'\n')
def filehash(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def build():
 assert frozen_hash()==RULE_HASH
 contracts=json.loads((OLD/'rule_contracts.json').read_text())
 rows=[]
 reasons=[
 'Stock conn id.resp_p and proto preserve responder port and transport; private TCP listeners need future visibility smoke.',
 'Stock DNS query and qtype_name represent the controlled TXT question; private nonrecursive UDP answer helper avoids public resolvers.',
 'Stock HTTP method and uri expose plaintext POST and request target on explicitly registered port.',
 'Stock ssl server_name is client SNI; ssl_established sets established. Force TLS1.2 with private trusted certificate; no application-completion claim.',
 'Stock file_sniff supplies MIME classification from content. Artificial application/x-phase11f-rule-test has no installed magic signature; HTTP Content-Type is not a substitute.',
 'Installed curl HTTP3 and nginx http_v3_module can plausibly emit private QUIC SNI. Runtime interoperability and Zeek SNI visibility untested; missing server_name remains legitimate.'
 ]
 for i,c in enumerate(contracts):
  rows.append(dict(rule_id=c['rule_id'],family=c['source_family'],SOURCE_PRODUCIBILITY='NOT_RELIABLY_PRODUCIBLE' if i==4 else 'PLAUSIBLE_REQUIRES_PHASE12B_SMOKE_TRIAL' if i==5 else 'CONFIRMED_BY_SENSOR_CONTRACT',CAMPAIGN_ELIGIBLE='NO' if i==4 else 'CONDITIONAL' if i==5 else 'YES',reason=reasons[i],required_fields=c['required_fields'],mapping=c['mappings']))
 validate_eligibility(rows)
 write('frozen_phase11f_ruleset.json',dict(rule_set_sha256=RULE_HASH,rules=contracts,unchanged=True))
 installed={}
 for p in sorted(Path('/usr/share/zeek/base').rglob('*')):
  if p.is_file() and p.suffix in ('.zeek','.sig'):installed[str(p)]=filehash(p)
 write('source_producibility_assessment.json',dict(contract_sources={r['family']:('/usr/share/zeek/base/frameworks/files/main.zeek' if r['family']=='files' else '/usr/share/zeek/base/protocols/'+r['family']+'/main.zeek') for r in rows},rules=rows,installed_script_hashes=installed,tools={'zeek':'8.0.6','python':'3.14.7','curl':'8.22.0 HTTP3 ngtcp2/nghttp3','nginx':'1.30.4 --with-http_v3_module --with-http_ssl_module','openssl':'3.6.4','dig':'NOT_INSTALLED','aioquic':'NOT_INSTALLED'},checks={'zeek_bare_parse_only':'PASS','nginx_config_syntax':'PASS','nginx_config_socket_check':'NOT_COMPLETED_SANDBOX_SOCKET_DENIED; no bind/listen or traffic; not retried','lo':'UP LOOPBACK LOWER_UP; read-only inspection','live_visibility':'NOT_EVALUATED'},contract_limit='Static source contracts do not prove live capture visibility or capture privileges.'))
 write('rule_campaign_eligibility.json',dict(rules=rows,unconditional_rules=4,conditional_rules=1,ineligible_rules=1,initial_planned_families=5,gate='ALL_FIVE_SOURCE_SMOKES_MUST_PASS_OR_STOP_BEFORE_PRIMARY_TRIALS',file_rule_disposition='CAMPAIGN_INELIGIBLE_SOURCE_NOT_RELIABLY_PRODUCIBLE'))
 values={601:(65001,65002),602:('phase11f-rule-test.example.invalid','phase12a-negative.example.invalid'),603:('/phase11f-rule-test/fixture','/phase12a-negative/fixture'),604:('client.phase11f-rule-test.invalid','client.phase12a-negative.invalid'),606:('phase11f-quic-test.invalid','phase12a-quic-negative.invalid')}
 fields={601:'id.resp_p',602:'query',603:'uri',604:'server_name',606:'server_name'}
 ports={601:65001,602:53535,603:18080,604:18443,606:18444}
 conditions=[]
 for row in rows:
  n=int(row['rule_id'][-3:])
  if n==605:continue
  for j,label in enumerate(('POSITIVE','NEGATIVE')):
   val=values[n][j];port=val if n==601 else ports[n]
   action={'principal_field':fields[n],'principal_value':val,'transport':'udp' if n in (602,606) else 'tcp','timeout_seconds':8,'retries':0}
   if n==602:action.update(qtype='TXT',answer='ok',recursive=False)
   if n==603:action.update(method='POST',body='phase12b harmless fixture')
   if n==604:action.update(tls_version='1.2',established=True)
   if n==606:action.update(http3_only=True)
   conditions.append(dict(CONDITION_ID=f'{n}-{label}',rule_id=row['rule_id'],family=row['family'],CAMPAIGN_ELIGIBLE=row['CAMPAIGN_ELIGIBLE'],planned_label=label,expected_result='MATCH' if j==0 else 'NO_MATCH',destination={'address':'127.0.0.1','port':port},action=action))
 write('trial_conditions.json',conditions)
 ts=trials(conditions)
 write('trial_manifest.json',dict(status='PLANNED_NOT_EXECUTED',primary_trials=ts,positive=25,negative=25,total=50,reserved_replacements=50,smoke_trials=10,smoke_counts_excluded_from_primary=True))
 write('randomized_trial_order.json',dict(algorithm='Sort by SHA256(UTF8(seed + NUL + TRIAL_ID)), then ID; no PRNG library dependency',seed=SEED,order=order(ts)))
 props={'TRIAL_ID':{'type':'string'},'CONDITION_ID':{'type':'string'},'capture_session_id':{'type':'string'},'protocol_hash':{'type':'string','pattern':'^[0-9a-f]{64}$'},'planned_label':{'enum':['POSITIVE','NEGATIVE']},'action_label':{'enum':['POSITIVE_CONDITION_PERFORMED','NEGATIVE_TWIN_PERFORMED','ACTION_FAILED','TRIAL_INVALID_OTHER']},'start_utc':{'type':'string'},'end_utc':{'type':'string'},'start_monotonic_ns':{'type':'integer'},'end_monotonic_ns':{'type':'integer'},'client_source_port':{'type':'integer','minimum':41001,'maximum':43010},'action_receipt_sha256':{'type':'string','pattern':'^[0-9a-f]{64}$'},'previous_entry_sha256':{'type':'string','pattern':'^[0-9a-f]{64}$'}}
 props.update(command_sha256={'type':'string','pattern':'^[0-9a-f]{64}$'},owned_source={'const':'127.0.0.1'},owned_destination={'const':'127.0.0.1'},destination_port={'type':'integer','minimum':1,'maximum':65535})
 write('ground_truth_schema.json',{'$schema':'https://json-schema.org/draft/2020-12/schema','title':'Independent action journal entry; hash canonical payload externally','type':'object','additionalProperties':False,'required':list(props),'properties':props,'$comment':'SOURCE_VISIBILITY_FAILED is a separate joined diagnostic label, never an action-derived label. Detection outputs are forbidden here.'})
 write('source_visibility_requirements.json',dict(rules=rows,smoke_algorithm='For each of 601,602,603,604,606 in numeric order perform one positive and one negative under separate SMOKE-<rule>-<label> IDs; source ports 43001..43010. No primary trial before all ten source checks pass. Smoke labels and source receipts retained separately; do not inspect rule outcomes to pass this gate.',requirements=['Successful independent action receipt','Matching capture session, client source port, owned endpoint and temporal bounds','Expected source family present with all required fields','Raw bytes and normalization agree with intended source semantics','Unambiguous source binding','No use of rule output to certify source visibility'],failure='STOP; no scope reduction, rule edits, or rerandomization. A revised protocol requires a successor freeze.'))
 doc('campaign_protocol.md','''# Frozen campaign protocol v1
This is preflight, not campaign execution. All six Phase11F RESEARCH_TEST_RULE predicates remain unchanged. Five families (conn, DNS, HTTP, TLS, conditional QUIC) are planned; file MIME is excluded. Four families are sensor-contract eligible; QUIC needs the installed-client/server smoke gate. All five gates must pass before primary execution. Static contract confirmation is not empirical visibility confirmation.

Fifty primary trials: five positive and five negative repetitions for each included rule. The condition manifest fixes the sole principal predicate change. No endpoint execution, malicious intent, authorization, or production detection claim follows from a rule match.

The hash-sorted seeded order is fixed in randomized_trial_order.json. No rerandomization or favorable selection. Each trial uses its unique reserved source port. Start a separate action journal entry with UTC and monotonic clocks immediately before the action, record action completion within eight seconds, allow twelve seconds observation window, then ten seconds quiet time. No overlap. Source-time attribution window is start minus two seconds through action end plus twelve seconds. Final sensor log emission may occur later at graceful shutdown. A UTC/monotonic discrepancy over one second invalidates timing; never rewrite sensor time. Journal markers are separate local records, not fabricated sensor events.

Background traffic remains UNLABELED_BACKGROUND. Attribution uses session, known owned loopback endpoints, unique client source port, applicable family and time bounds. Do not select records by expected DNS name, SNI, path, target port predicate, or detection result. Include every attributed primary-family observation; contradictory observations remain visible. Attribution ambiguity is unevaluable, never a favorable selection opportunity.

Action labels derive only from planned actions plus client/server receipts and journal validity. SOURCE_VISIBILITY_FAILED is a separate source-stage diagnostic, not a rewriting of successful action ground truth. Hash-address each canonical journal payload with previous-entry hash (first: 64 zeroes); hash and seal the complete action journal before detector output inspection. Join evidence in a separate binding table.

No primary execution is authorized by this Phase12A artifact. Phase12B must explicitly verify hashes, ownership, permissions, clocks, tool versions and source smoke gates first. No attacks, scanning, external targets, reputation queries, or model inference are part of this design.
''')
 doc('invalid_trial_policy.md','''# Invalid trial policy
An invalid trial is not automatically repeated. At most one replacement, only for CLIENT_ACTION_FAILED, SERVER_UNAVAILABLE, or JOURNAL_FAILURE established independently of detector outputs. Keep the original; use its reserved -R1 ID and 420xx source port. If allowed, place the replacement after the original quiet period, then resume the frozen primary order. No second replacement. Report original and replacement denominators separately and combined; never erase failures.

No replacement for unfavorable rule output, absent source, missing required evidence or ambiguous attribution. Capture interruption or custody failure stops the session. A source-visibility failure remains an observed pipeline limitation. Changing scope or repeating a session requires a successor protocol, not an opportunistic repair.
''')
 doc('analysis_plan.md','''# Prospective analysis
Primary endpoint RULE_EXPECTATION_CONCORDANCE = concordant / evaluable trials, with exact counts. A valid independently labeled action is evaluable when its source binding is unambiguous, custody valid, and the required source fields are present in the raw attributed primary-family observations. This denominator is determined without detector outputs. Absent source or absent required raw source fields are unevaluable and separately reported. If raw source evidence is sufficient but normalization, applicability or predicate evaluation fails (including missing detector result, inapplicability, unsupported or malformed state), count an evaluable discordance PIPELINE_EVALUATION_FAILED; never exclude it because of an unfavorable detector result or convert it to NO_MATCH. Positive trials require every primary observation MATCH; negative twins require every primary observation NO_MATCH. Report all original trials and reserved replacements separately, plus combined totals. Report exclusions with denominators and reasons; no selective source record choice.

Offline implementation: evidence_first_soc.campaign_preflight.protocol.classify. Join the sealed journal to source and detector output only after ground truth freeze. Bind trial ID, journal hash, session ID, raw file hash, source record locator/ID, normalized ID, rule result, routing result and optional view/case IDs in a separate evidence table. Validate raw byte retrieval, not mere reference existence.

Secondary endpoints: source presence, normalization disposition, typed applicability, predicate evaluation, routing state, provenance, connection-view retrieval, case membership, and partition equivalence. Run the unchanged Phase11F DetectionExecutor on one logical new capture with Phase11E 2048 MiB RSS / 1200 second limits. Reuse configurations natural/100, natural/250, reverse/500, interleaved/1000; compare canonical applicability, matches, routing, graph/case and source memberships. Whole-history context/claim work remains bounded to trial-attributed observations. A source view is not a case; rule match is not operational escalation.

Engineering success requires all evaluable trials concordant, complete provenance, all planned valid trials source-visible, and partition equivalence. Missingness prevents an unqualified PASS even if the conditional concordance fraction is perfect. No required number of INVESTIGATE cases. No threshold tuning. Report failure stage rather than relabeling failed outcomes.

No precision, recall, F1, confidence intervals, population accuracy, malware/attack efficacy or production generalization. DETECTION_EFFICACY=NOT_EVALUATED; PRODUCTION_DETECTION_VALIDITY=NOT_ESTABLISHED. The strongest claim concerns prospective benign source-observable frozen test conditions only.
''')
 doc('privacy_and_safety.md','''# Privacy and safety
All services bind literal 127.0.0.1 on known unprivileged ports. No LAN discovery, public resolver, external service, exploitation, credentials, scanning, malware, persistence or containment. curl disables proxy use and resolves reserved names to loopback explicitly. Certificates are trusted only via --cacert for individual invocations; no global trust or workstation policy change. No software installation. Site/local.zeek is excluded because it loads file reputation lookup policy.

Raw logs, pcap, client/server receipts, certificates/keys, journals, source bindings and runtime database state stay under ignored data/. Reports contain safe IDs and aggregate counts. Do not transmit raw values externally or commit private keys. Use a fresh process-scoped umask 077 for future new session files; never change existing custody permissions. Stop only owned child processes by retained PID, never kill unrelated workstation services. Port conflicts stop preflight; do not replace existing listeners. This engineering session is model-assisted; EXPERIMENTAL_PROVIDER_CALLS=0 does not mean zero total model activity.
''')
 doc('README.md','''# Phase12A: controlled campaign preflight and protocol freeze
LABELED_CAMPAIGN_PREFLIGHT = PASS_WITH_LIMITATIONS
PHASE12B_EXECUTION_READINESS = READY_WITH_LIMITATIONS

Four stock-source families are contract eligible; QUIC is conditional on future source visibility smoke. Five families / 50 trials are frozen, contingent on all five gates. The artificial MIME predicate is excluded without modifying Phase11F. No source-producing trial has run. Nginx syntax passed; its socket check was blocked by the sandbox and was not retried. Live capture privilege and client/server interoperability remain Phase12B gates.

The manifest hashes protocol files, helper/analysis code, frozen rule inputs and implementation dependencies. Verify with campaign_preflight.protocol.verify_freeze before any future collection. Regenerate deterministically using PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase12a_freeze.py; this reads existing custody files only and does not run sensor or network actions.

LOCAL_MODEL_DECISION=STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR=NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS=0
ATTACK_EXECUTION=0
CONTAINMENT_ACTIONS=0
NEW_TELEMETRY_COLLECTION=0
CAMPAIGN_TRIALS_EXECUTED=0
''')
 doc('phase12b_handoff.md','''# Phase12B handoff — execution not authorized here
Verify campaign_integrity_manifest.json and frozen Phase11F rule hash before preparing any new capture. Verify installed script hashes/tool build capabilities and loopback ownership; stop on changes. Use the frozen isolated sensor overlay and private service recipes in capture_protocol.md. Confirm authorized capture permissions without changing system capabilities automatically. Create session-local certificate/key and independent action journal; record their hashes before any detector review.

Run the ten separately labeled smoke actions in a separate smoke capture only after Phase12B authorization. All five source-family gates must pass. QUIC missing SNI or unavailable interoperability stops primary execution; do not silently drop QUIC to obtain a four-family result. Then freeze actual session identity and endpoint receipts, execute the 50-trial predeclared order with the replacement policy, close/hash capture and journal, and run the frozen bounded detector and offline trial analysis. Keep background observations unlabeled. Deliver failure-stage counts and RULE_EXPECTATION_CONCORDANCE, not attack-detection efficacy.
''')
 # capture_protocol.md is a hand-authored frozen recipe, not generated commands executed here.
 custody_result=custody()
 history=json.loads(subprocess.check_output(['git','show','6df75f89c93442a9a80fe657177224d1df452462:experiments/phase11f/zeek_native_detection_contracts_v1/rule_set_integrity.json'],text=True))
 assert history['rule_set_sha256']==RULE_HASH
 tracked=subprocess.check_output(['git','ls-files','src/evidence_first_soc'],text=True).splitlines()
 inputs=[ROOT/p for p in tracked]+list((ROOT/'src/evidence_first_soc/campaign_preflight').glob('*.py'))+[Path(__file__),ROOT/'tests/test_phase12a_protocol.py']+list(OUT.rglob('*'))+[ROOT/p for p in history['files']]
 files={str(p.relative_to(ROOT)):filehash(p) for p in sorted(set(inputs)) if p.is_file() and p.name!='campaign_integrity_manifest.json' and '__pycache__' not in str(p)}
 write('campaign_integrity_manifest.json',dict(version=VERSION,baseline='6df75f89c93442a9a80fe657177224d1df452462',files=files,CAMPAIGN_PROTOCOL_HASH=sha(files),rule_set_sha256=RULE_HASH,base_routing_policy_hash=policy_binding(),sensor_overlay_sha256=filehash(OUT/'assets/campaign.zeek'),capture_protocol_sha256=filehash(OUT/'capture_protocol.md'),mapping_version=MAPPING,source_custody=custody_result,historical_tags=subprocess.check_output(['git','show-ref','--tags'],text=True).splitlines(),execution_counters={k:0 for k in ['EXPERIMENTAL_PROVIDER_CALLS','ATTACK_EXECUTION','CONTAINMENT_ACTIONS','NEW_TELEMETRY_COLLECTION','CAMPAIGN_TRIALS_EXECUTED']},freeze_scope='All file bytes listed; manifest self excluded; canonical sorted compact ASCII JSON file-hash map is protocol hash. Installed sensor script hashes are bound transitively through assessment. Runtime session values separately sealed before Phase12B detector inspection.'))
 print(json.dumps(dict(CAMPAIGN_PROTOCOL_HASH=sha(files),trials=len(ts),custody='PASS')))
if __name__=='__main__':build()
