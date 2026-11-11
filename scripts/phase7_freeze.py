"""Prospective split and tradeoff freeze. Does not evaluate any policy."""
import copy, importlib.util, json, random, hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
from phase7_diagnose import OUT, write
ROOT=Path(__file__).resolve().parents[1]
CONFIG=[('A','E'),('B','H'),('C','D'),('E','I'),('F','J'),('G','H'),('B','C'),('D','E'),('I','J'),('A','F','G')]
CRITERION='Eligible: development pairwise precision >= 0.02, recall >= 0.70, mean episode completeness >= 0.70, over-merges <= half baseline, fragmentation <= baseline + 12, relevant noncore context availability >= 0.65; maximum core <= half baseline. Among eligible: lowest over-merges, then highest pairwise F1, then highest completeness, then fewer cases, then policy name. If none eligible: no policy accepted; evaluate at most the highest-recall candidate satisfying precision and over-merge gates as a frozen failure probe. No held-out retuning.'
def main():
    manifest=OUT/'heldout_generation_manifest.json'
    if manifest.exists(): raise ValueError('held-out suite already frozen')
    all_truth=[]; histories=[]
    for j,templates in enumerate(CONFIG):
        hid=f'HELDOUT_{j:02d}'; seed=7102026+j*7919; rng=random.Random(seed); records=[]; truth=[]
        for k,scenario in enumerate(templates):
            spec=importlib.util.spec_from_file_location('isolated_fixture',ROOT/'src/evidence_first_soc/history/fixtures.py'); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            module.SEED=seed+k*313; module.SCALES={'HELDOUT':180+j*11}; module.BASE=datetime(2026,3,10+j,tzinfo=timezone.utc)
            rs,ts=module.generate(scenario,'HELDOUT')
            offset=rng.randrange(0,40)
            for (source,raw),label in zip(rs,ts):
                row=copy.deepcopy(raw)
                # Rewrite native identities consistently within a component; confounders remain shared.
                if source=='sysmon':
                    row['Computer']=f'eval-{j}-{k}-'+row['Computer']; d=row['EventData']
                    for field in ('MachineGuid','BootId','ProcessGuid','UserSid','TargetUserSid','LogonId','TargetLogonId'):
                        if field in d: d[field]=f'ev-{seed}-{k}-'+str(d[field])
                    for field in ('User','TargetUserName'):
                        if field in d: d[field]=f'admin-{j%3}'
                    d['UtcTime']=(datetime.fromisoformat(d['UtcTime'])+timedelta(seconds=offset+rng.choice([0,0,1,2]))).isoformat()
                elif 'timestamp' in row: row['timestamp']=(datetime.fromisoformat(row['timestamp'])+timedelta(seconds=offset)).isoformat()
                elif 'ts' in row: row['ts']+=offset
                # Rotate the common network destination consistently; no embedded episode tags.
                def rewrite(obj):
                    if isinstance(obj,dict): return {key:rewrite(v) for key,v in obj.items()}
                    if isinstance(obj,str): return obj.replace('203.0.113.10',f'198.51.100.{100+j}').replace('cdn.example.invalid',f'eval{j}.example.invalid')
                    return obj
                row=rewrite(row); records.append((source,row))
                label=dict(label,history_id=hid,episode_id=f'{"background" if label["benign_background"] else "episode"}-{k}-{label["episode_id"]}',event_id=None)
                label['intended_episode_membership']=label['episode_id']; truth.append(label)
        order=list(range(len(records))); rng.shuffle(order)
        records=[records[i] for i in order]; truth=[truth[i] for i in order]
        for i,((source,row),label) in enumerate(zip(records,truth)):
            row['EventRecordID' if source=='sysmon' else 'id']=str(i); label['event_index']=i
        path=OUT/'heldout'/hid; path.mkdir(parents=True)
        payload=json.dumps(records,sort_keys=True,separators=(',',':')).encode(); (path/'records.json').write_bytes(payload)
        all_truth.extend(truth); histories.append(dict(history_id=hid,seed=seed,templates=templates,events=len(records),records=str((path/'records.json').relative_to(OUT)),sha256=hashlib.sha256(payload).hexdigest()))
    write('heldout_ground_truth_ledger.json',dict(version='synthetic-heldout-ledger/7.1.0',labels=all_truth))
    write('heldout_generation_manifest.json',dict(version='heldout-suite/7.1.0',split='HELD_OUT',histories=histories,ground_truth_sha256=hashlib.sha256((OUT/'heldout_ground_truth_ledger.json').read_bytes()).hexdigest(),selection_criterion=CRITERION,selection_inputs='Phase-6 DEVELOPMENT only',frozen_before_policy_implementation=True,provider_calls=0))
    (OUT/'candidate_policies.md').write_text('''# Prospective candidate policies\n\nSOFT EVIDENCE MAY JUSTIFY CONTEXTUAL VISIBILITY WITHOUT JUSTIFYING CORE CASE MEMBERSHIP.\n\n* CURRENT_BASELINE: original weighted connected components, threshold four.\n* HARD_BACKBONE: only original hard event-event edges. Candidate support is provenance, not evidence that all candidate members are the same episode.\n* ANCHOR_GATED_SOFT_PROMOTION: immutable hard components of size at least two are anchors. A singleton needs direct same-scoped-host attachment with soft score >= 4; promoted events never become anchors.\n* MULTI_SIGNAL_PROMOTION: same immutable anchors; requires distinct HOST and TEMPORAL families directly to anchor, with score >= 3. Duplicate family instances do not add independent support.\n* BRIDGE_VETO: anchor gate plus two distinct families and an AUTH_CONTEXT or PROCESS_LINEAGE signal. Established hard components cannot merge through soft evidence; candidates with attachments to multiple anchors remain context. Cross-host soft promotion is prohibited.\n\nSpecificity: exact scoped process / host / principal identifiers HIGH; username LOW_OR_MEDIUM; destination/domain CONTEXT_DEPENDENT; temporal bucket LOW. Identity co-presence is not observed causation. Strong session/lineage edges remain soft.\n\nSelection criterion (frozen before comparisons):\n\n'''+CRITERION+'\n')
if __name__=='__main__': main()
