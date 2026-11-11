"""Reproducible source-relation consumer inventory; no telemetry input."""
import json
import subprocess
from pathlib import Path
from evidence_first_soc.source_aware.consumers import ALLOWLISTS,SOURCE_RELATIONS
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'experiments/phase11d/source_aware_rules_connection_views_v1'
GROUPS={
 'case_builder':('core membership; new gateway denies source relations',
  'case_builder/__init__.py temporal_graph/cases.py correlation/policies.py correlation/historical_v3/cases.py'),
 'context_selector':('historical graph-only retrieval/ranking; separate indexed source lookup',
  'investigation/context.py temporal_graph/context.py'),
 'next_evidence_and_claim_generator':('historical requirements/claims unchanged; source availability and claims are separate',
  'investigation/reasoning.py'),
 'claim_evidence_validation':('historical typed predicates and bound packets; source claims have a new closed predicate contract',
  'investigation/validation.py claim_validation/context.py claim_validation/graph.py'),
 'progressive_disclosure_and_analyst_renderer':('historical case broker/snapshot guards; separate connection navigation',
  'investigation/broker.py investigation/view.py history/navigation.py history/cli.py temporal_graph/artifacts.py correlation/historical_v3/artifacts.py'),
 'packet_consumers':('typed packet serialization/proposal validation/diagnostics; no provider transport executed',
  'temporal_graph/interface.py temporal_graph/packet.py correlation/packet.py correlation/historical_v3/interface.py model_eval/packet.py model_eval/broker.py model_eval/contracts.py model_eval/validation.py model_eval/indexed_validation.py input_budget_v2/diagnosis.py'),
 'graph_producers_and_contracts':('historical relation/node unions exclude source-reference types',
  'correlation/__init__.py correlation/historical_v3/builder.py correlation/historical_v3/models.py temporal_graph/models.py'),
 'phase11c_source_layer':('unchanged source-specific index and sensor-report claim contracts; no incident API','zeek_native/layer.py'),
 'phase11d_source_consumers':('runtime require_relation, scoped membership checks and case gateway; no incident promotion','source_aware/views.py source_aware/consumers.py'),
}


def main():
    rows=[]
    for component,(purpose,paths) in GROUPS.items():
        source=component.startswith(('phase11c','phase11d'))
        rows.append(dict(component=component,paths=['src/evidence_first_soc/'+p for p in paths.split()],purpose=purpose,
            source_link_relations='explicit source-only consumers' if source else 'DENIED',
            hard_evidence_relations=not source,soft_correlation_relations=not source,
            enforcement='per-consumer allowlist and typed source reference' if source else 'unchanged closed historical schema; no source-graph injection'))
    scan=subprocess.check_output(['rg','-l',r'\.edges|relation_type|supporting_event_ids|hard_relations|ref_id',
        'src/evidence_first_soc','--glob','*.py'],cwd=ROOT,text=True).splitlines()
    covered={p for r in rows for p in r['paths']}
    assert set(scan)<=covered,sorted(set(scan)-covered)
    result=dict(version='source-consumer-boundaries/1.0.0',components=rows,
        explicit_allowlists={k:sorted(v) for k,v in ALLOWLISTS.items()},source_relations=sorted(SOURCE_RELATIONS),
        source_relations_allowed_for_case_membership=[],
        audit_scan=dict(pattern='.edges | relation_type | supporting_event_ids | hard_relations | ref_id; plus navigation review',files=sorted(scan),all_hits_classified=True),
        risk='Historical policies contain generic any-hard-edge grouping. Do not extend their schemas to source relations without a separately versioned gateway/policy.',
        enforcement_scope='Successor source consumers enforce allowlists; historical modules use unchanged disjoint schemas and receive no augmented graph. Historical functions are not retroactively patched.')
    (OUT/'consumer_relation_audit.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print('Consumer relation audit: PASS; '+str(len(scan))+' matching modules classified.')


if __name__=='__main__':main()
