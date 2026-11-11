"""Render the finished experiment report from measured artifacts."""
import json, statistics
from collections import Counter
from phase7_diagnose import ROOT, OUT, write

def main():
    load=lambda n:json.loads((OUT/n).read_bytes())
    dev=load('development_policy_results.json'); held=load('heldout_results.json')['aggregate']; selected=load('selection.json')['selected_policy']; q=dev[selected]['aggregate']; base=dev['CURRENT_BASELINE']['aggregate']
    contexts=load('context_preservation_results.json'); perf=load('performance_results.json'); movement=contexts['core_to_context_movement']
    def total(rows,keys): return {key:sum(row.get(key,0) for row in rows) for key in keys}
    ctx_summary={}
    for name,rows in [('development',contexts['selected_development_all_cases']),('heldout',contexts['heldout'])]:
        r=total(rows,['relevant_noncore','relevant_noncore_available','relevant_events_moved_core_to_context','relevant_moved_events_recovered','irrelevant_context_inclusion','contextual_associations','raw_reference_count','analyst_retrieved_relevant_raw'])
        r['relevant_noncore_context_recall']=r['relevant_noncore_available']/r['relevant_noncore']; r['raw_reference_coverage']=r['raw_reference_count']/r['contextual_associations']
        r['budgets']={str(b):total([x['budgets'][str(b)] for x in rows],['relevant_contextual_events_selected','irrelevant_contextual_events_selected','deferred_contextual_events']) for b in (5,10,20,40)}; ctx_summary[name]=r
    performance=dict(baseline_large=perf['phase6_rerun'][-1],selected_large=next(r for r in perf['development'] if r['policy']==selected and r['history_id']=='HISTORY_H_LARGE_FIXTURE'),full_investigation=perf['full_investigation'],peak_rss_kib=perf['peak_rss_kib'])
    summary=dict(change_class='EVIDENCE-FIRST SOC PHASE 7 DETERMINISTIC CORRELATION REDESIGN V1',starting_head='0b79416c9d81ebefbeb2f2e309a63f3f2d66cbe7',selected_policy=selected,
        PHASE_6_CORRELATION_BASELINE='HIGH_RECALL_LOW_PRECISION',PRINCIPAL_FAILURE='WEAK_LINK_ACCUMULATION',
        overmerge_root_causes=load('phase6_overmerge_diagnosis.json')['root_cause_distribution'],fragmentation_root_causes=load('phase6_fragmentation_diagnosis.json')['root_cause_distribution'],
        development=q,heldout=held,weak_only_bridges=dict(before=base['weak_only_bridge_count'],after=q['weak_only_bridge_count'],reduction_fraction=1-q['weak_only_bridge_count']/base['weak_only_bridge_count']),
        context=ctx_summary,movement=total(movement,['former_core_noncore_associations','automatically_contextual','removed_unique_events','raw_snapshot_retrievable_unique_events']),performance=performance,
        LOCAL_MODEL_DECISION='STOP_LOCAL_MODEL_LINE',FRONTIER_COMPARATOR='NOT_JUSTIFIED_YET',PROVIDER_CALLS=0,recommended_next_direction='OPTIMIZE_ROUTING_NEXT')
    summary['starting_head']='0b79416c9d81ebefbeb2f2e309a63f3f2d66cbe7'
    interpretation={}
    for policy,row in dev.items():
        collapsed=[dict(history_id=hid,episode_id=ep,before=dev['CURRENT_BASELINE']['histories'][hid]['episode_completeness'][ep],after=v)
            for hid,h in row['histories'].items() for ep,v in h['episode_completeness'].items()
            if dev['CURRENT_BASELINE']['histories'][hid]['episode_completeness'][ep]>=.8 and v<=.5]
        interpretation[policy]=dict(flags=['PRECISION_BY_FRAGMENTATION'] if collapsed and row['aggregate']['pairwise_precision']>base['pairwise_precision'] else ['RECALL_BY_OVERMERGE'] if policy=='CURRENT_BASELINE' else [],episode_completeness_collapses=collapsed,note='Post-selection interpretation only; no modification to frozen selection inputs or policy.')
    write('policy_interpretation.json',interpretation)
    write('summary.json',summary)
    table='| Policy | Precision | Recall | F1 | Over-merges | Fragments | Mean completeness | Max core |\n|---|---:|---:|---:|---:|---:|---:|---:|\n'
    for policy,row in dev.items():
        m=row['aggregate']; table+=f"| {policy} | {m['pairwise_precision']:.4%} | {m['pairwise_recall']:.4%} | {m['pairwise_f1']:.4%} | {m['over_merge_count']} | {m['fragmented_episode_count']} | {m['episode_completeness']:.4%} | {m['maximum_core_case_size']} |\n"
    content=f'''# Phase 7: deterministic correlation redesign V1

Selected **{selected}** using development histories only. A separately frozen ten-history, {held['events']:,}-event held-out suite was evaluated with this one candidate. No provider calls, model inference, training, or response actions occurred.

PHASE_6_CORRELATION_BASELINE = HIGH_RECALL_LOW_PRECISION  
PRINCIPAL_FAILURE = WEAK_LINK_ACCUMULATION

SOFT EVIDENCE MAY JUSTIFY CONTEXTUAL VISIBILITY WITHOUT JUSTIFYING CORE CASE MEMBERSHIP.

## Diagnosis before implementation

All 36 historical over-merges and five fragmentations were reproduced before changing policy. Over-merge roots: {summary['overmerge_root_causes']}. Fragmentation roots: {summary['fragmentation_root_causes']}. The cross-clock fixture has no shared identity to construct an event pair; clock uncertainty is secondary, not proof that calibration alone would join it. PID-reuse episodes lack lifetime evidence. Remaining weak network observations do not meet the historical grouping threshold.

Historical over-merge count includes joins involving unique benign-background labels. Only one historical case joins multiple attack episodes; the much larger pairwise error includes benign-to-benign false associations. Original Phase-6 results and metric definitions remain unchanged. Diagnostic reference tables retain exact edges, weights, hardness, assumptions, raw references, times, shared entities, bridges, articulation points, and a spanning-tree certificate defining the actual transitive path between any two joined labels.

## Development results

{table}
The frozen eligibility gates consider recall, precision, completeness, fragmentation, over-merges, context recovery, and maximum size. Tie-breaking uses over-merges, F1, completeness, then analyst case count. HARD_BACKBONE and BRIDGE_VETO achieve perfect precision but only 2.42% and 4.59% recall; they are rejected as reconstruction failures. This is precision through excessive separation, even though a macro-average completeness measure partly hides the damage to dense episodes. CURRENT_BASELINE exhibits RECALL_BY_OVERMERGE.

Selected development purity is {q['case_purity']:.4%}; completeness is {q['episode_completeness']:.4%}. Exact recoveries increase from {base['exact_episode_recovery_count']} to {q['exact_episode_recovery_count']} of {q['attack_episode_count']} episodes. Case count increases from {base['cases']:,} to {q['cases']:,}; median core size remains one. Weak-only bridges fall from {base['weak_only_bridge_count']} to {q['weak_only_bridge_count']} ({summary['weak_only_bridges']['reduction_fraction']:.2%}). Benign events absorbed into attack cores fall from {base['benign_events_absorbed_into_episode_cores']} to {q['benign_events_absorbed_into_episode_cores']}.

## Held-out result

Precision {held['pairwise_precision']:.4%}; recall {held['pairwise_recall']:.4%}; F1 {held['pairwise_f1']:.4%}. There are {held['over_merge_count']} over-merges, {held['fragmented_episode_count']} fragmented episodes, and {held['exact_episode_recovery_count']} exact recoveries among {held['attack_episode_count']} episodes. Mean completeness {held['episode_completeness']:.4%}; case purity {held['case_purity']:.4%}. Maximum/median core size {held['maximum_core_case_size']}/{held['median_core_case_size']}; {held['cases']:,} cases. No case joins multiple attack episodes. {held['benign_events_absorbed_into_episode_cores']} benign events still enter attack cores, and {held['weak_only_bridge_count']} accepted weak bridges remain.

These are synthetic engineering results, not detection accuracy or a production-generalization claim. The held-out generator changes seeds, identity namespaces, timing, arrival order, and scenario combinations but reuses source-template semantics. The suite tests cross-host confounding and unbound cross-sensor episodes, not a positive source-proven cross-host attack chain. A snapshot replay compatibility repair was followed by an identical-policy rerun; first-pass and corrected quality metrics are equal and recorded. No held-out metric was used to tune a criterion.

## Context preservation

No same-episode event was removed from a selected development or held-out core relative to its baseline episode-containing core (zero relevant core-to-context movements); the redesign removes false associations. Rejected attachments still carry explicit contextual reasons and provenance. Across development, {summary['movement']['former_core_noncore_associations']:,} directional former-core associations become noncore, {summary['movement']['automatically_contextual']:,} remain automatically contextual, and all {summary['movement']['removed_unique_events']:,} affected events remain raw-snapshot addressable. Transitive false associations without direct relevance are not automatically added to every envelope.

Relevant noncore automatic context recall is {ctx_summary['development']['relevant_noncore_available']}/{ctx_summary['development']['relevant_noncore']} = {ctx_summary['development']['relevant_noncore_context_recall']:.2%} in development and {ctx_summary['heldout']['relevant_noncore_available']}/{ctx_summary['heldout']['relevant_noncore']} = {ctx_summary['heldout']['relevant_noncore_context_recall']:.2%} held out. Every available relevant contextual record was actually retrieved through the raw broker. Context-entry raw-reference coverage is 100%; automatic context recovery is not complete.

Budget follow-up, after policy selection, retains the existing ranking. Development budgets: `{json.dumps(ctx_summary['development']['budgets'],sort_keys=True)}`. Held-out budgets: `{json.dumps(ctx_summary['heldout']['budgets'],sort_keys=True)}`. Cleaner cores do not solve irrelevant contextual inclusion. No ranking weights or ablations were tuned in Phase 7. All-case budget sweeps use direct context retrieval without additional derived hypotheses; full hypothesis-aware investigation is measured separately. Changes in case population and this scope prevent treating the Phase-6 and Phase-7 context totals as a ranking-only causal comparison.

## Performance and next direction

Same 5,000-event fixture: unchanged routing {performance['baseline_large']['routing_seconds']:.2f}s, historical graph construction {performance['baseline_large']['graph_seconds']:.2f}s, historical grouping {performance['baseline_large']['grouping_seconds']:.3f}s. Selected grouping {performance['selected_large']['grouping_seconds']:.3f}s plus anchor binding {performance['selected_large']['bind_seconds']:.3f}s. Largest-core investigation on this scale: {perf['full_investigation'][-1]['seconds']:.2f}s versus Phase-6 reported maximum 207.60s. Scope differs: Phase 7 measures the largest revised core; Phase 6 reported a maximum across episode-intersecting cases. Peak measured RSS {perf['peak_rss_kib']/1024/1024:.2f} GiB; warm-cache, serial measurements are descriptive, not capacity guarantees. Context-all-case sweeps and profiled medium routing are recorded separately.

OPTIMIZE_ROUTING_NEXT. The measured routing profile locates the retained bottleneck in `routing.engine.native_temporal -> correlation.correlate`, particularly `combinations(events, 2)`. Also index the second all-pairs authentication scan, repeated event-population scans, and per-event signal filtering. Phase 8 should use entity posting lists, sorted sensor/time windows, parent-GUID lookup, keyed count windows, and event-to-signal postings. Require exact candidate/signal/output parity, including source scopes, absent timestamps, ties, window boundaries, and PID reuse. Do not broaden identity semantics. No routing rewrite was performed here. Noisy context ranking remains a separate follow-up.

## Replay and validation

The original temporal implementation is byte-preserved in `correlation/historical_v3`; the historical tag remains authoritative. New CLI graphs default to the selected policy; explicit CURRENT_BASELINE and saved snapshots retain historical grouping. Operational graphs never contain synthetic truth. Binding artifacts identify policy version, graph version, history snapshot, and ledger version.

Run `.venv/bin/pytest -q` and `.venv/bin/python scripts/phase7_integrity.py --post-commit`. For independent reproduction use a disposable checkout at the starting commit plus this implementation, remove only the newly generated Phase-7 outputs there, then run `phase7_diagnose.py`, `phase7_freeze.py`, `validate_phase7.py development`, `validate_phase7.py heldout`, and `phase7_followup.py`. Diagnostic regeneration is offline; routing is intentionally expensive. Do not overwrite the frozen suite or selection in this checkout. The final integrity manifest binds artifacts and implementation and checks all historical experiment/fixture bytes.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE  
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET  
PROVIDER_CALLS = 0
'''
    (OUT/'README.md').write_text(content)
    (ROOT/'docs/phase7_validation.md').write_text(content.replace('# Phase 7:', '# Phase-7 validation:'))
    decision='''# Architecture decision: anchored deterministic core membership

Retain the revised deterministic policy. Development over-merges decrease from 36 to two while pairwise recall and fragmentation are unchanged; the held-out result preserves useful reconstruction with imperfect precision. Do not adopt hard-backbone-only or the stronger bridge-veto candidate, whose precision hides severe recall loss. New snapshots bind the policy, graph, and source history; old snapshots execute their original grouping policy.

Soft evidence remains soft and available for contextual investigation. Preserve direct rejected attachment explanations and the raw snapshot broker. Contextual visibility is not equivalent to core membership, and automatic relevance discovery remains incomplete. Large numbers of singleton benign cases and noisy context are unresolved analyst-load costs, not evidence of perfect case boundaries.

Next direction: OPTIMIZE_ROUTING_NEXT. Preserve exact routing outputs while replacing quadratic enumeration with indexed joins in a separately scoped Phase 8. Context ranking remains a later measured problem. Real laboratory replay is still needed to test synthetic assumptions; no model comparator or dashboard is justified by this experiment.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
PROVIDER_CALLS = 0
'''
    (OUT/'architecture_decision.md').write_text(decision)
if __name__=='__main__': main()
