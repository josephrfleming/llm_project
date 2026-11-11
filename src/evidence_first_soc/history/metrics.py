"""Validation-only episode metrics and deterministic ranking ablations."""
from collections import Counter
from math import comb

ABLATIONS = {'FULL_CURRENT_RANKING': (), 'WITHOUT_TEMPORAL_COMPONENT': ('nominal_time_neighborhood',),
 'WITHOUT_SHARED_ENTITY_COMPONENT': ('shared_scoped_identity',), 'WITHOUT_HYPOTHESIS_REQUIREMENT_COMPONENT': ('expected_category',),
 'WITHOUT_CONTRADICTION_COMPONENT': ('weakening',)}


def selection(entries, budget, ablation='FULL_CURRENT_RANKING', per_category=10):
    removed=ABLATIONS[ablation]
    ranked=sorted(entries,key=lambda e:(-sum(v for k,v in e.ranking_components.items() if k not in removed),e.event_id))
    selected=[]; deferred=[]; counts=Counter()
    for e in ranked:
        if len(selected)>=budget or any(counts[r]>=per_category for r in e.retrieval_reasons): deferred.append(e.event_id)
        else: selected.append(e.event_id); counts.update(e.retrieval_reasons)
    return selected,deferred


def quality(cases, ledger):
    truth={r['event_id']:r['episode_id'] for r in ledger}
    populations=Counter(truth.values()); predicted=Counter(); associated=0; correct=0; purities=[]; splits=Counter()
    for c in cases:
        counts=Counter(truth[i] for i in c.member_event_ids)
        associated+=comb(len(c.member_event_ids),2)
        correct+=sum(comb(n,2) for n in counts.values())
        purities.append(max(counts.values())/len(c.member_event_ids))
        for ep,n in counts.items(): predicted[ep]=max(predicted[ep],n); splits[ep]+=1
    actual=sum(comb(n,2) for n in populations.values())
    return dict(events=len(truth),cases=len(cases),true_positive_pairs=correct,predicted_pairs=associated,true_pairs=actual,
        pairwise_precision=correct/associated if associated else None,pairwise_recall=correct/actual if actual else None,
        case_purity=sum(purities)/len(purities),episode_completeness={ep:predicted[ep]/n for ep,n in populations.items() if not ep.startswith('background-')},
        over_merge_count=sum(len({truth[i] for i in c.member_event_ids})>1 for c in cases),
        over_split_count=sum(n>1 for n in splits.values()),over_split_excess_cases=sum(n-1 for n in splits.values()))


def contextual(case, entries, ledger, selected):
    by_id={r['event_id']:r for r in ledger}; core=set(case.member_event_ids)
    episodes={by_id[i]['episode_id'] for i in core}
    relevant={i for i,r in by_id.items() if r['episode_id'] in episodes and i not in core}
    available={e.event_id for e in entries}; shown=set(selected)
    required={i for i in relevant if by_id[i]['task_required']}
    return dict(core_events=len(core), relevant_contextual_events_in_history=len(relevant),relevant_contextual_events_available=len(relevant&available),
        relevant_contextual_events_selected=len(relevant&shown),irrelevant_contextual_events_selected=len(shown-relevant),
        relevant_retention=len(relevant&shown)/len(relevant) if relevant else None,
        task_required_available=len(required),task_required_retained=len(required&shown),deferred_contextual_events=len(available-shown))


def next_judgment(suggestion, case, full_ledger, events, event_index):
    from evidence_first_soc.temporal_graph.hypotheses import CATEGORY
    by_id={r['event_id']:r for r in full_ledger}; episodes={by_id[i]['episode_id'] for i in case.member_event_ids}
    cat=suggestion.evidence_category
    matches=[r for r in full_ledger if r['episode_id'] in episodes and (CATEGORY.get(events[r['event_id']].event_type)==cat or
        cat=='COMMAND_SEMANTICS' and 'command_line' in events[r['event_id']].facts)]
    later=[r['event_id'] for r in matches if r['event_index']>=event_index]
    now=[r['event_id'] for r in matches if r['event_index']<event_index]
    # Category presence establishes potential evidence utility, never verifies outcome/identity.
    if matches:
        status='REDUNDANT' if set(now)&set(case.member_event_ids) else 'USEFUL_AVAILABLE'
        reason='same synthetic episode category already in core' if status=='REDUNDANT' else 'same episode category observed now or later; linkage still requires verification'
    elif cat in ('CLOCK_CALIBRATION','STABLE_IDENTITY','PROCESS_NETWORK_BINDING','PROVENANCE_REPAIR'):
        status='CANNOT_DETERMINE'; reason='episode labels do not certify clock calibration, identity proof, binding sufficiency or raw repair'
    elif suggestion.related_hypothesis_ids:
        status='USEFUL_NOT_AVAILABLE'; reason='registered hypothesis requirement; category absent from episode telemetry'
    else:
        status='CANNOT_DETERMINE'; reason='no independent ledger support for utility'
    return dict(category=cat,classification=status,reason=reason,exists_later=bool(later),later_event_ids=later,
        current_matching_event_ids=now,evidence_category_unavailable=not matches,
        distinguishes_or_strengthens='potential category support' if matches or suggestion.related_hypothesis_ids else 'not established')
