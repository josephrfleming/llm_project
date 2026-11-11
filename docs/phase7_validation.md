# Phase-7 validation: deterministic correlation redesign V1

Selected **ANCHOR_GATED_SOFT_PROMOTION** using development histories only. A separately frozen ten-history, 4,869-event held-out suite was evaluated with this one candidate. No provider calls, model inference, training, or response actions occurred.

PHASE_6_CORRELATION_BASELINE = HIGH_RECALL_LOW_PRECISION  
PRINCIPAL_FAILURE = WEAK_LINK_ACCUMULATION

SOFT EVIDENCE MAY JUSTIFY CONTEXTUAL VISIBILITY WITHOUT JUSTIFYING CORE CASE MEMBERSHIP.

## Diagnosis before implementation

All 36 historical over-merges and five fragmentations were reproduced before changing policy. Over-merge roots: {'MULTIPLE_WEAK_SIGNALS_ACCUMULATED': 35, 'SHARED_DESTINATION_BRIDGE': 1}. Fragmentation roots: {'IDENTITY_SAFEGUARD': 2, 'INSUFFICIENT_SOFT_SUPPORT': 2, 'SOURCE_TELEMETRY_LIMITATION': 1}. The cross-clock fixture has no shared identity to construct an event pair; clock uncertainty is secondary, not proof that calibration alone would join it. PID-reuse episodes lack lifetime evidence. Remaining weak network observations do not meet the historical grouping threshold.

Historical over-merge count includes joins involving unique benign-background labels. Only one historical case joins multiple attack episodes; the much larger pairwise error includes benign-to-benign false associations. Original Phase-6 results and metric definitions remain unchanged. Diagnostic reference tables retain exact edges, weights, hardness, assumptions, raw references, times, shared entities, bridges, articulation points, and a spanning-tree certificate defining the actual transitive path between any two joined labels.

## Development results

| Policy | Precision | Recall | F1 | Over-merges | Fragments | Mean completeness | Max core |
|---|---:|---:|---:|---:|---:|---:|---:|
| ANCHOR_GATED_SOFT_PROMOTION | 65.8564% | 97.1643% | 78.5040% | 2 | 5 | 84.9673% | 44 |
| BRIDGE_VETO | 100.0000% | 4.5872% | 8.7719% | 0 | 7 | 74.5867% | 4 |
| CURRENT_BASELINE | 0.4513% | 97.1643% | 0.8985% | 36 | 5 | 84.9673% | 409 |
| HARD_BACKBONE | 100.0000% | 2.4187% | 4.7231% | 0 | 13 | 64.2734% | 3 |
| MULTI_SIGNAL_PROMOTION | 28.1469% | 97.1643% | 43.6493% | 2 | 5 | 84.9673% | 72 |

The frozen eligibility gates consider recall, precision, completeness, fragmentation, over-merges, context recovery, and maximum size. Tie-breaking uses over-merges, F1, completeness, then analyst case count. HARD_BACKBONE and BRIDGE_VETO achieve perfect precision but only 2.42% and 4.59% recall; they are rejected as reconstruction failures. This is precision through excessive separation, even though a macro-average completeness measure partly hides the damage to dense episodes. CURRENT_BASELINE exhibits RECALL_BY_OVERMERGE.

Selected development purity is 99.9940%; completeness is 84.9673%. Exact recoveries increase from 8 to 10 of 17 episodes. Case count increases from 4,692 to 6,244; median core size remains one. Weak-only bridges fall from 1539 to 85 (94.48%). Benign events absorbed into attack cores fall from 68 to 16.

## Held-out result

Precision 63.3886%; recall 94.5774%; F1 75.9040%. There are 2 over-merges, 10 fragmented episodes, and 18 exact recoveries among 30 episodes. Mean completeness 82.9630%; case purity 99.9912%. Maximum/median core size 44/1; 4,747 cases. No case joins multiple attack episodes. 18 benign events still enter attack cores, and 90 accepted weak bridges remain.

These are synthetic engineering results, not detection accuracy or a production-generalization claim. The held-out generator changes seeds, identity namespaces, timing, arrival order, and scenario combinations but reuses source-template semantics. The suite tests cross-host confounding and unbound cross-sensor episodes, not a positive source-proven cross-host attack chain. A snapshot replay compatibility repair was followed by an identical-policy rerun; first-pass and corrected quality metrics are equal and recorded. No held-out metric was used to tune a criterion.

## Context preservation

No same-episode event was removed from a selected development or held-out core relative to its baseline episode-containing core (zero relevant core-to-context movements); the redesign removes false associations. Rejected attachments still carry explicit contextual reasons and provenance. Across development, 510,554 directional former-core associations become noncore, 12,432 remain automatically contextual, and all 1,672 affected events remain raw-snapshot addressable. Transitive false associations without direct relevance are not automatically added to every envelope.

Relevant noncore automatic context recall is 36/53 = 67.92% in development and 72/106 = 67.92% held out. Every available relevant contextual record was actually retrieved through the raw broker. Context-entry raw-reference coverage is 100%; automatic context recovery is not complete.

Budget follow-up, after policy selection, retains the existing ranking. Development budgets: `{"10": {"deferred_contextual_events": 249283, "irrelevant_contextual_events_selected": 61840, "relevant_contextual_events_selected": 36}, "20": {"deferred_contextual_events": 249283, "irrelevant_contextual_events_selected": 61840, "relevant_contextual_events_selected": 36}, "40": {"deferred_contextual_events": 249283, "irrelevant_contextual_events_selected": 61840, "relevant_contextual_events_selected": 36}, "5": {"deferred_contextual_events": 280004, "irrelevant_contextual_events_selected": 31119, "relevant_contextual_events_selected": 36}}`. Held-out budgets: `{"10": {"deferred_contextual_events": 423923, "irrelevant_contextual_events_selected": 47121, "relevant_contextual_events_selected": 72}, "20": {"deferred_contextual_events": 423743, "irrelevant_contextual_events_selected": 47301, "relevant_contextual_events_selected": 72}, "40": {"deferred_contextual_events": 423743, "irrelevant_contextual_events_selected": 47301, "relevant_contextual_events_selected": 72}, "5": {"deferred_contextual_events": 447418, "irrelevant_contextual_events_selected": 23638, "relevant_contextual_events_selected": 60}}`. Cleaner cores do not solve irrelevant contextual inclusion. No ranking weights or ablations were tuned in Phase 7. All-case budget sweeps use direct context retrieval without additional derived hypotheses; full hypothesis-aware investigation is measured separately. Changes in case population and this scope prevent treating the Phase-6 and Phase-7 context totals as a ranking-only causal comparison.

## Performance and next direction

Same 5,000-event fixture: unchanged routing 42.42s, historical graph construction 2.82s, historical grouping 0.334s. Selected grouping 0.358s plus anchor binding 0.087s. Largest-core investigation on this scale: 213.20s versus Phase-6 reported maximum 207.60s. Scope differs: Phase 7 measures the largest revised core; Phase 6 reported a maximum across episode-intersecting cases. Peak measured RSS 1.46 GiB; warm-cache, serial measurements are descriptive, not capacity guarantees. Context-all-case sweeps and profiled medium routing are recorded separately.

OPTIMIZE_ROUTING_NEXT. The measured routing profile locates the retained bottleneck in `routing.engine.native_temporal -> correlation.correlate`, particularly `combinations(events, 2)`. Also index the second all-pairs authentication scan, repeated event-population scans, and per-event signal filtering. Phase 8 should use entity posting lists, sorted sensor/time windows, parent-GUID lookup, keyed count windows, and event-to-signal postings. Require exact candidate/signal/output parity, including source scopes, absent timestamps, ties, window boundaries, and PID reuse. Do not broaden identity semantics. No routing rewrite was performed here. Noisy context ranking remains a separate follow-up.

## Replay and validation

The original temporal implementation is byte-preserved in `correlation/historical_v3`; the historical tag remains authoritative. New CLI graphs default to the selected policy; explicit CURRENT_BASELINE and saved snapshots retain historical grouping. Operational graphs never contain synthetic truth. Binding artifacts identify policy version, graph version, history snapshot, and ledger version.

Run `.venv/bin/pytest -q` and `.venv/bin/python scripts/phase7_integrity.py --post-commit`. For independent reproduction use a disposable checkout at the starting commit plus this implementation, remove only the newly generated Phase-7 outputs there, then run `phase7_diagnose.py`, `phase7_freeze.py`, `validate_phase7.py development`, `validate_phase7.py heldout`, and `phase7_followup.py`. Diagnostic regeneration is offline; routing is intentionally expensive. Do not overwrite the frozen suite or selection in this checkout. The final integrity manifest binds artifacts and implementation and checks all historical experiment/fixture bytes.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE  
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET  
PROVIDER_CALLS = 0
