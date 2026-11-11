# Architecture decision

`RECOMMENDED_SYSTEM_DIRECTION = REPAIR_CASE_SELECTION_FIRST`

The smallest justified next step is to design and validate a bounded investigation-context selection contract that makes omitted but potentially relevant source records discoverable while preserving case membership. Missing_link already has external soft edges; clock_ambiguity needs an explicit source/session inventory because no graph link establishes a relationship. Keep the threshold 4 and host-scoped identities. A repair should expose what was omitted and why, rather than silently merging singletons. No repair is implemented in this audit.

Evidence: [omission analysis](omission_analysis.md) cites the exact two omitted event IDs and grouping edges; all six complete replay reports and the requirement matrix show a selection gap in two cases and primarily presentation limits in four. `local_pilot/preflight.py:prepare_artifacts` selects largest case, ties by case_id. This is not an investigation-scope completeness contract. Claims about a production solution remain bounded: these tiny fixtures justify discoverability, not arbitrary expansion over a global event store.

After that bounded contract, build the compact deterministic analyst view described in analyst_case_view_spec.md, using existing facts, relationships, hypotheses and provenance. Surface grouping explanations and stable raw links; render pairwise ordering without flattening clock uncertainty. Then refine typed claim support and missing-evidence/query capability only for demonstrated SOC needs. Do not add graph relations just to join these fixtures or create a harder model task.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`
`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`
`FUTURE_MODEL_RESEARCH_CANDIDATE = NONE_ESTABLISHED`
`PROVIDER_CALLS = 0`

These conclusions do not revise any Phase-4C judgment. Its 0 useful new hypotheses, 0 useful new contradictions and 0/20 useful next-evidence requests remain frozen. A future model study requires a separately motivated, material semantic/reasoning gap after evidence-selection and presentation limits are excluded, plus separate authorization. No such study is authorized here.

## Validator architectural lessons

Phase-4C `experiments/phase4c/local_model_review_v1/architecture_assessment.md` and `decision_report.md` establish schema-valid outputs with grounding/citation problems. Preserve original typed metrics and prose review; namespace mismatches are not automatically fabricated events. The existing validator in `src/evidence_first_soc/model_eval/validation.py` checks typed predicates, with prose and usefulness explicitly outside its authoritative scope.

- Schema validity != evidentiary validity. Validate types and contract first, then check actual evidence predicates and claim support.
- Valid identifier syntax != existing evidence. Resolve typed namespaces against the exact case/snapshot, verify subject/citation relevance, hashes and source lineage. Stable syntax alone is insufficient.
- Model inference != observation. The same applies to human inference and deterministic derived claims: origin and epistemic status remain separate from sensor observation and from influenceability.

Apply case/revision/snapshot binding, existence, provenance/hash validation, support-category and subject relevance, contradiction preservation, missing-evidence gates, temporal/identity assumptions and no-outcome-promotion rules to future human-entered, deterministic and model claims alike. Human-entered external context needs an explicit provenance-bearing context record; human origin does not waive grounding. Deterministic claims additionally bind rule/version and replay; model claims retain model-origin metadata. Do not promote any origin based on fluent explanatory text.

Query validation must additionally check executable selectors, field permissions, catalog membership, scope and availability; `valid_scope` alone is not enough. Distinguish ALREADY_SUPPLIED, NOT_AVAILABLE, NOT_PERMITTED and ambiguous requests. These are evidence-broker invariants, not LLM-only rules. Future semantic review of narrative remains separate from the currently validated predicate subset; this task neither broadens validator guarantees nor edits it.

One concrete consistency gap is independent of claim origin: the clear_sequence source has EventID 4624 and the graph has USER_AUTHENTICATED_TO_HOST, but the normalizer supplies no auth_success fact, which the Phase-4 success predicate requires. Failure is recognized through hypothesis contradictions. A later shared, source-backed authentication-outcome binding would align these consumers without changing the frozen judgments. See claim_evidence_graph_gap_analysis.md and the clear_sequence lineage authentication record; this is a deterministic representation/validator limitation, not a model-research candidate.
