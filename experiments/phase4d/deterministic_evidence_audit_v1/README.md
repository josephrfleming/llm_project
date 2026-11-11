# Phase 4D deterministic evidence audit v1

The deterministic baseline retains useful observations, competing hypotheses and explicit weakening. Full-fixture investigation has meaningful context gaps in missing_link and clock_ambiguity because the frozen selector chooses only one singleton. Both omissions are expected under current policy; neither is a routing or packet event-loss bug. The smallest next step is a bounded case-selection/context repair design, preserving membership thresholds and uncertainty.

Starting HEAD: `6044b1e1732dfe78ce2e309b6f3e46f233321392`. Branch: `phase4d/deterministic-evidence-audit`. Phase-4C tag: `evidence-first-soc-phase4c-local-model-review-v1`.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`
`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`
`PROVIDER_CALLS = 0`

This is an AI-assisted exploratory engineering audit, not independent human validation or a new model evaluation. No implementation repair, UI, graph relationship, prompt, attack, fixture or evaluation-response change is included. Earlier hosted calls remain historical usage, not calls by this audit.

## Reading the evidence

- [Six complete lineage reports](evidence_lineage/) contain each source record, normalized IR, complete replayed graph, all cases, selected hypotheses, grouping explanation, precise omissions and pairwise clock comparisons. Reports use full stable IDs; native source instance IDs are absent and are not invented. Source `EventID` is a type code.
- [Requirement ledger](investigative_requirement_ledger.json) defines requirements from TaskSpec, complete source inventory and graph/hypothesis semantics. [Availability matrix](information_availability_matrix.json) gives one exclusive availability and sufficiency disposition for every requirement. These are overlapping engineering requirements, not independent statistical trials.
- [Omission analysis](omission_analysis.md), [selection audit](case_selection_audit.md) and [connectivity audit](graph_connectivity_audit.md) distinguish membership policy from investigative adequacy.
- [Baseline sufficiency](deterministic_baseline_sufficiency.md), [next evidence](deterministic_next_evidence.md), [case-view specification](analyst_case_view_spec.md), [claim graph preparation](claim_evidence_graph_gap_analysis.md), [disclosure assessment](progressive_disclosure_assessment.md) and [architecture decision](architecture_decision.md) provide the resulting design direction.
- [Integrity manifest](integrity_manifest.json) hashes every pre-existing tracked file, all historical tag objects/commits, and all audit artifacts except itself. Git records the manifest and the resulting commit; self-hashing a manifest or embedding its own commit hash is intentionally avoided.

## Reproduction

From repository root: `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python experiments/phase4d/deterministic_evidence_audit_v1/audit.py`.

The audit script only replays deterministic ingestion, normalization, graph construction, selection, hypotheses, packet and baseline in temporary stores. Socket connection attempts in replay are rejected. No provider transport is imported or called. It checks all baseline tracked bytes against starting HEAD, and reproduces all six packet/baseline files byte-for-byte. It regenerates JSON inventories and measurement tables; authored interpretations/specifications remain review artifacts. `verify.py` independently verifies manifest hashes, tags, reference membership, ledger coverage and write scope, including after commit.

Scope limits: twelve source records across six small synthetic fixtures; all are potentially relevant to their fixture-wide interpretation, no fixture supplies a verified retrieval outcome or authorization context. No population precision/recall or production adequacy claim follows. The frozen pipeline bypasses Phase-2 candidate generation; Phase-2 operational routing quality is not exercised here. This absence is part of the lineage, not an invented routing verdict.
