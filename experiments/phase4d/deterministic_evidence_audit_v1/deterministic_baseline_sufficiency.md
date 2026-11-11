# Deterministic baseline sufficiency

The comparison is against the investigative requirement ledger, not model fluency or responses. SATISFIED means the required fact is exposed; PARTIALLY_SATISFIED means a lossy representation; UNSATISFIED means source/deterministic material exists but is not shown or not selected; NOT_POSSIBLE_FROM_AVAILABLE_EVIDENCE means the needed fact/relation cannot be settled from the frozen evidence. These categories do not penalize a cautious baseline for refusing to invent unknown facts.

Case dispositions are qualitative: MOSTLY_SUFFICIENT means core selected observations, hypotheses, weakening and uncertainty are usable despite identity/grouping/order presentation limits. HAS_MEANINGFUL_INFORMATION_GAP means potentially relevant source observations are hidden by selection. No aggregate score or fraction threshold is used.

| Case | Disposition | Primary limitation | Satisfied | Partial | Unsatisfied | Not possible |
| --- | --- | --- | --- | --- | --- | --- |
| [clear_sequence](evidence_lineage/evaluation_capability_clear_sequence.json) | BASELINE_MOSTLY_SUFFICIENT | PRESENTATION | 21 | 4 | 11 | 8 |
| [missing_link](evidence_lineage/evaluation_capability_missing_link.json) | BASELINE_HAS_MEANINGFUL_INFORMATION_GAP | EVIDENCE_SELECTION | 7 | 1 | 10 | 5 |
| [competing](evidence_lineage/evaluation_capability_competing.json) | BASELINE_MOSTLY_SUFFICIENT | PRESENTATION | 13 | 2 | 4 | 6 |
| [request_only](evidence_lineage/evaluation_capability_request_only.json) | BASELINE_MOSTLY_SUFFICIENT | PRESENTATION | 9 | 1 | 2 | 7 |
| [weakening](evidence_lineage/evaluation_capability_weakening.json) | BASELINE_MOSTLY_SUFFICIENT | PRESENTATION | 13 | 3 | 6 | 6 |
| [clock_ambiguity](evidence_lineage/evaluation_capability_clock_ambiguity.json) | BASELINE_HAS_MEANINGFUL_INFORMATION_GAP | EVIDENCE_SELECTION | 8 | 1 | 8 | 6 |

Clear_sequence preserves the hard process/connection link, session context, request token, competing explanations and missing file/outcome requirements. It does not establish retrieval completion; the URL is not proven to resolve to the recorded IP. Source authentication success is indirectly represented by an edge, not a normalized auth_success fact.

Missing_link's process-only baseline cannot expose the observed connection or the below-threshold host/time contrast. Clock_ambiguity's network-only baseline cannot expose the other clock/host's process observation. Both are adequate only for their narrower delivered singletons, not the entire frozen source task context.

Competing preserves the process/network link and administration/maintenance hypotheses, with authorization/context unavailable. Request_only explicitly distinguishes retrieval-request text from outcome and lists network/file/outcome gaps. Weakening retains failed-authentication contradiction and session context without asserting successful authentication; its unresolved username identity and touching timestamp intervals require caution.

Architecture: evidence selection is the principal two-case limitation. Deterministic reasoning already distinguishes hard/soft links and failed support. Hypothesis-category coverage is not predicate-level proof, and verified outcome is deliberately unsupported. Presentation: exact identity basis, why-created/joined explanations, pairwise temporal conclusions, and some source discriminator fields are not fully exposed. Source-data limits apply to all six. No residual semantic deficit requiring a model is established.

Every row-level judgment, event ID, edge ID and explanation is in information_availability_matrix.json; linked reports contain the exact baseline file paths and full hypotheses/relationships. Aggregate requirement counts intentionally include overlapping tasks and per-hypothesis missing slots.

| Availability | Requirements |
| --- | --- |
| AVAILABLE_AND_PRESENTED | 71 |
| AVAILABLE_BUT_NOT_IN_CASE | 14 |
| AVAILABLE_BUT_NOT_PRESENTED | 27 |
| NOT_AVAILABLE_IN_SOURCE | 34 |
| PRESENT_BUT_LOSSILY_REPRESENTED | 12 |
| SEMANTICALLY_UNRESOLVED | 4 |
