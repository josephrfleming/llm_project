# Prospective candidate policies

SOFT EVIDENCE MAY JUSTIFY CONTEXTUAL VISIBILITY WITHOUT JUSTIFYING CORE CASE MEMBERSHIP.

* CURRENT_BASELINE: original weighted connected components, threshold four.
* HARD_BACKBONE: only original hard event-event edges. Candidate support is provenance, not evidence that all candidate members are the same episode.
* ANCHOR_GATED_SOFT_PROMOTION: immutable hard components of size at least two are anchors. A singleton needs direct same-scoped-host attachment with soft score >= 4; promoted events never become anchors.
* MULTI_SIGNAL_PROMOTION: same immutable anchors; requires distinct HOST and TEMPORAL families directly to anchor, with score >= 3. Duplicate family instances do not add independent support.
* BRIDGE_VETO: anchor gate plus two distinct families and an AUTH_CONTEXT or PROCESS_LINEAGE signal. Established hard components cannot merge through soft evidence; candidates with attachments to multiple anchors remain context. Cross-host soft promotion is prohibited.

Specificity: exact scoped process / host / principal identifiers HIGH; username LOW_OR_MEDIUM; destination/domain CONTEXT_DEPENDENT; temporal bucket LOW. Identity co-presence is not observed causation. Strong session/lineage edges remain soft.

Selection criterion (frozen before comparisons):

Eligible: development pairwise precision >= 0.02, recall >= 0.70, mean episode completeness >= 0.70, over-merges <= half baseline, fragmentation <= baseline + 12, relevant noncore context availability >= 0.65; maximum core <= half baseline. Among eligible: lowest over-merges, then highest pairwise F1, then highest completeness, then fewer cases, then policy name. If none eligible: no policy accepted; evaluate at most the highest-recall candidate satisfying precision and over-merge gates as a frozen failure probe. No held-out retuning.
