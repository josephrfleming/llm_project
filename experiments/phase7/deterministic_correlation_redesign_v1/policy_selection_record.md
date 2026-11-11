# Frozen selection

Eligible: development pairwise precision >= 0.02, recall >= 0.70, mean episode completeness >= 0.70, over-merges <= half baseline, fragmentation <= baseline + 12, relevant noncore context availability >= 0.65; maximum core <= half baseline. Among eligible: lowest over-merges, then highest pairwise F1, then highest completeness, then fewer cases, then policy name. If none eligible: no policy accepted; evaluate at most the highest-recall candidate satisfying precision and over-merge gates as a frozen failure probe. No held-out retuning.

```json
{
  "selected_policy": "ANCHOR_GATED_SOFT_PROMOTION",
  "development_accepted": true,
  "eligible_policies": [
    "ANCHOR_GATED_SOFT_PROMOTION",
    "MULTI_SIGNAL_PROMOTION"
  ],
  "criterion": "Eligible: development pairwise precision >= 0.02, recall >= 0.70, mean episode completeness >= 0.70, over-merges <= half baseline, fragmentation <= baseline + 12, relevant noncore context availability >= 0.65; maximum core <= half baseline. Among eligible: lowest over-merges, then highest pairwise F1, then highest completeness, then fewer cases, then policy name. If none eligible: no policy accepted; evaluate at most the highest-recall candidate satisfying precision and over-merge gates as a frozen failure probe. No held-out retuning.",
  "development_results_sha256": "21084df0197b899cbdbce5112670fe9f7bad8b231316656ad00f2416919c459a",
  "heldout_manifest_sha256": "d01175c0f637700f367141927e810ada5e1542b39187c48dfaef683b128471fb"
}
```

Held-out metrics have not been computed. No further candidate changes are allowed.
