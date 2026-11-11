# Architecture decision

Accept BOUNDED_WHOLE_HISTORY_ZEEK_V1 for this native Zeek execution profile with PASS_WITH_LIMITATIONS. Keep all historical executors and their 10,000-event guard unchanged. Reuse local SQLite for the immutable source inventory and bounded mutable graph/routing/case state. No external service is needed.

Global ordered indexes and immutable anchors precede final decisions. The SQL case journal replays revisions without retaining the full journal in Python. SOURCE, ENTITY and PROVENANCE edges are excluded from incident-hard union. Soft support retains the Phase-7 threshold, host safeguard, immutable anchors and bridge/ambiguity vetoes. Separate typed graph node/edge identities bind the complete native snapshot and implementation; they are not historical identifiers.

The current native profile has no applicable endpoint rules, endpoint execution identities or external rarity history. Zero weighted signals and no hard anchors follow from those contracts, not a shortcut based on observed routing results. New applicable rules or mixed endpoint inputs require a separately validated global predicate/window profile; this executor fails closed instead of claiming support. Native partial-quality binding is versioned explicitly and does not reinterpret Phase 11D's fixed-quality comparison.

Whole-history core execution is now evaluated within the laboratory envelope. General context ranking, exhaustive claim generation, automatic operational escalation, arbitrary future workloads, detection efficacy and robust mid-stage resume are not established. RSS samples may miss brief stage-local peaks; overall process high-water and the independent supervisor enforce the cap. SQLite unlinked temporary-file peaks are not measured.

Exactly one next direction: ADD_SOURCE_APPROPRIATE_ZEEK_DETECTION_RULES. Current contracts produce no applicable Zeek evaluations; capacity alone cannot make those endpoint-only rules useful to the native observations. A future task should specify source-appropriate deterministic contracts and synthetic positive/negative tests before any efficacy evaluation.
