# Decision: INDEXED_V1 under the frozen Phase-7 semantics

Accepted design: a separate versioned router replaces quadratic native discovery with entity-scoped temporal posting joins. Keep the original engine and correlate source byte unchanged. Reuse the original signal factory and predicate evaluator, retaining semantic hashes/IDs; copy the unchanged candidate assembly into the new module, with only temporal discovery, per-event signal lookup, and the implementation envelope changed. This explicit duplication avoids changing historical source-derived identities or using mutable global monkeypatching in production. Any later assembly change needs differential tests and a separately versioned semantic decision.

Do not materialize the same-host/user/nearby correlation edges that native routing discards. This is lazy evaluation of unconsumed intermediate objects, not a relation-policy change. The Phase-3 graph independently reconstructs its original relations, and exact graph equality is required. Repeated-executable membership is accelerated separately, preserving all evidence members and count-threshold semantics.

Evidence remains authoritative; indexes are owned copies with full-snapshot/code/schema/window binding and deterministic rebuild. No persistent result cache, parallel discovery, provider transport, response action or deployment is introduced. Historical CLI routing remains historical; the new `soc routing` commands explicitly select INDEXED_V1 by default and retain legacy comparison.

Post-optimization direction: **OTHER — optimize deterministic claim/evidence validation next**. The full-pipeline profile attributes roughly 220 seconds to claim validation, while rendering is about 0.23 seconds. This does not justify selecting investigation rendering as the next bottleneck. Context ranking remains a separate known quality limitation, preserved unchanged and still a candidate for subsequent scientific work. No new model experiment is justified by this computational bottleneck.

`LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE`

`FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET`

`PROVIDER_CALLS = 0`
