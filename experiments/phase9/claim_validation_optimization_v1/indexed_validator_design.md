# Indexed validator design

The validator is not merely an LLM guardrail. Deterministic, analyst-entered and future model claims share referential, provenance and epistemic checks. An origin label grants no evidence privileges.

The existing `investigation.validation` and `model_eval.validation` modules are the historical reference. Phase 9 introduces a separate `INDEXED_V1` implementation. Validation policy remains the existing typed-predicate and claim-graph policy. No new disposition, claim requirement, contradiction inference, or namespace failure is introduced.

A case/snapshot-bound `ValidationContext` is constructed once per graph-validation batch. It prepares the expanded event view, source-reference map, hard/soft edge maps, known-ID namespace union, immutable rule structure, and subject-indexed candidates for file creation, retrieval-request hypotheses, and authentication contradictions. It binds the source snapshot, packet/view hashes, graph/identity/time policy versions, case revision, validator implementation and requirement registry. No case-specific requirement result is shared across contexts.

The exact final predicate remains authoritative after candidate lookup. In particular, hard relations only expand support where the historical validator did so; file creation retains its historical hard-view predicate; authentication contradictions retain category/evidence bindings. Missing requirements use a target-indexed list of REQUIRES parents, retaining original order and duplicate parents.

Raw verification is deliberately not cached. Every event/provenance retrieval continues through the original EvidenceBroker, including metadata verification, SHA256/length/stable-ID checks, raw reads and deterministic normalization equality. A snapshot hash does not make a mutable filesystem immutable. There is no cache-hit shortcut for a previously seen path or record.

The current provenance schema is flat RawReference metadata, propagated onto nodes and edges. There is no recursive provenance object or supported claim-to-claim dependency DAG in the historical validator. We preserve those boundaries. Deep, branching and cyclic support graphs are rejection controls; adding recursive support or new cycle dispositions would change policy. No DAG memoization is claimed.

Contexts are derived, ephemeral batch objects. They reject stale bindings and close explicitly; a new snapshot, packet, policy, case revision or changed source requires a new context. Future streaming can replace affected indexes and invalidate a generation, but authoritative Phase-9 operation always rebuilds. No persistent cache, daemon, concurrency, or provider transport is introduced.

All outputs retain complete existing reason arrays and original semantic ordering. Only measurement/diagnostic records carry implementation metadata. The semantic projection was written before implementation: canonical sorted-key JSON of entire inputs and outputs, preserving array order. Historical files remain byte-identical.
