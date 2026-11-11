# Claim-evidence graph preparation

Readiness: PARTIAL. Existing hypotheses can be materialized directly as hypothesis nodes with supported_by, contradicted_by, missing_expected_evidence, assumptions, origin, revision, case/snapshot and raw provenance. This does not yet provide predicate-level semantic verification. Source: `src/evidence_first_soc/temporal_graph/models.py:Hypothesis/EvidenceLink`, `hypotheses.py:assess/propose/validate_links`; planned verification phase: `docs/roadmap.md` phase 6; existing claim skeleton: `src/evidence_first_soc/claims/__init__.py:Claim/EvidencePointer`.

Every concrete current mapping is already enumerated with full IDs in the six lineage files `/hypotheses`. For a failure example, find the weakening report hypothesis of type POSSIBLE_REMOTE_AUTHENTICATION_SEQUENCE: the process supports it, `event_a5fe3be18a94945dfa17513dd1613c7885615ed07d2e638e6bacc7ecc009ffe7` weakens it, AUTHENTICATION_OBSERVATION is missing as successful support, and remote origin/order remain assumptions. Do not turn its failed record into missing telemetry or affirmative success.

| Mapping | Current readiness / genuinely needed addition |
|---|---|
| Hypothesis identity, support, contradiction, missing categories | Direct projection; preserve full hypothesis ID, case revision and snapshot. No duplicate ID scheme needed. |
| Evidence event/fact pointers | Claim.EvidencePointer supports event_id/fact_key; Hypothesis.EvidenceLink supports only event ID/category/explanation. Unify into a discriminated typed pointer including edge_id and optional raw field path, with namespace validation. |
| Support meaning | Existing derivation often attaches all case observation categories to competing hypotheses. Label this contextual support; add predicate/role semantics for discriminating support. Presence of a network category does not verify a command destination or outcome. |
| Weakening vs contradiction | Current contradicted_by stores both; add an explicit effect kind and tested predicate. Preserve the existing failure wording/status during projection. |
| Missing evidence | Categories already exist. Add stable requirement ID, target entity/time scope, availability state, missing reason and retrieval capability. Do not equate absent support with sensor noncoverage. |
| Assumptions | Free strings can be displayed now; if independently revisable/referenced, add stable assumption IDs and provenance/origin rather than pretending current strings have A3-like identity. |
| Verification | Existing Claim verification_status/output binding is a skeleton. Add validator version, predicate result, evidence snapshot and reasons, separate from confidence and human opinion. |
| Authentication outcome binding | The normalizer maps 4624/4625 to authentication but omits typed auth_success. The graph recognizes 4624 through USER_AUTHENTICATED_TO_HOST; hypotheses recognize 4625 through failure contradiction. The Phase-4 AUTHENTICATION_SUCCEEDED validator recognizes failure but requires an observed auth_success fact for success. A shared provenance-backed outcome predicate is needed for consistent consumers; this source information already exists and requires no new telemetry or model reasoning. |
| Identity/time | Retain typed graph nodes and TimeEvidence plus pairwise order results; provide explicit IR-entity ↔ graph-node mappings. Their hashed namespaces currently differ. |
| Lifecycle | Carry case revision and snapshot into generic Claim; distinguish stale, rejected and superseded links. Preserve append-only journal lineage. |

No new graph reasoning deficit is established by these fixtures. Missing-link soft relations already exist; cross-host GUID equality is insufficient evidence. Hypothesis-category co-presence is a known expressiveness limit, not demonstrated need for a model. Stronger typed outcome/relationship evidence should precede any assertion of retrieval completion. No LLM is needed to project these structures.
