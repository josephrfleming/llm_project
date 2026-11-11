# Synthetic versus real assumptions

| Assumption | Synthetic behavior | Real Zeek behavior | Status | Architectural consequence |
|---|---|---|---|---|
| Supported event-family diversity | Fixtures encode supported family cues | Native conn/dns accepted; files/HTTP/SSL/QUIC/ntp/weird generic fallbacks and 12 unknown records | PARTIAL | Family-specific meaning remains unmapped; add explicit family ingestion/mappings in a separate phase |
| Field completeness | Fixture fields satisfy intended predicates | 1259 network IR observations lack process image; no host/process observations | PARTIAL | Sigma indeterminate is retained; do not infer negative detections |
| Unknown-field prevalence | Designed fixture subset | Every real source object has unmapped fields | PARTIAL | Raw preservation works; mapped facts underrepresent available evidence |
| IPv4/IPv6 balance | Simpler fixture address mix | IPv6 endpoint occurrences exceed IPv4; all mapped endpoint values round-trip | PARTIAL | IPv6 retained; source-address graph entities absent for both versions |
| Source identity availability | Machine/process identifiers intentionally supplied | UID retained, no stable host/process entities | PARTIAL | Sensor address identity does not establish endpoint ownership |
| Zeek UID linkage | Cross-event anchors supplied through supported identity types | 551 cross-family UID groups available, no graph UID relations | FAILS | Available source associations remain unused; singleton fragmentation warning |
| Temporal assumptions | Controlled offsets and ordering cases | One sensor; file-order reversals; fractional times under one-second graph defaults; 53.5-minute span conflicts with label | PARTIAL | Retain clock safeguards and investigate acquisition duration before campaign |
| Event-volume distribution | Designed mixes within routing limit | 12298 supported records exceed 10000-event maximum | FAILS | Global routing rejected; only nonoverlapping bounded snapshots evaluated |
| DNS dominance | Mixed synthetic histories | 89.7 percent of real records are DNS | PARTIAL | Context workload dominated by repeated network/domain observations |
| Graph density | Indexed sparse edges under fixture mixtures | Observed bounded soft relations; full-capture density unmeasured | PARTIAL | Do not extrapolate bounded graph density to full capture |
| Case-size distribution | Synthetic exact anchors allow multi-event cases | All bounded core cases are singleton | PARTIAL | No incident truth; missing UID use and partitioning limit conclusions |
| Context volume | Synthetic representative investigations | All bounded cases measured; selected context bounded but deferred candidates can be large | PARTIAL | Deferred detail still costs context construction and validation work |
| Provenance/raw retrieval | Exact byte and reference invariants | Every supported record traced to replay and authoritative bytes; all sampled disclosure checks succeed | HOLDS | Local custody survives native output |
| Performance | Snapshot preparation dominates a single-case synthetic workload | Context and per-case validation dominate broader real workload | PARTIAL | No regression claim; complete-source routing capacity and exhaustive investigation remain bounded |
| Typed graph semantics | Hard/soft and observation/hypothesis separation tested | Zero measured graph semantic errors | HOLDS | Retain epistemic safeguards |
| Detection efficacy | Synthetic engineering labels only | Unlabeled background capture | NOT_TESTED | Precision/recall/F1 and benignness cannot be estimated |
