# Phase-4A validation
Starting HEAD: fdc1725827d412b72f61b7e46e888578591eddcc.
Branch: phase4/local-model-evaluation.

Run `.venv/bin/python -m pytest -q`. Phase-4 tests exercise canonical serialization, request identity, strict proposal/status boundaries, claim requirements, invalid/cross-snapshot IDs, completion rejection, contradiction, raw gating, influence propagation, complete baseline, matched corpus integrity, development/evaluation separation, freeze hashes, budgets, attempt ceilings, every delivery state, mock responses, tamper detection and no retries. Full historical tests retain routing/graph/raw/journal replay validation. No test uses real provider calls.

Historical tag object IDs are recorded in experiments/phase4/historical.json together with resolved commits. Existing tracked fixture bytes and Phase-3 module bytes are checked against starting HEAD; avoiding changes to temporal_graph preserves its implementation hash and deterministic replay. Mock request/response files are confined to temporary test directories, not experimental evidence. No generated experimental responses are committed. Evaluation remains unqueried.

Limitations: selected predicates only; prose, contradiction relevance and investigation usefulness need review. Model not selected, tokenizer/rates not verified, no actual provider adapter, no live authorization executor. Corpus is synthetic and adversarial families narrow. Future transport must implement provider-wire custody and tokenizer preflight before any authorized call. Phase 4A has zero model-call capability by construction.

Final validation: **141 passed** in 2.97 seconds, with 167 existing pySigma/pyparsing deprecation warnings. `git diff --check` passed. Historical fixture and temporal implementation byte comparisons passed. All three tag objects and resolved commit trees remain unchanged and recoverable. Expanded matched graph topology, capability split and CLI checks passed. No network/provider tools were used for this phase; model tests explicitly block socket connections and accept only canned mock bytes. Experimental artifact scan found no request.bin, response or attempt record files in experiments/. Evaluation catalog entries all remain queried=false.

Planner smoke test: six cases, baseline + two model-visible arms, 12 prospective attempts, 168,000-token ceiling, $0.48 estimated maximum at stated assumed rates, $1 hard proposed ceiling. Planning manifest SHA256: `884efca701eaa906afd8d5036ad16cdef7ac1e96c49632a333370d2a7911f846`. This hash is for the unselected planning profile and **cannot authorize Phase 4B**; model selection, final packet/rubric preparation and verified pricing require a new explicit authorization-bound manifest.

EXPERIMENTAL_PROVIDER_CALLS = 0. TARGET_MODEL_CALLS = 0. Actual Phase-4A provider spend = $0.
