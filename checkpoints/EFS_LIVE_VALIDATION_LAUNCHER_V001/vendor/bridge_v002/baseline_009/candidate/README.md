# Offline EFS runner candidate

Python 3.11+, standard library only; pinned sibling frozen/ and frozen/parent_v2 are read-only dependencies. This is SYNTHETIC_PROVIDER_ENVELOPES; no live transport or credential reader exists.

Run `python3 -I -B run_candidate.py verify --output ABS_FRESH_SCRATCH_DIRECTORY` to discover and reconcile all tests with TEST_PLAN.json, verify source pins, retain private fault artifacts, export source and produce TEST_RESULTS.json. Output must be a new directory below the supplied sibling scratch/. No source outputs/caches are allowed.

`simulate --fixture ABS_CANDIDATE_FIXTURES_JSON --output ABS_FRESH_SCRATCH_DIRECTORY` reads only the authored fixtures/. It prints the manifest SHA256. `inspect` and `replay` take `--run-directory`, `--expected-manifest-sha256`, and a fresh `--output`; both are read-only reconstruction, never continuation. Their public REVIEW.json omits raw wire, findings, evidence and call arguments. Private inputs remain local in the original run. `contract --question QUESTION` prints the unchanged public schema and prospective scope.

See docs/CANDIDATE_REVIEW.md for incomplete gates, docs/DURABILITY.md for commit assumptions, docs/PROVIDER_COMPATIBILITY.md for the narrow synthetic dialect and docs/PROPOSED_LIVE_VALIDATION.md for the disabled proposal. No candidate-authored report is owner acceptance.
