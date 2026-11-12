# 009 implementation changes

This delivery changes source initialization, provenance checking, current-run
context and review exports. It does not alter the candidate runtime or recovered
test bytes, frozen baseline, research acceptance criteria or sandbox policy.

`controller/seed.py` verifies the pinned seed manifest, recovery archive, recovery
lineage, patch, baseline and all 38 source files. It copies regular files with
create-only writes into an empty NEW candidate directory, verifies the copy, and
produces a seed-import receipt. It never executes seed code during preparation.
No old workstation run is read. Partial import failure preserves its evidence and
cannot result in an authorization-ready contract.

The prepared contract binds `seed_provenance`, `seed_import_sha256` and the full
`initial_candidate_inventory`. `loaded` validates those immutable bindings.
Authorize and launch additionally require the current candidate still equal the
38-file initial seed. After grant consumption, authorized candidate edits are
permitted; the immutable original binding and AGENTS.md remain enforced.

The new SEED_CONTINUATION.md and worker prompt explicitly prioritize continuing
existing implementation, the unfinished criteria, and fresh evidence. No old
verification/reviewer record is imported into controller acceptance state.
The normal closeout includes SEED_IMPORT.json and seed provenance for review.

All previous pre-admission, auth and gate repairs remain intact. The collector
still rejects unsafe symlinks. We do not silently follow/drop links, alter an old
run or change its historical status. A future unrelated integrity failure may
still stop the campaign. Twelve hours remains a maximum, not guaranteed runtime.
