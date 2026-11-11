# Phase 4B custody repair preflight V4

CHANGE CLASS: EVIDENCE-FIRST SOC PHASE 4B CUSTODY REPAIR PREFLIGHT V4

This amendment preserves the V3 scientific experiment verbatim inside
`experiments/phase4b/custody_preflight_v4/manifest.json`. Relative artifact paths
inside `scientific_manifest_v3` resolve against `scientific_artifact_base`, the
original V3 directory. No request is rewritten or relocated. The V3 manifest
SHA256 remains `2cff0b958bb345570bcc5e201f30d1a7af3b31573ddc61bad5e44a6ec68adf08`.
The finalized V4 hash is in the adjacent `manifest.sha256`.

The required starting HEAD is `c78cb5b2988c21d0f91c8ed17b80f492fe1986e3`.
The one V4 amendment commit is the commit containing this document, with that
starting HEAD as its sole parent. The final report supplies its full commit ID
independently of the subsequently created annotated anchor
`evidence-first-soc-phase4b-preflight-v4`.

## Exact failure and Git evidence

The unchanged V3 `preservation()` predicate at preflight.py:83 compares
`pinned != dict(previous_head=START, tracked_file_hashes=hashes, historical_tags=tags)`.
`tags` is the complete `git show-ref --tags` output. Adding the required V3
anchor therefore invalidated the frozen snapshot even though no old tag moved.
At the original failed start, the sole addition was the V3 anchor. At V4 start,
the NOT_STARTED audit anchor also exists.

`diagnosis.json` records the exact frozen tag output, current tag object IDs,
dereferenced commit IDs, snapshot blob identity and annotated V3 tag metadata.
The snapshot is present in V3 commit
`dd9bb274de3f97a37b651a68b2c8b9c8a38b0e9e`, committed September 7, 2026 at
20:53:44 -05:00. The annotated V3 tag object
`91506367e4230ad0b8899ae1bf48990da57ac030` targets that commit and records a
tagger time of 21:51:02 -05:00. Thus Git metadata demonstrates that the V3 tag
postdated its frozen snapshot. These are repository timestamps, not an external
timestamp attestation. The original V3 verifier failure remains reproducible.

## V4 custody contract

`BASELINE_TAG_SNAPSHOT` freezes all seven existing tags with their ref object,
object type and dereferenced commit. Verification compares the complete current
tag map after excluding **only** the named V4 anchor against this snapshot.
Missing, moved, reannotated and additional historical tags all fail. Existing
tags are never changed. The snapshot is reproducible before and after anchoring.

`CURRENT_PREFLIGHT_ANCHOR` must exist, be annotated, and resolve to an independently
supplied exact V4 commit. That commit must have the required starting HEAD as its
sole parent, contain the hash-pinned V4 manifest, and match every committed file
in the working tree. The expected commit must come from the reviewed report and
future authorization; obtaining it from the tag being verified is forbidden.
This avoids embedding a commit hash in its own content or a future tag in its
pre-creation snapshot. Future live execution must use this V4 prerequisite.
V3 remains a historical verifier and has no transmission entry point.

Every prior tracked file is SHA256-bound unchanged, except the explicitly
recorded test-only V3 regression replay amendment. Its prior hash is retained;
its new bytes are bound by the V4 commit. No scientific implementation, validator,
case, packet, task specification, schema, endpoint, category, stop rule, baseline,
request, tokenizer artifact, count or budget is amended. V3 tests explicitly
replay only the frozen tag view; a separate regression checks that unmodified
V3 rejects actual current tags. Runtime code never patches or bypasses V3.

The official six counts remain 9372, 6057, 5484, 3466, 2814 and 2356, with a
1979-token schema allowance. Tokenizer remains mistral-common 1.11.3 with artifact
SHA256 `600bb27946565481ecf51ba8aee252e49b9a68507866080ac9c30185bb312843`.
Provider/model remain Mistral AI / ministral-8b-2512; maximum input/output remain
12000/2000, attempt ceiling 6 and dollar ceiling $1.00.

## Audit and authorization

LIVE_PILOT_V1_INITIAL_START = NOT_STARTED_CUSTODY_METADATA_FAILURE

The original `live_pilot_v1` directory, authorization, accounting, completion
report and integrity records remain byte-identical. Assigned = 6; transmitted = 0.
Its complete file inventory contains no response or subjective review artifact;
the attempts directory is empty, and evaluation catalogs remain unqueried.
This is a governance audit event, not a model result. No external provider
account was queried during this offline preflight.

The next execution must use `live_pilot_v1_execution_v2` and run-qualified execution
IDs. Frozen V3 attempt IDs identify design assignments, not transmitted attempts.
The previous audit may never be overwritten or reported as COMPLETE.

SCIENTIFIC_DESIGN_CHANGED = NO

REQUEST_CONTENT_CHANGED = NO

EVALUATION_CASES_CHANGED = NO

EVALUATION_CONTAMINATION = NO

PROVIDER_CALLS = 0

PHASE_4B_LIVE_AUTHORIZATION = NOT_YET_GRANTED

AUTHORIZED = NO

A new explicit authorization must bind the finalized V4 manifest hash and the
independently recorded V4 commit before any live transmission. This preflight
adds no provider adapter and authorizes zero provider calls.

## Validation

Run `.venv/bin/pytest -q`, the three existing integrity/routing/temporal scripts,
and `PYTHONPATH=src .venv/bin/python scripts/validate_phase4b_custody_v4.py`.
The new custody suite covers all requested tag failures, lightweight anchors,
request-file tampering, manifest hash/sidecar tampering and independent commit
binding, using disposable Git repositories. Existing project tags are untouched.

After committing and creating the annotated anchor, run:

```
PYTHONPATH=src .venv/bin/python -m evidence_first_soc.custody_preflight_v4.verify \
  --expected-commit <independently-recorded-full-V4-commit> \
  --manifest-sha256 <finalized-V4-manifest-SHA256>
```

The committed validation record covers pre-anchor checks; final anchor and
clean-tree results are reported after the commit exists. No push is authorized.
