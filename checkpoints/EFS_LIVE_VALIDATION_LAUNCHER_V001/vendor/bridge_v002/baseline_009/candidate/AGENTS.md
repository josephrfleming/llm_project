# Initial model-mediated execution checks (006 only)

When the supervisor prompt explicitly selects an execution gate, run only its
exact pinned synthetic-canary command through the normal shell tool. Do not
write PROGRESS.json, WORKLOG.md or candidate code for this gate; those obligations
start with substantive development. Do not create a receipt manually. Wait for
the command's session if it yields; do not rerun the command. Return the required
summary with scope_complete=false and any actual blocker. These two checks are
inside the separate owner-authorized development campaign and its limits.

Otherwise follow the full substantive development mission below.

# Authorized development mission

Read `mission/00_CURRENT_CAMPAIGN.txt` first, then the sibling `mission/MISSION.md`, `mission/CANDIDATE_INTERFACE.md`,
`mission/ACCEPTANCE_CRITERIA.md`, and newest checkpoint before editing. The
supervisor supplies their exact absolute paths in your prompt. The current twelve-hour campaign checkpoint supersedes the older six-hour duration proposal. The verification checkpoint
and owner receipt supersede old statements that v002 verification is pending.

Produce substantive implementation and repair within the stated scope. The
deliverable is a new provider-ready **offline validation candidate** using
synthetic provider envelopes, not another readiness report and not a live run.

## Immutable boundaries

- Keep all 69 frozen baseline files and all 80 existing test IDs and semantics.
- Never modify this file, the supervisor, its configuration, grant, accounting,
  acceptance gates, immutable mission documents, or source pins.
- No experimental model requests, credentials, network access from commands,
  laboratory acquisition, package installation, historical repository discovery,
  existing-campaign execution, historical score changes or reservation release.
- Codex development service inference is separately authorized. Do not call it
  a zero-model-call campaign. Do not spawn other agents or invoke Codex again.
- Use synthetic evidence and the supplied inert historical source excerpts.
- Keep runtime admission structural. Do not introduce a private reference or
  evaluator oracle into tool admission. Preserve accepted adverse effects.
- The $23.28 historical combined reservation stays held. Do not read or write
  an account ledger, delete an authorization marker, or create a live grant.
- Do not repair a boundary denial by changing permissions, flags, dependencies,
  global settings, model, source roots, or authentication. Record the blocker.

## Required candidate shape

Use Python standard library only, with new `efs_runner/`, `runner_tests/`
(including `__init__.py`), and `run_candidate.py`. Import the existing frozen
baseline through `Path(__file__).resolve().parent.parent / 'frozen'` (or the
same supervisor-supplied explicit location) plus its `parent_v2` directory.
Never discover another baseline on disk.

The fixed verification entrypoint is:

```
python3 -I -B run_candidate.py verify --output ABS_FRESH_OUTPUT_DIRECTORY
```

Write `TEST_RESULTS.json` exactly as specified in `CANDIDATE_INTERFACE.md`.
The authoritative **candidate test plan is `candidate/TEST_PLAN.json`**, with:

```
{"test_ids": ["runner_tests.test_example.TestClass.test_name"],
 "categories": {"wire": ["..."], "durability": ["..."],
                "recovery": ["..."], "fault_injection": ["..."],
                "reporting": ["..."], "boundaries": ["..."]}}
```

Use real fully-qualified IDs rather than the illustrative `...`. Each category
must be nonempty and reference declared IDs. Additional mappings to A01–A16 and
the fault matrix may appear in this plan. Independently author expected states.
No skipped or expected-failure tests count as a passing candidate.

The source hash convention is SHA256 of canonical compact sorted ASCII JSON
mapping **all files in the candidate tree** to `{"bytes": N, "sha256": H}`.
Include AGENTS.md, tests, test plan, documentation and progress files. Keep all
runtime outputs and generated self-referential inventories outside the source
tree. No symlinks, hardlinks, FIFOs, sockets, caches or bytecode in source.

Required authored documents (exact paths):

- `docs/ACCEPTANCE_MATRIX.json`, shape `{"criteria":[{"id":"A01",
  "status":"PASS|FAIL|NOT_RUN|BLOCKED", "evidence":["relative/path"]}, ...]}`,
  with exactly A01–A16. This is candidate evidence, not owner acceptance.
- `docs/CANDIDATE_REVIEW.md`, explaining implementation, concrete remaining
  limitations and issues for the independent reviewer.
- `docs/DURABILITY.md`, including commit order, filesystem assumptions,
  interrupted prefixes, ambiguous dispatch and held-reservation behavior.
- `docs/PROVIDER_COMPATIBILITY.md`, specifying request/response mapping, frozen
  schema limits and what remains unverified without a live provider.
- `docs/PROPOSED_LIVE_VALIDATION.md` and an inert JSON smoke manifest, both
  explicitly disabled pending a separate reviewed experimental authorization.
- `WORKLOG.md`, `PROGRESS.json`, and a final `CONTINUATION.txt` that name the
  achieved checkpoint and unfinished scope accurately.

The supervisor will run the baseline verifier, independently discover/run new
tests, and exercise the candidate's verify CLI. It freezes each stage's evidence
before running the next stage. You may read original verification output in the
dedicated scratch directory; never alter existing verification evidence.

## Working and review cadence

Proceed from wire adapter and runner through journal, reconstruction, fault
injection, reporting, and review export. Discover and fix concrete defects in
those components. Passing the first milestone is insufficient; do not stop at
readiness when implementable scope remains.

Use successive slices for substantive work. Save progress as you go and return
the required JSON summary before the per-worker limit. A new thread will receive
the prior checkpoint and verification findings. No idle loops or meaningless
edits to occupy the full duration.

In read-only review mode, inspect all A01–A16 against the actual final source and
available evidence. Return findings to the supervisor; do not write a report into
the candidate. Keep `scope_complete` false if any material criterion is missing,
blocked, uncertain or failing. A review finding can trigger a later coding slice
within the original limits. It cannot authorize live validation or accept the
candidate on behalf of the owner.
