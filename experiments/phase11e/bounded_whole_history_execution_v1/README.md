# Phase 11E — bounded whole-history deterministic execution V1

WHOLE_HISTORY_CORE_EXECUTION = PASS_WITH_LIMITATIONS
WHOLE_HISTORY_PARTITION_INVARIANCE = PASS

One logical native Zeek history: 12306 admitted observations from 12,310 preserved source records, including 683 partial observations; four unsupported records remain auditable. All four physical configurations produce identical canonical core state and the same Phase-11C source digest. All 18 historical cross-batch connection groups remain complete.

The graph has 50060 nodes and 142741 edges, including 45530 soft relations and 12,352 source relations. There are no incident-hard anchors. 12306 singleton core groups do not represent alerts. Routing produces 11,623 IGNORE and 683 INSUFFICIENT_EVIDENCE outcomes under explicit native quality binding; INVESTIGATE and RETAIN are zero. Thresholds and rules are unchanged.

Run `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11e_validate.py --work data/lab_replay_work/<fresh-directory>`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/pytest -q --junitxml=data/lab_replay_work/phase11e_regression.xml`, then `PYTHONDONTWRITEBYTECODE=1 .venv/bin/python scripts/phase11e_report.py --work data/lab_replay_work/<fresh-directory>`. Publication accepts the preserved baseline or its single Phase-11E successor commit and verifies the current executor policy/code binding. Existing work directories are never overwritten. Each run has 2048 MiB RSS and 1200 seconds wall budget, bounded SQLite state, and no final seal after failure. Private state is ignored and rebuildable.

The native Zeek profile is intentionally narrower than a general mixed-sensor streaming router. General context ranking and exhaustive claims remain unevaluated; only a predeclared bounded sample uses source-linked context, next-evidence, semantic claims and raw disclosure. The dataset is UNLABELED_BACKGROUND and NOT_A_NEW_HOLDOUT. Directory suffix `20min` is historical, not verified duration; source timestamp meanings remain unchanged.

Validation: 429 tests passed (18 new, 411 historical). Historical files, tags, source/replay hashes and previous commits remain unchanged. See integrity_manifest.json for content bindings and individual artifacts for counts and limits.

LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0

This was model-assisted engineering; it is not described as zero total model activity. No captured telemetry was transmitted externally.

Next direction: ADD_SOURCE_APPROPRIATE_ZEEK_DETECTION_RULES.
