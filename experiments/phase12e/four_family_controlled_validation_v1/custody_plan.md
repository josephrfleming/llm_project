# Prepared post-close custody V1

Use only scripts/phase12e/human_custody.py through the manual launcher's custody stage.
This version accepts only the new campaign/session/paths and explicitly supplied frozen
protocol hash. It reuses the old helper's regular-file inventory primitive, never its
smoke-specific main or reservation. The root process runs stdlib custody only, not
normalization, detector analysis, services or the unprivileged campaign pipeline.

Collection must confirm capture exit 0, actual capture end and all owned services closed.
The unprivileged collector seals the journal, receipt hash inventory and independent
mechanical statuses before any detector join. Both a complete schedule and an explicitly
stopped partial prefix may be inventoried only after confirmed clean closure. Uncertain
closure or nonzero capture exit blocks custody pending review; never assert missing hashes.

The human helper verifies protocol identity, state, sealed journal and receipts. Inventory
all regular closed files except server/key.pem: size, SHA256, uid/gid, restrictive mode,
mtime and inode. Refuse symlinks, special files or unexpected broader permissions without
changing the originals. Create the exact new readable replay reservation with 0700
directories and 0600 files owned by whitehat. Copy only present files in the frozen
manifest allowlist; capture.pcap is required. Explicitly report absent logs. Unknown
telemetry filenames stop custody for review; do not silently expand the allowlist.

Copy with exclusive creation, verify byte count and SHA256, rehash/reinventory all
originals afterward, and require identical before/after inventories. Keys never enter
replay or output. All metadata goes into the separate ignored runtime custody result;
no authoritative bytes, ownership, modes or ACLs are changed. Success requires
AUTHORITATIVE_HASH_FAILURES=0 and REPLAY_COPY_HASH_MISMATCHES=0. source_analysis_executed
is false. Raw evidence and researcher_custody.json remain local and ignored.

The manual launcher runs interactive sudo -v and sudo -n -- /usr/bin/true again after
collection, so expiration during the schedule does not require a new access design.
If authentication or collection completion prevents that automatic handoff, use the
already prepared --custody-only command after confirmed closure. Authentication happens
before opening the exclusive output. Existing output or replay (successful or partial)
refuses overwrite; preserve it for review, do not blindly rerun or delete it.
No passwords, askpass, sudo -S, capabilities, sudoers or ACL changes are introduced.
