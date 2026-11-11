# Private authoritative evidence

Raw logs may contain addresses, hostnames, URLs, identities, credentials or content.
Only copy closed saved files; never move, truncate, convert or redact the source.
The import helper refuses overwrite and symlinks and verifies source/copy bytes.
A detected changing source fails the operation and preserves the copy for local
investigation; do not proceed until a stable saved source is obtained.

Keep `data/lab_replay_input`, `data/lab_capture`, and `data/lab_replay_work` private
(mode 0700); helper outputs use 0600. The existing data/ ignore rule covers all.
Do not use git add -f. An ignored directory does not remove already tracked files.
Configuration snapshots, manifest paths/notes and journals can also be sensitive;
keep them local. Never put credentials into acquisition notes.

Offline scan, after saving a source, for example:

```sh
python3 scripts/lab_telemetry_tools.py scan data/lab_replay_input/suricata/eve.json
```

It flags Authorization headers, bearer tokens, API/access/secret-key fields,
password/passwd/pwd fields and cookies, case-insensitively. Output contains only
an opaque path-derived file ID, physical line locator, category and a literal
redacted fingerprint. No matched values or raw parsing errors are printed. This
avoids secret hashes that could expose low-entropy values by guessing. Exit 0 =
no heuristic findings; 1 = possible sensitive data; 2 = failure, never clean.
The scanner reads regular files without executing content; it does not recurse
into a home directory. Pass explicit files; maintain path mappings locally.

This is a conservative textual heuristic, not a guarantee: encoded/compressed,
obfuscated or unusual key forms may evade it; empty fields/examples may flag.
It reads files in memory, so use bounded saved files. Manually review release
artifacts locally; do not publish scan details or actual paths without review.
No in-place sanitation is provided. Later shareable data must be a separate
artifact with record-level provenance to byte-identical authoritative originals.
