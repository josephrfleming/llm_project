# Bounded collection plan — blocked before installation

Recommended minimum: SURICATA_ONLY. Available supported source families: none.
Endpoint source available: NO. Auditd is present but inactive and unsupported;
do not enable it or alter endpoint policy to satisfy this dataset.

## Researcher-managed Arch installation

The installed pacman sync database has neither suricata nor zeek. ArchWiki directs
Suricata installation to the [suricata AUR package](https://wiki.archlinux.org/title/Suricata);
[Zeek is also available in AUR](https://aur.archlinux.org/packages/zeek).
These references were checked on 2026-09-08; package versions/build recipes can change.
Review the current PKGBUILD, sources, signatures and dependencies as an unprivileged
user, following [Arch AUR guidance](https://wiki.archlinux.org/title/Arch_User_Repository).
If choosing this route, the researcher may fetch the suricata AUR repository, inspect
its recipe, then use `makepkg -si` in that reviewed package directory. That command
builds/installs software and can request sudo. It was NOT run here. Do not blindly
assume `pacman -S suricata` works, install NFQUEUE variants, or install multiple stacks.
No package-manager install, upgrade, database refresh or download ran in this task.

## Configuration gate after installation

Recheck executable/version, service state, configured paths and supported options.
For Suricata inspect the installed YAML and all included files; require EVE enabled,
file output, JSON records, and flow/DNS/HTTP/TLS event settings appropriate for a
background dataset. Preserve a private configuration snapshot and SHA256; record
exact version and full proposed argument vector. Verify IDS mode, no NFQUEUE, no
inline AF_PACKET copy/forward/drop behavior, no IPS or firewall changes. Inspect
any capture/output defaults, privilege/drop settings and included rules before
launch. Do not reuse unreviewed production service configuration.

For a later Zeek option, inspect installed version and local/site scripts; confirm
`LogAscii::use_json=T` support and JSON output against the installed adapter. Do
not infer full HTTP/TLS/SSH semantic mapping from JSON validity: adapter coverage
is limited and `_path` may be absent. Never rewrite authoritative logs to add it.
Do not start ZeekControl services or use a mode that requests promiscuous capture.

No sensor configuration exists here, so no operational sensor command can yet be
validated. `scripts/collect_benign_lab_telemetry.sh` accepts explicit `--interface`,
`--output`, and `--duration` but deliberately exits 2 without launching anything.
Its output must be a child of this repository's `data/lab_capture/`, not `/`, a
symlink, replay input, or another system directory. It remains blocked even if a
sensor later appears; revise it only after the above checks.

## Future manual capture and stop requirements

Duration: 1200 seconds (allowed 600–1800). Output:
`data/lab_capture/<non-sensitive-session-id>/<source-family>/`.
The researcher must affirm the interface and network are owned lab scope. `lo`
is host-local but may yield little data; `enp34s0` requires network-ownership
confirmation. No guessed interface, promiscuous mode, external scans or probes.
If packet capture needs elevated privileges, show the exact sudo command for
manual execution. Do not embed automatic sudo or change persistent capabilities.

Implement a foreground bounded sensor process using a reviewed config; timeout
should send SIGINT and allow shutdown/flush, with bounded termination fallback.
Record UTC ISO8601 start/end, interface, command/config hash and sensor version,
exit status, and incomplete/interrupted status. Ctrl-C should signal only this
foreground capture, wait for flush and preserve all outputs. Do not stop unrelated
system services. No broad kill-by-name, firewall mutation, deletion or raw rewrite.
Run the offline manifest helper after the sensor has closed the logs. An interrupted
collection must retain truthful times/notes and must not be called complete.

During that window the researcher may manually do ordinary DNS/HTTPS browsing,
package metadata retrieval, downloads, file copies, SSH to owned VMs, service status
queries or routine authentication. No generated attack activity, emulation,
exploits, containment, account changes or automated activity in this phase.

Use UNLABELED_BACKGROUND by default. Use BENIGN_ACTIVITY_LOGGED only with a
contemporaneous journal. Copy activity_journal_template.csv privately; enter UTC
ISO8601 timestamps with offsets, plain activity descriptions, pseudonymous hosts
and expected visibility. Journal data is contextual validation metadata only:
keep it outside family folders and never feed it to routing or normalization.
