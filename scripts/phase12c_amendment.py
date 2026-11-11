"""Offline build of a manual-only protocol amendment. Never executes generated commands."""
import json,shlex,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from phase11c_validate import custody
from evidence_first_soc.capture_amendment.protocol import *
from evidence_first_soc.campaign_execution.audit import verify_protocol
OUT=ROOT/NEW;P=ROOT/OLD
BASE='262e67f25b317d0e7ffbe7d7e36153e35145b67c'
def write(n,o):(OUT/n).write_text(json.dumps(o,sort_keys=True,indent=2)+'\n')
def doc(n,s):(OUT/n).write_text(s.strip()+'\n')
def main():
    verified=verify_protocol(ROOT);delta=derive(ROOT);preserved=custody()
    installed=json.loads((P/'source_producibility_assessment.json').read_text())['installed_script_hashes']
    assert all(digest(path)==h for path,h in installed.items())
    failure=ROOT/'experiments/phase12b/controlled_labeled_campaign_v1'
    f=json.loads((failure/'smoke_gate_decision.json').read_text())
    assert f['CONTROLLED_LABELED_CAMPAIGN']=='NOT_EVALUATED' and f['smoke_actions_executed']==0 and f['CAMPAIGN_TRIALS_EXECUTED']==0
    write('phase12b_failure_reference.json',dict(baseline=BASE,prior_blocker='UNPRIVILEGED_LIBPCAP_LOOPBACK_PERMISSION',result=f,smoke_planned=10,smoke_executed=0,primary_planned=50,primary_executed=0,NEW_TELEMETRY_COLLECTION=0,source_semantics_evaluated=False,interpretation='One global permission prerequisite failure; not five observed source-semantic failures.',files={str(p.relative_to(ROOT)):digest(p) for p in sorted(failure.glob('*')) if p.is_file()}))
    write('privilege_diagnosis.json',dict(zeek_path='/usr/bin/zeek',zeek_version='8.0.6',zeek_sha256=digest('/usr/bin/zeek'),file_capabilities=[],observed_mode='-rwxr-xr-x',observed_owner='nobody',observed_group='nobody',observed_identity={'user':'whitehat','uid':1000,'gid':1000,'groups':['whitehat','nobody']},interface={'name':'lo','exists':True,'flags':['LOOPBACK','UP','LOWER_UP'],'operational_state':'UNKNOWN','mtu':65536},interface_inspection='ip link show lo; read-only retry outside sandbox after netlink denial',sudo_path='/usr/bin/sudo',sudo_authorization='NOT_TESTED_HUMAN_ONLY',setfacl_path='/usr/bin/setfacl',prior_capture_acl='user:whitehat:r--; other::---; content custody unchanged',capture_permission_result=None,persistent_capabilities_added=False,privileged_capture_started=False))
    write('protocol_delta.json',delta)
    orig=shlex.join(delta['original_primary_argv']);succ=shlex.join(delta['successor_primary_argv'])
    doc('capture_privilege_decision.md','''# Capture privilege decision v1
CAPTURE_PRIVILEGE_MODE = SUDO_ZEEK_PROCESS
CAPTURE_PERMISSION_REMEDIATION = READY_FOR_MANUAL_PREFLIGHT

Only the Zeek capture process is launched through sudo. The existing timeout supervisor, client/server processes, journals, normalization and analysis remain unprivileged. No sudo -E, sudo -S, password automation, credentials, persistent file capabilities, sysctls, firewall, interface, accounts, software installation or daemon changes. Sudo availability was inspected by path only; authorization and successful capture are not claimed.

Phase12B's unprivileged failure is retained. This amendment authorizes a human-only permission test, not smoke actions or primary execution. If sudo is unavailable or denied, stop and report FAIL. Do not substitute persistent capabilities. The root-owned output access plan changes access metadata only, after closure and hashing. Rules, source visibility, trial order and analysis are unchanged.
''')
    doc('capture_protocol_v2.md',f'''# Capture protocol v2 — privilege wrapper amendment
Parent: Phase12A capture_protocol.md, SHA256 {verified['required_hashes']['capture_protocol']}.
Parent campaign SHA256 {verified['required_hashes']['campaign_protocol']}.

CAPTURE_PRIVILEGE_MODE = SUDO_ZEEK_PROCESS

The command below is mechanically derived by shlex parsing the one frozen timeout/Zeek command. Only `sudo --` is inserted immediately before `/usr/bin/zeek`. ROOT substitution is the absolute repository path. Original:

```sh
{orig}
```

Successor:

```sh
{succ}
```

The frozen smoke variant still substitutes 600s for 3600s. All Zeek arguments remain identical, including -b, -C, lo, the exact filter, capture.pcap and the original hashed overlay. JSON logging is unchanged. The timeout process remains unprivileged; sudo's normal signal forwarding delivers Ctrl-C to Zeek. No environment preservation switch is added. Before starting the timed child, the human authenticates interactively with /usr/bin/sudo -v. This is credential validation only, not a privileged workload; only Zeek is launched as the privileged capture workload. Do not supply a password through files, pipelines or environment variables. The manual helper retains the unprivileged timeout PID and forwards Ctrl-C to it, preserving the frozen timeout flags. This launch handling follows local timeout --help, which documents TTY limitations for nested commands. No --foreground option is added. If local sudo policy prevents the validated credentials from being used by this child, report FAIL without changing policy or command flags.

Every Phase12A requirement remains in force except the privilege wrapper and the corresponding post-close access handling anticipated for root-created files. The unchanged 1 GiB session bound and one-second monitoring requirement remain for future campaign capture, as do 600/3600-second capture caps and 2048 MiB / 1200-second analysis caps. The permission test is deliberately separate and manually ended after about five seconds; it is not a campaign capture. Stop immediately if an unexpected error or volume appears. No smoke or client/server startup occurs in this test.

Future campaign sessions retain the original Phase12A naming template and parent protocol hash prefix; record the successor campaign hash separately in session metadata to avoid an undeclared naming change. The new permission-only session has a distinct phase12c suffix and must never enter campaign analysis. Preserve authoritative root-owned files; see custody_access_plan.md. No modifications to sensor scripts or software, rule605 exclusion, rule606 conditional gate, 25 positive/25 negative primary trials, labels, seeded order, attribution or endpoint logic are authorized.

A successful manual permission test allows only a separately authorized future phase to attempt the original ten smoke actions. All five source gates must still pass before any of the fifty primary trials. Privileged packet capture does not establish source visibility or detection efficacy.
''')
    doc('custody_access_plan.md','''# Root-owned authoritative evidence and read-only access
Zeek may create root-owned capture files. Keep authoritative outputs restrictive and content bytes unchanged. Do not chown authoritative evidence to whitehat or make it world-readable. Before capture, the human creates a fresh private session with umask 077. Sudo normally combines that restrictive umask with its policy; if resulting permissions are unexpectedly broader, stop and record the discrepancy rather than silently claiming compliance.

After graceful closure, first hash each regular authoritative file and record byte size using privileged read access as necessary. Store the SHA256 inventory as separate custody metadata, not by editing any raw file. Record directory/file access metadata separately. Only then may the researcher grant whitehat named-user POSIX ACL read access to regular evidence files (u:whitehat:r--) and traversal/read access to the exact containing directories (u:whitehat:r-x). This matches the established Phase11B model. Do not grant write ACLs, default ACLs, recursive access outside this session, or access to server private keys. Do not follow symlinks. No ACL operation is performed in Phase12C.

As an alternative, a researcher may create a byte-identical replay copy with whitehat access after hashing the closed root-owned originals. Verify every copied file hash and byte count against the authoritative inventory. Never rewrite JSON, line endings or records for readability. Rehash originals after access changes/copying; record zero content mismatches separately from deliberately changed ACL metadata. Preserve all permissions and bytes of historical sessions.

The separate permission preflight may record ambient matching loopback packets, or zero packets. Any resulting files remain ignored under its own directory, are marked PERMISSION_PREFLIGHT_INCIDENTAL_NOT_CAMPAIGN, and are excluded from smoke gates, primary labels and concordance. Hash and retain them under the same custody principles; never fabricate campaign labels or append them to an older capture. No campaign evidence is created by merely preparing this amendment.
''')
    # The generated helper is reviewed and syntax-checked only. It is never launched here.
    absolute=[str(ROOT/a[5:]) if a.startswith('ROOT/') else a for a in delta['successor_smoke_argv']]
    absolute[0]='/usr/bin/timeout';absolute[absolute.index('sudo')]='/usr/bin/sudo'
    command=shlex.join(absolute)
    shell='''#!/usr/bin/bash
# HUMAN-ONLY permission test. Do not execute as part of Phase12C engineering.
set -eu
if [[ ! -t 0 || ! -t 1 ]]; then
    echo 'Run manually in an interactive terminal; never pipe a password.' >&2
    exit 2
fi
umask 077
cd /home/whitehat/Desktop/evidence-first-soc
amendment_hash=$(PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m evidence_first_soc.capture_amendment.protocol)
# Human terminal authentication only. Never performed by Phase12C engineering.
/usr/bin/sudo -v
permission_session="/home/whitehat/Desktop/evidence-first-soc/data/lab_capture/$(date -u +%Y%m%dT%H%M%SZ)-phase12c-${amendment_hash:0:12}-permission-preflight"
mkdir -- "$permission_session"
mkdir -- "$permission_session/zeek"
printf '%s\\n' "$amendment_hash" > "$permission_session/amendment_hash.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$permission_session/start_utc.txt"
printf 'Permission-only session: %s\\nPress Ctrl-C about five seconds after listening on lo appears. No trial actions.\\n' "$permission_session"
cd "$permission_session/zeek"
# Retain the unprivileged supervisor PID; Ctrl-C forwards through sudo to Zeek.
set +e
'''+command+''' &
permission_timeout_pid=$!
printf '%s\\n' "$permission_timeout_pid" > "$permission_session/timeout_pid.txt"
permission_stop_requested=0
trap 'permission_stop_requested=1; kill -INT "$permission_timeout_pid" 2>/dev/null || true' INT
wait "$permission_timeout_pid"
capture_exit_status=$?
if [[ "$permission_stop_requested" == 1 ]]; then
    wait "$permission_timeout_pid"
    capture_exit_status=$?
fi
set -e
trap - INT
printf '%s\\n' "$capture_exit_status" > "$permission_session/capture_exit_status.txt"
date -u +%Y-%m-%dT%H:%M:%SZ > "$permission_session/end_utc.txt"
printf 'Capture exit status: %s\\nRecord manual PASS or FAIL using manual_permission_preflight.md. Do not run smoke actions.\\n' "$capture_exit_status"
'''
    (OUT/'manual_permission_preflight.sh').write_text(shell)
    doc('manual_permission_preflight.md',f'''# Human-only loopback permission preflight
Do not run during Codex Phase12C. No sudo password is requested, stored or automated by the repository. No services, DNS queries, HTTP requests, TLS or QUIC connections, or smoke/primary trials are started by this helper.

In a normal interactive researcher terminal, run exactly:

```sh
/usr/bin/bash /home/whitehat/Desktop/evidence-first-soc/{NEW}/manual_permission_preflight.sh
```

This verifies the original and amended protocol inventories before creating a fresh ignored session. It then runs the following exact derived command from that session's zeek directory:

```sh
{command}
```

The helper first runs /usr/bin/sudo -v for human terminal authentication, before the unchanged timed capture command. It launches no privileged workload other than Zeek. Local timeout --help explains that a nested command may lack foreground TTY access; pre-authentication avoids a password prompt there, and an explicit Ctrl-C handler signals the retained unprivileged timeout PID. This is privilege-launch handling, not a sensor or scientific change. Sudo may ask for your password directly on the terminal. Do not pipe it, use sudo -S, save it, or enable sudo -E. If denied, stop. The original 600-second smoke safety timeout is retained, but **press Ctrl-C once about five seconds after startup**; do not wait for the timeout. The test generates no deliberate traffic and starts no test services. Ambient packets can exist; zero packets is valid.

Expected successful startup indicator: `listening on lo`. This string is present in the installed Zeek binary. It must be followed by a normal manually interrupted shutdown without capture errors. A pcap filename alone is not proof that lo opened. Verify Zeek actually terminates and record the final packet-processing summary, even if all counts are zero. The helper records timestamps and exit status but does not infer PASS. Authentication denial, permission error, startup failure, forced kill, timeout, or uncertain cleanup means FAIL. Do not launch another capture to repair a failed result under this handoff.

Return exactly one LOOPBACK_CAPTURE_PERMISSION value, PASS or FAIL, with:

- permission_session_id and CAMPAIGN_PROTOCOL_V2_HASH (shown/stored by helper);
- Zeek version and original sensor configuration SHA256;
- observed `listening on lo`: true/false;
- began packet processing: true/false (zero packets allowed);
- actual start/end UTC, stop method (manual Ctrl-C), exit status;
- clean termination: true/false, final diagnostics and packet counts if available;
- authoritative file inventory/hashes and access/copy verification status after closure;
- campaign smoke actions = 0 and primary trials = 0.

PASS requires successful interface open, entry into packet processing and confirmed clean termination. Otherwise FAIL. No manual result has been supplied or claimed in Phase12C. Incidental permission-test files remain ignored and excluded from all campaign evidence. If root-owned files need reading, use the post-close custody access plan; never broaden authoritative world permissions.
''')
    doc('phase12d_handoff.md','''# Separate future execution gate
Phase12C only prepares the privilege amendment. CAPTURE_PERMISSION_REMEDIATION=READY_FOR_MANUAL_PREFLIGHT is not campaign readiness and is not a permission PASS.

The human must first return the exact manual permission result and custody metadata. FAIL or missing result keeps execution blocked. PASS permits a separately authorized future phase to verify original and successor hashes, preserve the Phase12B failed attempt, and attempt the original ten source-visibility smoke actions using only the sudo Zeek wrapper. All five source gates must pass; otherwise no primary campaign. Do not silently repair QUIC or drop a family. Rule605 remains excluded; rule606 remains conditional.

Preserve 25 positive/25 negative primary trials, exact trial IDs and SHA256-seeded order (phase12a-20260914-v1), labels, mappings, applicability, routing, analysis and concordance denominator. Do not merge the permission preflight, old background data or smoke data into primary evidence. No attack procedures are authorized. Additional prerequisite changes require explicit review and a separate amendment before execution.
''')
    doc('README.md','''# Phase12C capture privilege amendment
CAPTURE_PERMISSION_REMEDIATION = READY_FOR_MANUAL_PREFLIGHT

The only capture-launch change is insertion of sudo -- before the unchanged Zeek executable and arguments. No privileged command, capture, service or campaign action ran in Phase12C. Sudo authorization and loopback capture success remain untested. The human-only handoff is manual_permission_preflight.md; do not infer campaign readiness from protocol design.

Phase12B remains NOT_EVALUATED with primary NOT_STARTED_SOURCE_GATE_FAILURE: one global unprivileged capture-permission blocker, ten smoke actions planned/zero executed, fifty primary trials planned/zero executed. All parent artifacts, rules and historical evidence remain unchanged. Root-owned evidence is hashed after closure and exposed only through read-only named-user ACLs or verified replay copies, following established custody practice. No persistent capabilities are added.

The capture protocol hash is SHA256 of capture_protocol_v2.md bytes. The successor campaign hash is SHA256 of canonical sorted compact ASCII JSON campaign_binding in integrity_manifest.json; it binds the parent hashes, amended capture hash and all listed amendment/code/test file hashes. The manifest itself is excluded to avoid recursion. Validation diagnostics are hashed as files; no manual PASS/FAIL result exists yet.

DETECTION_EFFICACY = NOT_EVALUATED
PRODUCTION_DETECTION_VALIDITY = NOT_ESTABLISHED
LOCAL_MODEL_DECISION = STOP_LOCAL_MODEL_LINE
FRONTIER_COMPARATOR = NOT_JUSTIFIED_YET
EXPERIMENTAL_PROVIDER_CALLS = 0
ATTACK_EXECUTION = 0
CONTAINMENT_ACTIONS = 0
NEW_TELEMETRY_COLLECTION = 0
CAMPAIGN_TRIALS_EXECUTED = 0
''')
    files=list(OUT.glob('*'))+list((ROOT/'src/evidence_first_soc/capture_amendment').glob('*.py'))+[Path(__file__),ROOT/'tests/test_phase12c_amendment.py']
    hashes={str(p.relative_to(ROOT)):digest(p) for p in sorted(files) if p.is_file() and p.name!='integrity_manifest.json'}
    capture_hash=digest(OUT/'capture_protocol_v2.md')
    binding=dict(version=VERSION,parent_hashes=verified['required_hashes'],capture_protocol_v2_hash=capture_hash,files=hashes)
    write('integrity_manifest.json',dict(baseline=BASE,files=hashes,campaign_binding=binding,CAPTURE_PROTOCOL_V2_HASH=capture_hash,CAMPAIGN_PROTOCOL_V2_HASH=sha(binding),
        historical_source_custody=preserved,historical_tags=subprocess.check_output(['git','show-ref','--tags'],text=True).splitlines(),
        manual_permission_result=None,new_telemetry_collection=0,campaign_trials_executed=0))
    print(json.dumps(dict(CAPTURE_PROTOCOL_V2_HASH=capture_hash,CAMPAIGN_PROTOCOL_V2_HASH=sha(binding))))
if __name__=='__main__':main()
