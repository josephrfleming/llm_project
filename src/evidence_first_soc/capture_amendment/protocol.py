"""Deterministic privilege-wrapper amendment to the frozen Phase12A command."""
import hashlib
import json
import shlex
from pathlib import Path
from evidence_first_soc.campaign_execution.audit import verify_protocol
from evidence_first_soc.campaign_preflight.protocol import canonical,sha

VERSION='capture-privilege-amendment/1.0.0'
OLD='experiments/phase12a/labeled_campaign_preflight_v1'
NEW='experiments/phase12c/capture_permission_amendment_v1'
UNCHANGED=['ruleset','rules','mappings','rule applicability','sensor version','sensor configuration','interface','smoke actions','primary trial conditions','trial IDs','labels','randomization','trial order','primary endpoint','analysis logic']

def digest(path):return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def derive(root):
    root=Path(root);verify_protocol(root)
    text=(root/OLD/'capture_protocol.md').read_text()
    lines=[line for line in text.splitlines() if line.startswith('timeout ') and ' /usr/bin/zeek ' in line]
    if len(lines)!=1:raise ValueError('ambiguous frozen command')
    original=shlex.split(lines[0]);i=original.index('/usr/bin/zeek')
    successor=original[:i]+['sudo','--']+original[i:]
    if original[:i]!=['timeout','--signal=INT','--kill-after=30s','3600s']:
        raise ValueError('unexpected supervisor contract')
    return dict(version=VERSION,UNCHANGED=UNCHANGED,CHANGED={'capture process privilege wrapper only':{'from':'unprivileged Zeek process','to':'sudo-authorized Zeek process'}},
        CAPTURE_PRIVILEGE_MODE='SUDO_ZEEK_PROCESS',original_primary_argv=original,successor_primary_argv=successor,
        successor_smoke_argv=['600s' if a=='3600s' else a for a in successor],
        scientific_semantics_changed=False,persistent_capabilities_added=False,
        custody_access='Post-close named-user read-only ACL or verified replay copy; content hashes independent of access metadata',
        manual_permission_test='Distinct ignored session; same smoke argv; human Ctrl-C after about five seconds; no services or actions; excluded from all campaign evidence')

def verify_v2(root):
    root=Path(root);verify_protocol(root)
    m=json.loads((root/NEW/'integrity_manifest.json').read_text())
    for p,h in m['files'].items():
        if digest(root/p)!=h:raise ValueError('amendment artifact changed')
    if digest(root/NEW/'capture_protocol_v2.md')!=m['CAPTURE_PROTOCOL_V2_HASH']:raise ValueError('capture protocol hash mismatch')
    if sha(m['campaign_binding'])!=m['CAMPAIGN_PROTOCOL_V2_HASH']:raise ValueError('campaign hash mismatch')
    if m['campaign_binding']['files']!=m['files']:raise ValueError('binding inventory mismatch')
    if json.loads((root/NEW/'protocol_delta.json').read_text())!=derive(root):raise ValueError('unauthorized delta')
    diagnosis=json.loads((root/NEW/'privilege_diagnosis.json').read_text())
    if digest('/usr/bin/zeek')!=diagnosis['zeek_sha256']:raise ValueError('Zeek binary changed')
    scripts=json.loads((root/OLD/'source_producibility_assessment.json').read_text())['installed_script_hashes']
    if any(digest(path)!=h for path,h in scripts.items()):raise ValueError('installed sensor scripts changed')
    return m['CAMPAIGN_PROTOCOL_V2_HASH']

if __name__=='__main__':
    print(verify_v2(Path(__file__).resolve().parents[3]))
