"""Create a source-only review bundle locally. Never runs git or accesses GitHub."""
import hashlib
import os
import zipfile
from . import ROOT
from .binding import check_source,source_inventory
from .storage import new_run_directory,write_json,read_bytes,digest

EXCLUDED=('scratch','evidence','checkpoint','.git','.codex','codex-home','auth.json','.env')

def selected_paths():
    paths=[p for p in sorted(source_inventory()) if not p.startswith('checkpoint/')]+['SOURCE_LOCK.json']
    for name in paths:
        parts=name.split('/')
        if any(part in EXCLUDED for part in parts) or name.endswith(('.zip','.pcap','.pcapng','.key','.pem')):
            raise ValueError('PUBLICATION_PATH_NOT_ALLOWED')
    return paths

def stage(output):
    checked=check_source(); out=new_run_directory(output)
    files={}
    target=out/'SOURCE_ONLY_CHECKPOINT.zip'
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as handle:
        with zipfile.ZipFile(handle,'w',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
            for name in selected_paths():
                raw=read_bytes(ROOT/name)
                files[name]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}
                z.writestr('EFS_LIVE_VALIDATION_LAUNCHER_V001/'+name,raw)
        handle.flush();os.fsync(handle.fileno())
    result={'schema':'efs-github-checkpoint-staging/1','status':'LOCAL_SOURCE_BUNDLE_REQUIRES_OWNER_REVIEW',
            'source_inventory_sha256':checked['source_inventory_sha256'],'files':files,
            'zip_sha256':hashlib.sha256(read_bytes(target)).hexdigest(),'zip_path':str(target),
            'repository':'josephrfleming/llm_project','suggested_branch':'checkpoint/efs-offline-009-live-launcher-v001',
            'github_writes':0,'git_commands_executed':0,'reviewed_source_only':True,
            'credential_scanning_is_exhaustive':False,
            'excludes':'RUNS_AUTHORITY_CREDENTIALS_CHECKPOINT_ARCHIVES_PRIVATE_EVIDENCE',
            'restore_requirement':'Keep original V002 ZIP and exact local receipts separately; source-only backup is not standalone evidence backup.'}
    write_json(out/'CHECKPOINT_MANIFEST.json',result)
    return {k:v for k,v in result.items() if k!='files'}
