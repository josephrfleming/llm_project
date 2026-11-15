import time,uuid
from copy import deepcopy
from launcher import ROOT,VERSION,EXERCISE
from launcher.storage import digest,new_run_directory
from launcher.protocol import specification
from launcher.authority import (host_identity,utc,account_template,expected_phrase,AUTHORIZATION_WINDOW_NS)
from launcher.binding import source_inventory,pin
from launcher.state import StateStore

def path(prefix='test'):
    return ROOT/'scratch'/(prefix+'-'+uuid.uuid4().hex)

def bundle():
    spec=specification();rid=uuid.uuid4().hex;at=time.monotonic_ns()
    c={'schema':'efs-single-use-contract/1','version':VERSION,'exercise_id':EXERCISE,'run_id':rid,'prepared_utc':utc(),
       'source_inventory_sha256':pin(source_inventory()),'host_binding':host_identity(),'specification':spec,
       'specification_sha256':digest(spec),'verification_receipt_sha256':'0'*64,'output_path':str(ROOT/'scratch'/('live-'+rid)),
       'authorization_state':'PROPOSED_NOT_AUTHORIZED','single_use_state_scope':'OWNER_UID_HOST_LOCAL_NO_ROLLBACK_GUARANTEE'}
    a=account_template();a['checks']={k:True for k in a['checks']};a['reviewed_utc']=utc()
    a['retention_mode']='DEFAULT_LOGGING_ACCEPTED';a['github_checkpoint_status']='OWNER_EXPLICITLY_DEFERS_PUSH_LOCAL_ARCHIVE_PRESERVED'
    r={'schema':'efs-experimental-readiness/1','contract_sha256':digest(c),'source_inventory_sha256':c['source_inventory_sha256'],
       'account_review':a,'reviewed_utc':utc(),'status':'READY_FOR_SEPARATE_OWNER_AUTHORIZATION',
       'live_authorized':False,'verification_receipt_sha256':'0'*64}
    g={'schema':'efs-owner-live-grant/1','contract_sha256':digest(c),'readiness_sha256':digest(r),
       'source_inventory_sha256':c['source_inventory_sha256'],'exercise_id':EXERCISE,'grant_id':uuid.uuid4().hex,
       'owner_statement':expected_phrase(digest(c)),'authorized_utc':utc(),'authorized_at_ns':at,
       'expires_at_ns':at+AUTHORIZATION_WINDOW_NS,'boot_id':c['host_binding']['boot_id'],'max_launches':1,
       'new_cap_usd':'11.00','historical_hold_usd':'23.28','unresolved_historical_usage':['004']}
    used={'schema':'efs-consumed-grant/1','contract_sha256':digest(c),'grant_sha256':digest(g),'run_id':rid,
          'run_start_ns':at+1,'deadline_ns':at+1+5400*10**9,'consumed_utc':utc(),'boot_id':g['boot_id'],'status':'CONSUMED_NO_RELAUNCH'}
    return {'contract':c,'readiness':r,'grant':g,'consumption':used}

def store_for(b,*,grant=True,used=False):
    p=new_run_directory(path('governance-fixture'));s=StateStore(p/'state').create()
    s.write('CONTRACT.json',b['contract']);s.write('READINESS.json',b['readiness'])
    if grant:s.write('GRANT.json',b['grant'])
    if used:s.write('CONSUMED.json',b['consumption'])
    return s
