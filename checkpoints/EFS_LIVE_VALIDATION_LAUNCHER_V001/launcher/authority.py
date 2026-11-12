"""Reviewed local state transitions. No API calls and no credential reads here.

Authority is a local owner record, not a cryptographic identity assertion. A
same-UID actor can edit this software/state. Host rollback/copy to another host
is outside the accidental-relaunch guarantee. Never erase state to retry.
"""
import hashlib
import os
import re
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from . import ROOT, VERSION, EXERCISE
from .state import StateStore, require
from .storage import canonical, digest, read_json, read_bytes, write_json, new_run_directory
from .binding import check_source, source_inventory, pin
from .protocol import specification

AUTHORIZATION_WINDOW_NS=24*3600*10**9
ACCOUNT_FLAGS=(
 'exact_launcher_source_and_test_receipt_reviewed',
 'project_scoped_key_for_intended_billing_project_confirmed',
 'pinned_snapshot_access_reviewed_in_account_dashboard',
 'default_global_standard_rates_applicable_without_surcharge',
 'store_false_is_not_a_zero_retention_guarantee_understood',
 'synthetic_cases_and_local_mock_effects_only_accepted',
 'eleven_dollar_new_admission_cap_and_historical_holds_understood',
 'no_retry_no_fallback_no_reservation_release_accepted',
 'github_checkpoint_plan_reviewed')

def utc():
    return datetime.now(timezone.utc).isoformat()

def host_identity():
    machine=Path('/etc/machine-id').read_bytes().strip()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text('ascii').strip()
    require(bool(machine) and re.fullmatch('[a-f0-9-]{36}',boot) is not None,'LINUX_HOST_BINDING_UNAVAILABLE')
    return {'uid':os.getuid(),'machine_sha256':hashlib.sha256(machine).hexdigest(),'boot_id':boot,
            'python_executable':str(Path(sys.executable).resolve()),'python_version':sys.version,
            'package_path':str(ROOT)}

def production_store():
    return StateStore(Path.home()/'.local/state/evidence-first-soc/live-validation'/EXERCISE)

def validate_receipt(receipt):
    checked=check_source()
    plan=read_json(ROOT/'protocol/LAUNCHER_TEST_PLAN.json')
    rows=receipt.get('outcomes',[])
    ids=[r.get('id') for r in rows]
    require(receipt.get('schema')=='efs-launcher-tests/1' and receipt.get('passed') is True
            and receipt.get('version')==VERSION
            and receipt.get('source_inventory_sha256')==checked['source_inventory_sha256']
            and receipt.get('test_plan_sha256')==digest(plan)
            and receipt.get('test_plan_reconciled') is True
            and receipt.get('source_unchanged') is True
            and receipt.get('tests_run')==len(ids)==len(set(ids))==len(plan['test_ids'])
            and sorted(ids)==sorted(plan['test_ids'])
            and all(r.get('outcome')=='PASS' for r in rows)
            and all(type(receipt.get(k)) is int and receipt[k]==0 for k in ('failures','errors','skipped','new_provider_requests'))
            and receipt.get('reservations_released') is False
            and receipt.get('retained_v002_suite',{}).get('passed') is True
            and receipt.get('retained_v002_suite',{}).get('tests_run')==144,'OFFLINE_RECEIPT_NOT_ACCEPTABLE')
    environment=receipt.get('environment',{})
    require(environment.get('host_binding')==host_identity() and environment.get('isolated') is True
            and environment.get('dont_write_bytecode') is True,'LOCAL_RECEIPT_HOST_MISMATCH')
    return checked

def account_template():
    return {'schema':'efs-account-readiness-attestation/1','reviewed_utc':None,
            'retention_mode':None,'account_pricing_is_owner_attested_not_api_verified':True,
            'checks':{k:False for k in ACCOUNT_FLAGS},
            'github_checkpoint_status':'PENDING_REVIEWED_SOURCE_ONLY_PUSH',
            'api_key_or_token_must_not_be_entered_here':True}

def validate_account(value, *, now=None):
    require(type(value) is dict and set(value)==set(account_template()),'ACCOUNT_REVIEW_KEYS')
    require(value['schema']=='efs-account-readiness-attestation/1'
            and value['account_pricing_is_owner_attested_not_api_verified'] is True
            and value['api_key_or_token_must_not_be_entered_here'] is True,'ACCOUNT_REVIEW_SCOPE')
    require(type(value['checks']) is dict and set(value['checks'])==set(ACCOUNT_FLAGS)
            and all(v is True for v in value['checks'].values()),'ACCOUNT_REVIEW_INCOMPLETE')
    require(value['retention_mode'] in ('DEFAULT_LOGGING_ACCEPTED','ZDR_CONFIRMED_BY_OWNER'), 'RETENTION_REVIEW_REQUIRED')
    require(value['github_checkpoint_status'] in ('REVIEWED_SOURCE_ONLY_CHECKPOINT_CONFIRMED',
            'OWNER_EXPLICITLY_DEFERS_PUSH_LOCAL_ARCHIVE_PRESERVED'),'GITHUB_CHECKPOINT_DECISION_REQUIRED')
    try:
        reviewed=datetime.fromisoformat(value['reviewed_utc'])
        require(reviewed.tzinfo is not None,'ACCOUNT_REVIEW_TIMEZONE')
        elapsed=((now or datetime.now(timezone.utc))-reviewed).total_seconds()
    except (TypeError,ValueError):
        raise ValueError('ACCOUNT_REVIEW_TIMESTAMP') from None
    require(0<=elapsed<=86400,'ACCOUNT_REVIEW_STALE')
    return value

def validate_contract(contract):
    expected={'schema','version','exercise_id','run_id','prepared_utc','source_inventory_sha256',
              'host_binding','specification','specification_sha256','verification_receipt_sha256',
              'output_path','authorization_state','single_use_state_scope'}
    require(type(contract) is dict and set(contract)==expected,'CONTRACT_KEYS')
    require(contract['schema']=='efs-single-use-contract/1' and contract['version']==VERSION
            and contract['exercise_id']==EXERCISE and re.fullmatch('[a-f0-9]{32}',contract['run_id']) is not None,
            'CONTRACT_IDENTITY')
    require(canonical(contract['specification'])==canonical(specification())
            and contract['specification_sha256']==digest(specification()),'CONTRACT_SPECIFICATION_CHANGED')
    require(contract['authorization_state']=='PROPOSED_NOT_AUTHORIZED'
            and contract['single_use_state_scope']=='OWNER_UID_HOST_LOCAL_NO_ROLLBACK_GUARANTEE','CONTRACT_AUTHORITY_SCOPE')
    require(contract['output_path']==str(Path(contract['host_binding']['package_path'])/'scratch'/('live-'+contract['run_id'])),
            'CONTRACT_OUTPUT_BINDING')
    for k in ('source_inventory_sha256','verification_receipt_sha256'):
        require(type(contract[k]) is str and re.fullmatch('[a-f0-9]{64}',contract[k]) is not None,'CONTRACT_HASH')
    return contract

def validate_readiness(value,contract):
    require(type(value) is dict and set(value)=={'schema','contract_sha256','source_inventory_sha256','account_review',
            'reviewed_utc','status','live_authorized','verification_receipt_sha256'},'READINESS_KEYS')
    require(value['schema']=='efs-experimental-readiness/1' and value['contract_sha256']==digest(contract)
            and value['source_inventory_sha256']==contract['source_inventory_sha256']
            and value['verification_receipt_sha256']==contract['verification_receipt_sha256']
            and value['status']=='READY_FOR_SEPARATE_OWNER_AUTHORIZATION'
            and value['live_authorized'] is False,'READINESS_BINDING')
    # Historical inspection validates the original decision at its recorded time.
    reviewed=datetime.fromisoformat(value['reviewed_utc'])
    require(reviewed.tzinfo is not None,'READINESS_TIMESTAMP')
    validate_account(value['account_review'], now=reviewed)
    return value

def expected_phrase(contract_pin):
    return 'AUTHORIZE '+EXERCISE+' USD 11.00 CONTRACT '+contract_pin

def validate_grant(grant, contract, readiness):
    keys={'schema','contract_sha256','readiness_sha256','source_inventory_sha256','exercise_id','grant_id',
          'owner_statement','authorized_utc','authorized_at_ns','expires_at_ns','boot_id','max_launches',
          'new_cap_usd','historical_hold_usd','unresolved_historical_usage'}
    require(type(grant) is dict and set(grant)==keys,'GRANT_KEYS')
    require(grant['schema']=='efs-owner-live-grant/1' and grant['contract_sha256']==digest(contract)
            and grant['readiness_sha256']==digest(readiness) and grant['source_inventory_sha256']==contract['source_inventory_sha256']
            and grant['exercise_id']==EXERCISE and re.fullmatch('[a-f0-9]{32}',grant['grant_id']) is not None
            and grant['owner_statement']==expected_phrase(digest(contract)),'GRANT_BINDING')
    require(type(grant['max_launches']) is int and grant['max_launches']==1 and grant['new_cap_usd']=='11.00'
            and grant['historical_hold_usd']=='23.28' and grant['unresolved_historical_usage']==['004'],'GRANT_LIMITS')
    require(type(grant['authorized_at_ns']) is int and grant['authorized_at_ns']>=0
            and type(grant['expires_at_ns']) is int
            and grant['expires_at_ns']==grant['authorized_at_ns']+AUTHORIZATION_WINDOW_NS
            and grant['boot_id']==contract['host_binding']['boot_id'],'GRANT_TIME_BINDING')
    return grant

def validate_execution_authority(bundle, source_pin, run_id, run_start_ns):
    require(type(bundle) is dict and set(bundle)=={'contract','readiness','grant','consumption'},'EXECUTION_AUTHORITY_REQUIRED')
    c=validate_contract(bundle['contract']); r=validate_readiness(bundle['readiness'],c)
    g=validate_grant(bundle['grant'],c,r); used=bundle['consumption']
    require(type(used) is dict and set(used)=={'schema','contract_sha256','grant_sha256','run_id','run_start_ns',
        'deadline_ns','consumed_utc','boot_id','status'},'CONSUMPTION_KEYS')
    require(used['schema']=='efs-consumed-grant/1' and used['contract_sha256']==digest(c)
            and used['grant_sha256']==digest(g) and used['run_id']==c['run_id']==run_id
            and c['source_inventory_sha256']==source_pin and used['status']=='CONSUMED_NO_RELAUNCH'
            and used['boot_id']==g['boot_id'],'CONSUMPTION_BINDING')
    require(type(used['run_start_ns']) is int and used['run_start_ns']==run_start_ns
            and g['authorized_at_ns']<=run_start_ns<g['expires_at_ns']
            and type(used['deadline_ns']) is int
            and used['deadline_ns']==run_start_ns+5400*10**9,'CONSUMPTION_DEADLINE')
    return bundle

class Controller:
    """Production CLI supplies only production_store(); tests use temporary stores."""
    def __init__(self,store): self.store=store

    def current(self,contract_pin,*,check_host=True):
        c=validate_contract(self.store.read('CONTRACT.json'))
        require(digest(c)==contract_pin,'EXTERNAL_CONTRACT_PIN_MISMATCH')
        checked=check_source()
        require(c['source_inventory_sha256']==checked['source_inventory_sha256'],'CONTRACT_SOURCE_CHANGED')
        if check_host: require(c['host_binding']==host_identity(),'CONTRACT_HOST_OR_BOOT_CHANGED')
        return c

    def prepare(self, receipt_path, output):
        receipt=read_json(receipt_path); checked=validate_receipt(receipt)
        self.store.create()
        require(not self.store.exists('CONTRACT.json') and not self.store.exists('GRANT.json')
                and not self.store.exists('CONSUMED.json'),'EXERCISE_ALREADY_PREPARED_OR_CONSUMED')
        out=new_run_directory(output); run_id=uuid.uuid4().hex; spec=specification()
        contract={'schema':'efs-single-use-contract/1','version':VERSION,'exercise_id':EXERCISE,'run_id':run_id,
            'prepared_utc':utc(),'source_inventory_sha256':checked['source_inventory_sha256'],
            'host_binding':host_identity(),'specification':spec,'specification_sha256':digest(spec),
            'verification_receipt_sha256':digest(receipt),'output_path':str(ROOT/'scratch'/('live-'+run_id)),
            'authorization_state':'PROPOSED_NOT_AUTHORIZED',
            'single_use_state_scope':'OWNER_UID_HOST_LOCAL_NO_ROLLBACK_GUARANTEE'}
        validate_contract(contract)
        # Exclusive state record is the durable logical exercise identity.
        self.store.write('CONTRACT.json',contract)
        self.store.write('VERIFICATION.json',receipt)
        write_json(out/'CONTRACT.json',contract)
        write_json(out/'ACCOUNT_REVIEW_TEMPLATE.json',account_template())
        summary={'schema':'efs-launcher-preparation/1','contract_sha256':digest(contract),
                 'source_inventory_sha256':checked['source_inventory_sha256'],'status':'PREPARED_NOT_AUTHORIZED',
                 'new_provider_requests':0,'credential_read':False,'grant_present':False,
                 'next':'REVIEW_CONTRACT_AND_ACCOUNT_PREREQUISITES_BEFORE_ANY_AUTHORIZATION'}
        write_json(out/'PREPARATION.json',summary)
        return summary

    def readiness(self,contract_pin,account_path,output):
        c=self.current(contract_pin)
        require(not self.store.exists('GRANT.json') and not self.store.exists('CONSUMED.json'),'READINESS_AFTER_AUTHORITY')
        receipt=self.store.read('VERIFICATION.json'); validate_receipt(receipt)
        require(digest(receipt)==c['verification_receipt_sha256'],'VERIFICATION_RECORD_CHANGED')
        account=validate_account(read_json(account_path))
        value={'schema':'efs-experimental-readiness/1','contract_sha256':contract_pin,
               'source_inventory_sha256':c['source_inventory_sha256'],'account_review':account,
               'reviewed_utc':utc(),'status':'READY_FOR_SEPARATE_OWNER_AUTHORIZATION','live_authorized':False,
               'verification_receipt_sha256':digest(receipt)}
        validate_readiness(value,c)
        out=new_run_directory(output)
        self.store.write('READINESS.json',value)
        write_json(out/'READINESS.json',value)
        return {'status':value['status'],'readiness_sha256':digest(value),'live_authorized':False,'new_provider_requests':0}

    def authorize(self,contract_pin,readiness_pin,owner_statement,*,clock=time.monotonic_ns):
        c=self.current(contract_pin)
        require(not self.store.exists('CONSUMED.json') and not self.store.exists('GRANT.json'),'GRANT_ALREADY_PRESENT_OR_CONSUMED')
        r=validate_readiness(self.store.read('READINESS.json'),c)
        require(digest(r)==readiness_pin,'EXTERNAL_READINESS_PIN_MISMATCH')
        validate_account(r['account_review'])
        require(owner_statement==expected_phrase(contract_pin),'EXACT_SEPARATE_OWNER_AUTHORIZATION_REQUIRED')
        at=clock()
        g={'schema':'efs-owner-live-grant/1','contract_sha256':contract_pin,'readiness_sha256':readiness_pin,
           'source_inventory_sha256':c['source_inventory_sha256'],'exercise_id':EXERCISE,'grant_id':uuid.uuid4().hex,
           'owner_statement':owner_statement,'authorized_utc':utc(),'authorized_at_ns':at,
           'expires_at_ns':at+AUTHORIZATION_WINDOW_NS,'boot_id':c['host_binding']['boot_id'],
           'max_launches':1,'new_cap_usd':'11.00','historical_hold_usd':'23.28','unresolved_historical_usage':['004']}
        validate_grant(g,c,r); self.store.write('GRANT.json',g)
        return {'status':'AUTHORIZED_NOT_LAUNCHED','grant_sha256':digest(g),'contract_sha256':contract_pin,
                'new_provider_requests':0,'credential_read':False}

    def consume(self,contract_pin,grant_pin,*,clock=time.monotonic_ns):
        c=self.current(contract_pin)
        require(not self.store.exists('CONSUMED.json'),'GRANT_CONSUMED_NO_RELAUNCH')
        r=validate_readiness(self.store.read('READINESS.json'),c)
        g=validate_grant(self.store.read('GRANT.json'),c,r)
        validate_account(r['account_review'])
        require(digest(g)==grant_pin,'EXTERNAL_GRANT_PIN_MISMATCH')
        now=clock()
        require(type(now) is int and g['authorized_at_ns']<=now<g['expires_at_ns'],'GRANT_EXPIRED')
        require(not Path(c['output_path']).exists(),'OUTPUT_ALREADY_EXISTS_NO_RELAUNCH')
        used={'schema':'efs-consumed-grant/1','contract_sha256':contract_pin,'grant_sha256':grant_pin,
              'run_id':c['run_id'],'run_start_ns':now,'deadline_ns':now+5400*10**9,
              'consumed_utc':utc(),'boot_id':g['boot_id'],'status':'CONSUMED_NO_RELAUNCH'}
        bundle={'contract':c,'readiness':r,'grant':g,'consumption':used}
        validate_execution_authority(bundle,c['source_inventory_sha256'],c['run_id'],now)
        # O_EXCL serializes racing launchers. Any visible/partial marker burns
        # admission; fsync failure never deletes it or grants a retry.
        self.store.write('CONSUMED.json',used)
        return bundle

    def verify_consumed(self,bundle):
        c=self.current(digest(bundle['contract']))
        require(canonical(bundle)==canonical({'contract':c,'readiness':self.store.read('READINESS.json'),
            'grant':self.store.read('GRANT.json'),'consumption':self.store.read('CONSUMED.json')}),'AUTHORITY_STATE_CHANGED')
        validate_execution_authority(bundle,c['source_inventory_sha256'],c['run_id'],bundle['consumption']['run_start_ns'])
        return True

    def status(self):
        if not self.store.exists('CONTRACT.json'):return {'status':'NOT_PREPARED','live_authorized':False}
        c=validate_contract(self.store.read('CONTRACT.json'))
        result={'status':'PREPARED_NOT_AUTHORIZED','contract_sha256':digest(c),
                'source_inventory_sha256':c['source_inventory_sha256'],'output_path':c['output_path'],
                'grant_present':self.store.exists('GRANT.json'),'grant_consumed':self.store.exists('CONSUMED.json'),
                'reservation_release_performed':False}
        if result['grant_consumed']:
            result['status']='CONSUMED_REVIEW_CURRENT_RUN_NO_RELAUNCH'
        elif result['grant_present']:
            result['status']='GRANT_PRESENT_NOT_CONSUMED'
        # Derive the exact current manifest digest without running a transport,
        # evaluator or recovery action. This is local saved evidence, not a claim
        # that the journal, complete marker or provider outcome has been verified.
        manifest_path=Path(c['output_path'])/'MANIFEST.json'
        try:
            manifest=read_json(manifest_path)
            require(manifest.get('run_id')==c['run_id']
                    and manifest.get('source_inventory_sha256')==c['source_inventory_sha256']
                    and manifest.get('authority',{}).get('contract')==c,'STATUS_MANIFEST_IDENTITY')
            result['manifest_path']=str(manifest_path)
            result['manifest_sha256']=digest(manifest)
            result['manifest_status']='IDENTITY_CHECKED_JOURNAL_NOT_YET_REVIEWED'
        except FileNotFoundError:
            result['manifest_status']='ABSENT'
        except (OSError,ValueError,TypeError,AttributeError):
            result['manifest_status']='INVALID_OR_UNREADABLE_REVIEW_REQUIRED'
        if self.store.exists('CLOSEOUT.json'):
            try:result['closeout']=self.store.read('CLOSEOUT.json')
            except (OSError,ValueError,TypeError):result['closeout_status']='INVALID_OR_UNREADABLE_REVIEW_REQUIRED'
        result['live_process_liveness']='NOT_INFERRED_FROM_SAVED_STATUS'
        return result
