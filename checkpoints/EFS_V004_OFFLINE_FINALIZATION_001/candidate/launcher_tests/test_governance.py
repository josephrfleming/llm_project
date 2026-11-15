import concurrent.futures
from copy import deepcopy
from datetime import datetime,timezone,timedelta
import os
import unittest
from unittest.mock import patch
from launcher import ROOT
from launcher.authority import (Controller,validate_account,account_template,validate_contract,
    validate_execution_authority,validate_receipt,expected_phrase,validate_grant,validate_readiness)
from launcher.state import StateStore
from launcher.storage import digest,new_run_directory,write_json
from launcher.binding import check_source
from .helpers import bundle,store_for,path

class GovernanceTests(unittest.TestCase):
    def setUp(self):
        self.b=bundle();self.c=self.b['contract'];self.r=self.b['readiness'];self.g=self.b['grant']

    def test_pinned_contract_and_structural_execution_chain(self):
        validate_contract(self.c)
        validate_execution_authority(self.b,self.c['source_inventory_sha256'],self.c['run_id'],self.b['consumption']['run_start_ns'])

    def test_proposed_template_never_passes_readiness(self):
        with self.assertRaises(ValueError):validate_account(account_template())

    def test_each_account_flag_is_required_true_not_numeric(self):
        for key in self.r['account_review']['checks']:
            for bad in (False,1,None,'true'):
                with self.subTest(key=key,bad=bad):
                    a=deepcopy(self.r['account_review']);a['checks'][key]=bad
                    with self.assertRaises(ValueError):validate_account(a)

    def test_retention_and_github_decisions_are_required(self):
        for key in ('retention_mode','github_checkpoint_status'):
            a=deepcopy(self.r['account_review']);a[key]='UNKNOWN'
            with self.subTest(key=key),self.assertRaises(ValueError):validate_account(a)

    def test_stale_future_and_naive_account_review_rejected(self):
        for when in ((datetime.now(timezone.utc)-timedelta(days=2)).isoformat(),
                     (datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),datetime.now().isoformat()):
            a=deepcopy(self.r['account_review']);a['reviewed_utc']=when
            with self.subTest(when=when),self.assertRaises(ValueError):validate_account(a)

    def test_unknown_account_field_rejected_including_secret_field(self):
        a=deepcopy(self.r['account_review']);a['api_key']='INERT_TEST_NOT_A_KEY'
        with self.assertRaises(ValueError):validate_account(a)

    def test_contract_rejects_changed_caps_cells_or_endpoint(self):
        for key,value in (('endpoint','https://example.test'),('cells',[]),('automatic_retries',1)):
            c=deepcopy(self.c);c['specification'][key]=value;c['specification_sha256']=digest(c['specification'])
            with self.subTest(key=key),self.assertRaises(ValueError):validate_contract(c)

    def test_contract_rejects_output_relocation(self):
        c=deepcopy(self.c);c['output_path']=str(ROOT/'scratch/wrong')
        with self.assertRaises(ValueError):validate_contract(c)

    def test_readiness_does_not_authorize_and_must_bind_contract(self):
        validate_readiness(self.r,self.c)
        self.assertIs(self.r['live_authorized'],False)
        changed=deepcopy(self.r);changed['contract_sha256']='1'*64
        with self.assertRaises(ValueError):validate_readiness(changed,self.c)

    def test_no_launch_without_grant(self):
        ctrl=Controller(store_for(self.b,grant=False))
        with self.assertRaises(FileNotFoundError):ctrl.consume(digest(self.c),digest(self.g))
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))

    def test_wrong_authorization_statement_cannot_write_grant(self):
        ctrl=Controller(store_for(self.b,grant=False))
        with self.assertRaises(ValueError):ctrl.authorize(digest(self.c),digest(self.r),'ok go ahead')
        self.assertFalse(ctrl.store.exists('GRANT.json'))

    def test_authorization_is_separate_exclusive_and_no_consumption(self):
        ctrl=Controller(store_for(self.b,grant=False))
        result=ctrl.authorize(digest(self.c),digest(self.r),expected_phrase(digest(self.c)))
        self.assertEqual(result['status'],'AUTHORIZED_NOT_LAUNCHED')
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))
        with self.assertRaises(ValueError):ctrl.authorize(digest(self.c),digest(self.r),expected_phrase(digest(self.c)))

    def test_wrong_external_contract_and_readiness_pins_reject(self):
        ctrl=Controller(store_for(self.b,grant=False))
        for cp,rp in (('1'*64,digest(self.r)),(digest(self.c),'1'*64)):
            with self.subTest(cp=cp),self.assertRaises(ValueError):ctrl.authorize(cp,rp,expected_phrase(cp))

    def test_consume_is_single_use(self):
        ctrl=Controller(store_for(self.b))
        got=ctrl.consume(digest(self.c),digest(self.g))
        self.assertEqual(got['consumption']['deadline_ns']-got['consumption']['run_start_ns'],5400*10**9)
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))

    def test_two_racing_consumers_have_one_winner(self):
        ctrl=Controller(store_for(self.b))
        def attempt(_):
            try:ctrl.consume(digest(self.c),digest(self.g));return True
            except (ValueError,FileExistsError):return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(attempt,range(2)))
        self.assertEqual(sum(results),1)
        self.assertTrue(ctrl.store.exists('CONSUMED.json'))

    def test_partial_or_corrupt_consumption_still_blocks_relaunch(self):
        ctrl=Controller(store_for(self.b));ctrl.store.write('CONSUMED.json',{})
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))
        self.assertTrue(ctrl.status()['grant_consumed'])

    def test_consumption_fsync_failure_never_restores_grant(self):
        ctrl=Controller(store_for(self.b))
        with patch('launcher.state.os.fsync',side_effect=OSError('INJECTED_FSYNC')):
            with self.assertRaises(OSError):ctrl.consume(digest(self.c),digest(self.g))
        self.assertTrue(ctrl.store.exists('CONSUMED.json'))
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))

    def test_grant_exact_expiry_blocks_start(self):
        ctrl=Controller(store_for(self.b))
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g),clock=lambda:self.g['expires_at_ns'])
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))

    def test_reboot_binding_blocks_launch(self):
        ctrl=Controller(store_for(self.b));changed=deepcopy(self.c['host_binding']);changed['boot_id']='0'*36
        with patch('launcher.authority.host_identity',return_value=changed):
            with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))

    def test_source_change_blocks_launch_before_consumption(self):
        ctrl=Controller(store_for(self.b));checked=check_source();checked['source_inventory_sha256']='1'*64
        with patch('launcher.authority.check_source',return_value=checked):
            with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))

    def test_wrong_grant_pin_blocks_start(self):
        ctrl=Controller(store_for(self.b))
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),'0'*64)
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))

    def test_existing_run_output_blocks_before_consumption(self):
        ctrl=Controller(store_for(self.b));new_run_directory(self.c['output_path'])
        with self.assertRaises(ValueError):ctrl.consume(digest(self.c),digest(self.g))
        self.assertFalse(ctrl.store.exists('CONSUMED.json'))

    def test_historical_holds_and_one_launch_limit_cannot_be_broadened(self):
        for key,val in (('max_launches',2),('max_launches',True),('new_cap_usd','12.00'),('historical_hold_usd','0'),('unresolved_historical_usage',[])):
            g=deepcopy(self.g);g[key]=val
            with self.subTest(key=key,val=val),self.assertRaises(ValueError):validate_grant(g,self.c,self.r)

    def test_deadline_extension_invalidates_consumption(self):
        b=deepcopy(self.b);b['consumption']['deadline_ns']+=1
        with self.assertRaises(ValueError):validate_execution_authority(b,self.c['source_inventory_sha256'],self.c['run_id'],b['consumption']['run_start_ns'])

    def test_consumed_state_must_match_retained_authority(self):
        ctrl=Controller(store_for(self.b,used=True));self.assertTrue(ctrl.verify_consumed(self.b))
        b=deepcopy(self.b);b['consumption']['consumed_utc']='changed'
        with self.assertRaises(ValueError):ctrl.verify_consumed(b)

    def test_v002_receipt_cannot_stand_in_for_new_launcher_receipt(self):
        from launcher.storage import read_json
        with self.assertRaises(ValueError):validate_receipt(read_json(ROOT/'checkpoint/V002_OWNER_TEST_RESULTS.json'))

    def test_prepare_has_no_credential_or_transport_side_effect(self):
        out=path('prepare');receipt_dir=new_run_directory(path('receipt'))
        rp=receipt_dir/'TEST_RESULTS.json';write_json(rp,{'fixture':'NOT_A_REAL_VERIFICATION_RECEIPT'})
        state_parent=new_run_directory(path('prepare-state'));ctrl=Controller(StateStore(state_parent/'state'))
        with patch('launcher.authority.validate_receipt',return_value=check_source()),\
             patch('launcher.credentials.tty_line',side_effect=AssertionError('NO_TTY')) as tty,\
             patch('launcher.transport.exchange_with_worker',side_effect=AssertionError('NO_NETWORK')) as send:
            result=ctrl.prepare(rp,out)
        self.assertEqual(result['status'],'PREPARED_NOT_AUTHORIZED');tty.assert_not_called();send.assert_not_called()
        self.assertFalse(ctrl.store.exists('GRANT.json'));self.assertFalse(ctrl.store.exists('CONSUMED.json'))
        with patch('launcher.authority.validate_receipt',return_value=check_source()):
            with self.assertRaises(ValueError):ctrl.prepare(rp,path('replacement'))

    def test_status_reads_manifest_pin_without_transport_or_inspection(self):
        ctrl=Controller(store_for(self.b,used=True)); out=new_run_directory(self.c['output_path'])
        manifest={'run_id':self.c['run_id'],'source_inventory_sha256':self.c['source_inventory_sha256'],
                  'authority':self.b}
        write_json(out/'MANIFEST.json',manifest)
        with patch('launcher.engine.inspect',side_effect=AssertionError('NO_RECOVERY')) as inspect, \
             patch('launcher.transport.exchange_with_worker',side_effect=AssertionError('NO_NETWORK')) as send:
            status=ctrl.status()
        self.assertEqual(status['manifest_sha256'],digest(manifest));self.assertTrue(status['grant_consumed'])
        self.assertEqual(status['manifest_status'],'IDENTITY_CHECKED_JOURNAL_NOT_YET_REVIEWED')
        inspect.assert_not_called();send.assert_not_called()

    def test_status_bad_manifest_cannot_hide_consumption(self):
        ctrl=Controller(store_for(self.b,used=True));out=new_run_directory(self.c['output_path'])
        write_json(out/'MANIFEST.json',{'run_id':'not-this-exercise'})
        status=ctrl.status()
        self.assertTrue(status['grant_consumed']);self.assertNotIn('manifest_sha256',status)
        self.assertEqual(status['manifest_status'],'INVALID_OR_UNREADABLE_REVIEW_REQUIRED')

    def test_status_absent_state_does_not_create_it(self):
        state=StateStore(path('absent-state'));status=Controller(state).status()
        self.assertEqual(status['status'],'NOT_PREPARED');self.assertFalse(state.path.exists())
