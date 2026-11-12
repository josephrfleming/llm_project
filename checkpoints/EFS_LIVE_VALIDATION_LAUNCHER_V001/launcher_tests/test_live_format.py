"""Simulated live-format tests ONLY. Factories are replaced with local pipes.

These tests manufacture authority structures under scratch. They do not record a
production owner authorization, perform DNS/TLS, or yield provider observations.
"""
import base64
from contextlib import ExitStack
from copy import deepcopy
import json
import time
import unittest
from unittest.mock import patch
from launcher import ROOT,LIVE
from launcher import engine
from launcher.authority import Controller
from launcher.transport import LiveTransport
from launcher.storage import read_json,digest,canonical
from launcher.protocol import cells
from efs_bridge import fixtures
from efs_bridge.https_transport import AuthoredWorkerFactory
from efs_bridge.transport_replay import encoded_http
from .helpers import bundle,store_for

class Interrupted(BaseException):pass

class SimulatedLiveFormatTests(unittest.TestCase):
    def setup_scope(self,replies=None):
        b=bundle();store=store_for(b);ctrl=Controller(store)
        b=ctrl.consume(digest(b['contract']),digest(b['grant']))
        originals=fixtures.smoke()[1] if replies is None else replies
        factories=[AuthoredWorkerFactory([encoded_http(x['body'],status=x['http_status'])]) for x in originals]
        calls=[]
        def fake_actual(argv,**kwargs):
            self.assertTrue(factories,'No extra attempts permitted')
            calls.append(argv)
            return factories.pop(0)(argv,**kwargs)
        stack=ExitStack()
        stack.enter_context(patch('launcher.transport.production_store',return_value=store))
        stack.enter_context(patch('launcher.transport._actual_worker_factory',fake_actual))
        stack.enter_context(patch('efs_bridge.https_transport._actual_worker_factory',fake_actual))
        self.addCleanup(stack.close)
        return b,ctrl,LiveTransport(b,'INERT_SYNTHETIC_CREDENTIAL_NOT_A_REAL_KEY'),calls

    def test_full_simulated_live_path_bindings_and_report_counts(self):
        b,ctrl,tr,calls=self.setup_scope();out=ROOT/'scratch'/('live-'+b['contract']['run_id'])
        done=engine.run(cells(),tr,out,authority=b);found=engine.inspect(out,done['manifest_sha256'])
        self.assertEqual(len(calls),36);self.assertEqual(found['new_provider_requests'],36)
        self.assertIsNone(found['actual_new_charges_usd'])
        self.assertEqual(found['reservation_status'],'HELD_NO_RELEASE')
        report=engine.public_report(found)
        self.assertEqual(report['observations']['provider_observations']['recorded_compatible_model_responses'],36)
        self.assertTrue(report['launcher_authority_validation']['validated_by_reconstruction'])
        self.assertTrue(ctrl.store.exists('CONSUMED.json'))
        # This assertion is simulated locally; receipt explicitly records zero real provider requests.
        self.assertNotIn('INERT_SYNTHETIC_CREDENTIAL_NOT_A_REAL_KEY',canonical(report).decode())

    def test_network_capability_without_consumption_is_rejected(self):
        b=bundle();store=store_for(b)
        with patch('launcher.transport.production_store',return_value=store),\
             patch('launcher.transport.exchange_with_worker',side_effect=AssertionError('SHOULD_NOT_SEND')) as send:
            with self.assertRaises(FileNotFoundError):LiveTransport(b,'INERT')
            send.assert_not_called()

    def test_no_live_exchange_without_durable_manifest_and_dispatch(self):
        b,ctrl,tr,calls=self.setup_scope()
        from efs_bridge import wire
        iface=engine.make_interface(cells()[0]['scenario']);prepared=wire.prepare(iface,wire.initial_history(iface),'r')
        with self.assertRaises(FileNotFoundError):tr.exchange(prepared,10**9,deadline_ns=time.monotonic_ns()+10**9,capture_sink=lambda raw:None)
        self.assertEqual(calls,[])

    def test_wrong_output_path_and_modified_cell_set_never_dispatch(self):
        from .helpers import path
        b,ctrl,tr,calls=self.setup_scope()
        with self.assertRaises(ValueError):engine.run(cells(),tr,path('wrong-output'),authority=b)
        out=ROOT/'scratch'/('live-'+b['contract']['run_id'])
        with self.assertRaises(ValueError):engine.run(cells()[:1],tr,out,authority=b)
        self.assertEqual(calls,[])

    def test_crash_after_dispatch_cannot_resume_or_reconsume(self):
        b,ctrl,tr,calls=self.setup_scope();out=ROOT/'scratch'/('live-'+b['contract']['run_id'])
        def hook(kind,event):
            if kind=='DISPATCH':raise Interrupted()
        with self.assertRaises(Interrupted):engine.run(cells(),tr,out,authority=b,hook=hook)
        self.assertEqual(calls,[])
        m=read_json(out/'MANIFEST.json');found=engine.inspect(out,digest(m))
        self.assertEqual(found['terminal'],'UNCERTAIN_DISPATCH');self.assertFalse(found['accounting_complete'])
        with self.assertRaises(ValueError):ctrl.consume(digest(b['contract']),digest(b['grant']))

    def test_http_error_retains_allowance_and_never_retries(self):
        replies=fixtures.smoke()[1];replies[0]['http_status']=429
        b,ctrl,tr,calls=self.setup_scope(replies);out=ROOT/'scratch'/('live-'+b['contract']['run_id'])
        done=engine.run(cells(),tr,out,authority=b);found=engine.inspect(out,done['manifest_sha256'])
        self.assertEqual(len(calls),1);self.assertEqual(found['gross_reserved_allowance_usd'],'0.213216')
        self.assertEqual(found['terminal'],'HALTED');self.assertFalse(found['reservations_released'])

    def test_missing_usage_halts_simulated_live_admission(self):
        replies=fixtures.smoke()[1];v=json.loads(replies[0]['body']);v['usage']=None;replies[0]['body']=canonical(v)
        b,ctrl,tr,calls=self.setup_scope(replies);out=ROOT/'scratch'/('live-'+b['contract']['run_id'])
        done=engine.run(cells(),tr,out,authority=b);found=engine.inspect(out,done['manifest_sha256'])
        self.assertEqual(len(calls),1);self.assertFalse(found['accounting_complete'])
        self.assertEqual(len(found['cells'][0]['receipts']),1)

    def test_consumed_authority_cannot_be_relabelled_to_another_run(self):
        b,ctrl,tr,calls=self.setup_scope();changed=deepcopy(b);changed['contract']['run_id']='f'*32
        with self.assertRaises(ValueError):tr.assert_authority(changed)
        self.assertEqual(calls,[])
