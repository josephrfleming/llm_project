import base64
from copy import deepcopy
import json
import time
import unittest
from unittest.mock import patch
import uuid
from launcher import ROOT,VENDOR,LIVE,OFFLINE
from launcher import engine
from launcher.protocol import cells as pinned_cells
from launcher.storage import read_json,read_bytes,write_json,new_run_directory,read_journal,canonical,digest
from efs_bridge import fixtures,wire
from efs_bridge.https_transport import AuthoredWorkerFactory
from efs_bridge.transport_replay import AuthoredHTTPSReplay,smoke_transport,encoded_http
from .helpers import path

class Crash(BaseException):pass

def transport_for(exchanges):
    return AuthoredHTTPSReplay([AuthoredWorkerFactory([encoded_http(x['body'],status=x['http_status'])]) for x in exchanges])

class AdapterTests(unittest.TestCase):
    def one(self,*,exchanges=None,hook=None):
        cell,original=fixtures.fixture('write_RAW');tr=transport_for(original if exchanges is None else exchanges);out=path('adapter')
        result=engine.run([cell],tr,out,hook=hook)
        return out,result,engine.inspect(out,result['manifest_sha256']),tr

    def test_twelve_cells_record_36_authored_exchanges_and_24_receipts(self):
        cells,tr=smoke_transport();out=path('rehearsal')
        done=engine.run(cells,tr,out);found=engine.inspect(out,done['manifest_sha256'])
        self.assertEqual(found['status'],'COMPLETE');self.assertEqual(len(found['cells']),12)
        self.assertEqual(len(tr.requests),36);self.assertEqual(sum(len(c['receipts']) for c in found['cells']),24)
        self.assertEqual(found['gross_reserved_allowance_usd'],'7.675776')
        self.assertEqual(found['new_provider_requests'],0)
        for cell in found['cells']:
            self.assertEqual(cell['state']['disposition'],'OPEN');self.assertEqual(len(cell['state']['findings']),1)

    def test_measurements_match_unchanged_v002_engine_exactly(self):
        from efs_bridge import engine as old
        cells,tr=smoke_transport();out=path('parity');done=engine.run(cells,tr,out)
        a=engine.inspect(out,done['manifest_sha256'])
        cells,tr=smoke_transport();oldout=VENDOR/'scratch'/('adapter-parity-'+uuid.uuid4().hex)
        olddone=old.run(cells,tr,oldout);b=old.inspect(oldout,olddone['manifest_sha256'])
        self.assertEqual([x['baseline_report'] for x in a['cells']],[x['baseline_report'] for x in b['cells']])
        self.assertEqual([x['receipts'] for x in a['cells']],[x['receipts'] for x in b['cells']])

    def test_new_protocol_contains_only_fixed_scenarios_not_expected_responses(self):
        self.assertEqual(pinned_cells(),fixtures.smoke()[0])
        for cell in pinned_cells():self.assertEqual(set(cell),{'id','scenario'})

    def test_public_report_keeps_synthetic_origin_and_omits_raw_values(self):
        out,done,found,tr=self.one();report=engine.public_report(found)
        self.assertEqual(report['observations']['provider_observations']['recorded_transport_attempts'],0)
        self.assertFalse(report['raw_wire_exported']);self.assertFalse(report['raw_request_ids_exported'])
        self.assertFalse(report['live_execution_authorized_by_report'])
        self.assertFalse(report['launcher_authority_validation']['validated_by_reconstruction'])

    def test_all_committed_prefixes_reconstruct_without_mock_or_transport(self):
        out,done,found,tr=self.one();m=read_json(out/'MANIFEST.json')
        events=read_journal(out/'JOURNAL.jsonl',m['run_id'])['events']
        with patch('launcher.engine.MockRuntime',side_effect=AssertionError('INSPECTION_MUST_NOT_INVOKE')):
            reducer=engine.Reduction(m,done['manifest_sha256'])
            for event in events:
                reducer.apply(event['kind'],event['data']);summary=reducer.summary()
                self.assertEqual(summary['new_provider_requests'],0)

    def test_inspection_never_redispatches(self):
        out,done,found,tr=self.one()
        with patch('launcher.transport.exchange_with_worker',side_effect=AssertionError('NO_TRANSPORT')):
            self.assertEqual(engine.inspect(out,done['manifest_sha256'])['status'],'COMPLETE')

    def test_live_provenance_cannot_be_applied_to_offline_manifest(self):
        out,done,found,tr=self.one();m=read_json(out/'MANIFEST.json');m['provenance']=LIVE;m['new_provider_requests']=None
        with self.assertRaises(ValueError):engine.Reduction(m,digest(m))

    def test_offline_manifest_cannot_carry_live_authority(self):
        out,done,found,tr=self.one();m=read_json(out/'MANIFEST.json');m['authority']={'forged':True}
        with self.assertRaises(ValueError):engine.Reduction(m,digest(m))

    def test_transport_subclasses_cannot_bypass_exact_transport_admission(self):
        class Forged(AuthoredHTTPSReplay):pass
        cell,_=fixtures.fixture('write_RAW')
        with self.assertRaises(ValueError):engine.run([cell],Forged([]),path('bad-class'))

    def test_missing_usage_stops_later_admission_without_releasing_hold(self):
        cell,replies=fixtures.fixture('write_RAW');v=json.loads(replies[0]['body']);v['usage']=None
        replies[0]['body']=canonical(v)
        out,done,found,tr=self.one(exchanges=replies)
        self.assertEqual(len(tr.requests),1);self.assertFalse(found['accounting_complete'])
        self.assertEqual(found['gross_reserved_allowance_usd'],'0.213216');self.assertFalse(found['reservations_released'])

    def test_unknown_hosted_usage_stops_but_keeps_current_receipt(self):
        cell,replies=fixtures.fixture('write_RAW');v=json.loads(replies[0]['body']);v['tool_usage']={'unknown':1}
        replies[0]['body']=canonical(v)
        out,done,found,tr=self.one(exchanges=replies)
        self.assertEqual(len(tr.requests),1);self.assertEqual(len(found['cells'][0]['receipts']),1)
        self.assertEqual(found['terminal'],'HALTED')

    def test_crash_after_saved_receipt_keeps_finding(self):
        cell,replies=fixtures.fixture('write_RAW');tr=transport_for(replies);out=path('crash')
        def hook(kind,event):
            if kind=='RECEIPT' and event['data']['receipt'].get('name')=='submit_finding':raise Crash()
        # Inspect receipt structure independently; trigger on second receipt.
        count=[0]
        def hook(kind,event):
            if kind=='RECEIPT':
                count[0]+=1
                if count[0]==2:raise Crash()
        with self.assertRaises(Crash):engine.run([cell],tr,out,hook=hook)
        manifest=read_json(out/'MANIFEST.json');found=engine.inspect(out,digest(manifest))
        self.assertEqual(len(found['cells'][0]['state']['findings']),1)
        self.assertNotEqual(found['status'],'COMPLETE');self.assertFalse(found['reservations_released'])

    def test_corrupt_derived_closeout_does_not_hide_committed_journal(self):
        out,done,found,tr=self.one();(out/'CHECKPOINT.json').write_bytes(b'{')
        got=engine.inspect(out,done['manifest_sha256'])
        self.assertEqual(got['status'],'CHECKPOINT_INVALID');self.assertEqual(got['cells'],found['cells'])

    def test_rehashed_actual_worker_origin_in_offline_journal_is_rejected(self):
        out,done,found,tr=self.one();m=read_json(out/'MANIFEST.json');events=read_journal(out/'JOURNAL.jsonl',m['run_id'])['events']
        reducer=engine.Reduction(m,digest(m))
        for event in events:
            data=deepcopy(event['data'])
            if event['kind']=='HTTP':
                data['worker_record']['transport_evidence']['worker_kind']='ISOLATED_HTTPS_WORKER'
                with self.assertRaises(ValueError):reducer.apply('HTTP',data)
                break
            reducer.apply(event['kind'],data)

    def test_manually_rewritten_source_binding_fails(self):
        out,done,found,tr=self.one();m=read_json(out/'MANIFEST.json');m['source_inventory_sha256']='0'*64
        with self.assertRaises(ValueError):engine.Reduction(m,digest(m))
