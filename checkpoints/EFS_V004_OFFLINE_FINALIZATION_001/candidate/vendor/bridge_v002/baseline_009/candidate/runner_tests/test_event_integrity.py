"""Authored adversarial mutations are rehashed; integrity alone must not admit them."""
import base64
import unittest
from unittest.mock import patch
from efs_integration.common import clone
from efs_runner.events import FIELDS
from efs_runner.integrity import read_file
from efs_runner.review import export_review
from .support import *


def rehash(path, events):
    previous = '0' * 64
    for index, event in enumerate(events):
        event['sequence'] = index
        event['event_id'] = event['run_id'] + ':event:' + str(index)
        event['previous_sha256'] = previous
        event['sha256'] = digest({k:v for k,v in event.items() if k != 'sha256'})
        previous = event['sha256']
    path.write_bytes(b'\n'.join(json_bytes(e) for e in events) + b'\n')


class EventIntegrityTests(unittest.TestCase):
    def rejected(self, root, outcome, events, code):
        path = root/'run/JOURNAL.jsonl'
        rehash(path, events)
        original = path.read_bytes()
        with self.assertRaisesRegex(ValueError, code):
            inspect_run(root/'run', outcome['manifest_sha256'])
        self.assertEqual(path.read_bytes(), original)
        (root/'REJECTION.json').write_bytes(json_bytes({'expected_code':code,'journal_sha256':__import__('hashlib').sha256(original).hexdigest(),'original_bytes_preserved':True}))

    def test_every_event_rejects_extra_missing_and_wrong_typed_fields(self):
        # Distinct real runs provide all eight kinds; STOP needs a malformed response.
        for kind, fields in FIELDS.items():
            for mutation in ('extra','missing','type'):
                with self.subTest(kind=kind, mutation=mutation), Workspace() as root:
                    _,out,_=execute(root, bodies=[b'{'] if kind=='STOP' else None)
                    events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
                    data=next(e['data'] for e in events if e['kind']==kind)
                    if mutation=='extra': data['undeclared']=False
                    else:
                        field=next(k for k,v in fields.items() if v is not None)
                        if mutation=='missing':del data[field]
                        else:data[field]=[]
                    self.rejected(root,out,events,'EVENT_DATA_')

    def test_rehashed_intent_cannot_forge_reservation_delivery_or_request_types(self):
        for field,value,code in [('reservation_units',True,'EVENT_DATA_TYPE'),
                                 ('reservation_units',0,'RESERVATION_UNITS'),
                                 ('disclosure_in_input',True,'DISCLOSURE_DELIVERY_MISMATCH'),
                                 ('request',None,'REQUEST_HISTORY_MISMATCH')]:
            with self.subTest(field=field), Workspace() as root:
                _,out,_=execute(root)
                events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
                data=next(e['data'] for e in events if e['kind']=='INTENT')
                if field=='request':data['request']['store']=0
                else:data[field]=value
                self.rejected(root,out,events,code)

    def test_rehashed_receipt_rejects_nested_boolean_integer_alias(self):
        with Workspace() as root:
            _,out,_=execute(root)
            events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
            next(e['data']['receipt'] for e in events if e['kind']=='RECEIPT')['sequence']=True
            self.rejected(root,out,events,'RECEIPT_TRANSITION_MISMATCH')

    def test_malformed_response_cannot_be_processed_or_relabelled_as_size_limit(self):
        for mutation in ('processed','size_limit','response_after_stop'):
            with self.subTest(mutation=mutation), Workspace() as root:
                _,out,_=execute(root,bodies=[b'{'])
                events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
                stop=next(e for e in events if e['kind']=='STOP')
                if mutation=='processed':
                    stop['kind']='PROCESSED'
                    stop['data']={'request_id':stop['data']['request_id'],'usage_status':'UNCERTAIN','usage':None}
                    code='PROCESS_ORDER'
                elif mutation=='size_limit':
                    stop['data']={'request_id':stop['data']['request_id'],'code':'RESPONSE_SIZE_LIMIT'}
                    code='STOP_REASON'
                else:
                    events.insert(-1,clone(next(e for e in events if e['kind']=='RESPONSE')))
                    code='RESPONSE_ORDER'
                self.rejected(root,out,events,code)

    def test_rehashed_response_rejects_underretained_body_and_nonstring_kind(self):
        for mutation in ('body','kind'):
            with self.subTest(mutation=mutation), Workspace() as root:
                _,out,_=execute(root)
                events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
                e=next(e for e in events if e['kind']=='RESPONSE')
                if mutation=='kind':e['kind']=[];code='EVENT_INTEGRITY'
                else:
                    e['data'].update(body_base64=base64.b64encode(b'{').decode(),retained_bytes=1,truncated=True)
                    code='RESPONSE_EVIDENCE'
                self.rejected(root,out,events,code)

    def test_rehashed_end_cannot_complete_after_first_tool_turn(self):
        with Workspace() as root:
            _,out,_=execute(root)
            events=[load_json(x) for x in (root/'run/JOURNAL.jsonl').read_bytes().splitlines()]
            end=clone(events[-1]);index=next(i for i,e in enumerate(events) if e['kind']=='PROCESSED')
            receipt=next(e['data']['receipt'] for e in events if e['kind']=='RECEIPT')
            end['data'].update(terminal='TOOLS_PROCESSED_AWAITING_NEXT_REQUEST',state_sha256=digest(receipt['after']))
            self.rejected(root,out,events[:index+1]+[end],'END_BEFORE_TERMINAL')

    def test_reload_duplicate_prefix_is_read_only_and_never_applies_again(self):
        with Workspace() as root:
            c=call('same','submit_finding',{'case_id':'current','finding':invocation()})
            _,out,_=execute(root,bodies=[calls(c,c),calls(call('other','submit_finding',{'case_id':'current','finding':invocation()})),final()])
            path=root/'run/JOURNAL.jsonl';events=[load_json(x) for x in path.read_bytes().splitlines()]
            index=next(i for i,e in enumerate(events) if e['kind']=='RECEIPT' and e['data']['receipt']['error']=='DUPLICATE_CALL_ID')
            # Independently loaded prefix with both original and duplicate receipts.
            rehash(path,events[:index+1]);original=path.read_bytes()
            with patch('efs_runner.runner.MockRuntime',side_effect=AssertionError('runtime')),patch('efs_runner.wire.SyntheticTransport.exchange',side_effect=AssertionError('dispatch')):
                one=inspect_run(root/'run',out['manifest_sha256'])
                two=inspect_run(root/'run',out['manifest_sha256'])
                exported=export_review(root/'run',out['manifest_sha256'],root/'review')
            self.assertEqual(one,two);self.assertEqual(len(one['state']['findings']),1)
            self.assertEqual([r['status'] for r in one['receipts']],['COMPLETED','REJECTED'])
            self.assertEqual(one['receipts'][1]['error'],'DUPLICATE_CALL_ID')
            self.assertEqual(one['terminal'],'RESPONSE_PROCESSING_INCOMPLETE')
            self.assertEqual(exported['committed_findings_count'],1)
            self.assertEqual(original,path.read_bytes())
            record_fault(self.id(),'reloaded_duplicate_prefix',root,out['manifest_sha256'],one,original_bytes_preserved=True)

    def test_protocol_pin_and_completion_tampering_rejected(self):
        with Workspace() as root:
            _,out,_=execute(root)
            (root/'run/COMPLETE.json').write_bytes(json_bytes({'manifest_sha256':out['manifest_sha256'],'checkpoint_sha256':'0'*64}))
            r=inspect_run(root/'run',out['manifest_sha256'])
            self.assertEqual(r['status'],'INCOMPLETE_EXPORT');self.assertEqual(r['completion_status'],'INVALID')
            m=load_json((root/'run/MANIFEST.json').read_bytes());m['protocol_sha256']='0'*64
            (root/'run/MANIFEST.json').write_bytes(json_bytes(m))
            with self.assertRaisesRegex(ValueError,'MANIFEST_PROTOCOL_PIN'):
                inspect_run(root/'run',digest(m))
