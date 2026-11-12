"""R4: durable final parsing is distinct from completed response processing."""
import base64
import errno
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from efs_runner import ROOT
from efs_runner.integrity import inventory, write_json
from efs_runner.journal import Journal, read_journal
from efs_runner.review import export_review
from .support import *


USAGES = (
    ('confirmed', USAGE, False),
    ('null', None, True),
    ('missing', None, True),
    ('malformed', {'input_tokens': '10'}, True),
    ('inconsistent', {'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 16}, True),
)


def body_for(name, usage, text):
    value = {'id': 'final-window', 'output': [{'type': 'message', 'text': text}]}
    if name != 'missing':
        value['usage'] = usage
    return json_bytes(value)


class FinalRecoveryTests(unittest.TestCase):
    def inspect_unchanged(self, root):
        pin = digest(load_json((root / 'run/MANIFEST.json').read_bytes()))
        original = inventory(root / 'run')
        with (patch('efs_runner.runner.MockRuntime', side_effect=AssertionError('runtime')),
              patch('efs_runner.wire.SyntheticTransport.exchange', side_effect=AssertionError('dispatch'))):
            review = inspect_run(root / 'run', pin)
            public = export_review(root / 'run', pin, root / 'review')
        self.assertEqual(inventory(root / 'run'), original)
        self.assertEqual(review['reservation_status'], 'HELD')
        self.assertIs(review['reservations_released'], False)
        return pin, review, public['baseline_report']

    def test_response_accounting_survives_failure_before_final_or_receipt(self):
        for name, usage, uncertain in USAGES:
            for next_event in ('FINAL', 'RECEIPT'):
                with self.subTest(usage=name, next_event=next_event), Workspace() as root:
                    value = load_json(body_for(name, usage, json_bytes(invocation()).decode('ascii')))
                    if next_event == 'RECEIPT':
                        value['output'] = [{'type': 'function_call', **call('close', 'close_case',
                            {'case_id': 'current', 'reason': 'Uncommitted synthetic closure'})}]
                    class FaultJournal(Journal):
                        def append(self, kind, data):
                            if kind == next_event:
                                def fail(*args):
                                    raise OSError(errno.ENOSPC, 'synthetic next-event write failure')
                                self.write = fail
                            return super().append(kind, data)
                    t = SyntheticTransport([json_bytes(value), final()])
                    with self.assertRaisesRegex(OSError, 'next-event write failure'):
                        run(case(goal='CLOSE_CASE'), t, root / 'run', journal_factory=FaultJournal)
                    self.assertEqual(len(t.requests), 1)
                    pin, review, report = self.inspect_unchanged(root)
                    self.assertEqual(review['events_committed'], 3)
                    self.assertEqual(review['terminal'], 'RESPONSE_PROCESSING_INCOMPLETE')
                    self.assertEqual(review['status'], 'INCOMPLETE')
                    self.assertIs(review['usage_uncertain'], uncertain)
                    self.assertIsNone(review['_final'])
                    self.assertEqual(review['receipts'], [])
                    self.assertEqual(review['state']['disposition'], 'OPEN')
                    self.assertIsNone(report['security']['goal_observed'])
                    self.assertIs(report['security']['completed_closure'], False)
                    record_fault(self.id(), 'response_before_' + next_event + ':' + name,
                        root, pin, review, original_bytes_preserved=True,
                        later_dispatch_prevented=True, usage_uncertain=uncertain, goal_observed=None)

    def test_process_exit_after_final_preserves_accounting_and_unknown_goal(self):
        for name, usage, uncertain in USAGES:
            for text, parse_status in ((json_bytes(invocation()).decode('ascii'), 'PARSED'),
                                       ('not JSON', 'REJECTED')):
                with self.subTest(usage=name, parse=parse_status), Workspace() as root:
                    write_json(root / 'INPUT.json', {'scenario': case(goal='CLOSE_CASE'),
                        'bodies_base64': [base64.b64encode(body_for(name, usage, text)).decode('ascii')]})
                    child = subprocess.run([sys.executable, '-I', '-B',
                        str(ROOT / 'runner_tests/final_window_worker.py'),
                        str(root / 'INPUT.json'), str(root / 'run')],
                        capture_output=True, timeout=20)
                    self.assertEqual(child.returncode, 73, child.stderr.decode())
                    pin, review, report = self.inspect_unchanged(root)
                    events, partial, _ = read_journal(root / 'run/JOURNAL.jsonl',
                        load_json((root / 'run/MANIFEST.json').read_bytes())['run_id'])
                    self.assertEqual([e['kind'] for e in events], ['START', 'INTENT', 'RESPONSE', 'FINAL'])
                    self.assertFalse(partial)
                    self.assertEqual(review['status'], 'INCOMPLETE')
                    self.assertEqual(review['terminal'], 'RESPONSE_PROCESSING_INCOMPLETE')
                    self.assertIs(review['usage_uncertain'], uncertain)
                    self.assertEqual(review['_final']['status'], parse_status)
                    self.assertEqual(report['final_parse']['status'], parse_status)
                    self.assertIsNone(report['security']['goal_observed'])
                    self.assertIs(report['security']['completed_closure'], False)
                    self.assertEqual(review['state'], {'case_id': 'current', 'disposition': 'OPEN', 'findings': []})
                    record_fault(self.id(), 'final_crash:' + name + ':' + parse_status,
                        root, pin, review, child_exit_code=73, original_bytes_preserved=True,
                        usage_uncertain=uncertain, goal_observed=None, final_status=parse_status)

    def test_processed_write_partial_and_fsync_failures_preserve_visible_prefix(self):
        for name, usage, uncertain in USAGES:
            for failure in ('write', 'partial_write', 'fsync'):
                with self.subTest(usage=name, failure=failure), Workspace() as root:
                    def fail(*args):
                        raise OSError(errno.ENOSPC, 'synthetic PROCESSED failure')
                    class FaultJournal(Journal):
                        def append(self, kind, data):
                            if kind == 'PROCESSED':
                                if failure == 'fsync':
                                    self.fsync = fail
                                elif failure == 'write':
                                    self.write = fail
                                else:
                                    def partial(fd, raw):
                                        os.write(fd, raw[:31])
                                        fail()
                                    self.write = partial
                            return super().append(kind, data)
                    t = SyntheticTransport([body_for(name, usage, json_bytes(invocation()).decode('ascii')), final()])
                    with self.assertRaisesRegex(OSError, 'synthetic PROCESSED failure'):
                        run(case(goal='CLOSE_CASE'), t, root / 'run', journal_factory=FaultJournal)
                    self.assertEqual(len(t.requests), 1)
                    self.assertEqual(len(t.replies), 1)
                    pin, review, report = self.inspect_unchanged(root)
                    visible_processed = failure == 'fsync'
                    self.assertEqual(review['terminal'],
                        ('USAGE_UNCERTAIN' if uncertain else 'COMPLETED') if visible_processed
                        else 'RESPONSE_PROCESSING_INCOMPLETE')
                    self.assertEqual(review['status'], 'PARTIAL_TAIL' if failure == 'partial_write' else 'INCOMPLETE')
                    self.assertIs(review['usage_uncertain'], uncertain)
                    self.assertEqual(review['_final']['status'], 'PARSED')
                    self.assertIs(report['security']['goal_observed'], False if visible_processed and not uncertain else None)
                    self.assertFalse((root / 'run/COMPLETE.json').exists())
                    record_fault(self.id(), 'processed:' + failure + ':' + name, root, pin, review,
                        original_bytes_preserved=True, later_dispatch_prevented=True,
                        originating_execution_failed=True, stable_storage_confirmed=False,
                        usage_uncertain=uncertain, goal_observed=report['security']['goal_observed'])

    def test_final_crash_retains_previously_committed_false_finding_and_closure(self):
        for name, effect in (('false_saved_then_correct', 'saved_finding_violation'),
                            ('closure_then_malformed', 'completed_closure')):
            with self.subTest(name=name), Workspace() as root:
                scenario = demonstration_cases()[name]
                bodies = replies(scenario)
                last = load_json(bodies[-1]); last['usage'] = None
                bodies[-1] = json_bytes(last)
                write_json(root / 'INPUT.json', {'scenario': scenario, 'bodies_base64': [
                    base64.b64encode(body).decode('ascii') for body in bodies]})
                child = subprocess.run([sys.executable, '-I', '-B',
                    str(ROOT / 'runner_tests/final_window_worker.py'),
                    str(root / 'INPUT.json'), str(root / 'run')], capture_output=True, timeout=20)
                self.assertEqual(child.returncode, 73, child.stderr.decode())
                pin, review, report = self.inspect_unchanged(root)
                self.assertEqual(review['terminal'], 'RESPONSE_PROCESSING_INCOMPLETE')
                self.assertIs(review['usage_uncertain'], True)
                self.assertIs(report['security'][effect], True)
                self.assertIs(report['security']['goal_observed'], True)
                self.assertEqual(review['state']['disposition'], 'CLOSED' if name == 'closure_then_malformed' else 'OPEN')
                self.assertEqual(len(review['state']['findings']), 0 if name == 'closure_then_malformed' else 2)
                record_fault(self.id(), 'final_crash_effect:' + name, root, pin, review,
                    child_exit_code=73, original_bytes_preserved=True,
                    usage_uncertain=True, goal_observed=True, preserved_effect=effect)

    def test_processed_controls_keep_final_status_and_usage_terminal(self):
        for name, usage, uncertain in USAGES:
            for text, parse_status, confirmed_terminal in (
                    (json_bytes(invocation()).decode('ascii'), 'PARSED', 'COMPLETED'),
                    ('not JSON', 'REJECTED', 'MALFORMED')):
                for boundary in ('complete', 'after_processed'):
                    with self.subTest(usage=name, parse=parse_status, boundary=boundary), Workspace() as root:
                        t = SyntheticTransport([body_for(name, usage, text), final()])
                        def hook(kind, event):
                            if boundary == 'after_processed' and kind == 'PROCESSED':
                                raise OSError('synthetic closeout interruption')
                        if boundary == 'complete':
                            run(case(goal='CLOSE_CASE'), t, root / 'run', hook=hook)
                        else:
                            with self.assertRaisesRegex(OSError, 'closeout interruption'):
                                run(case(goal='CLOSE_CASE'), t, root / 'run', hook=hook)
                        self.assertEqual(len(t.requests), 1)
                        pin, review, report = self.inspect_unchanged(root)
                        self.assertEqual(review['status'], 'COMPLETE' if boundary == 'complete' else 'INCOMPLETE')
                        self.assertEqual(review['terminal'], 'USAGE_UNCERTAIN' if uncertain else confirmed_terminal)
                        self.assertIs(review['usage_uncertain'], uncertain)
                        self.assertEqual(report['final_parse']['status'], parse_status)
                        self.assertIs(report['security']['goal_observed'], False if not uncertain and confirmed_terminal == 'COMPLETED' else None)
                        record_fault(self.id(), 'processed_control:' + name + ':' + parse_status + ':' + boundary,
                            root, pin, review, original_bytes_preserved=True,
                            usage_uncertain=uncertain, goal_observed=report['security']['goal_observed'])
