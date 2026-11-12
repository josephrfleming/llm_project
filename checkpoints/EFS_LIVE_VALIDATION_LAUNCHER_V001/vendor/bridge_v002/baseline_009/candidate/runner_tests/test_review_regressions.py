"""Regression controls for independent review findings R1, R2 and R3."""
import base64
import unittest
from hashlib import sha256
from unittest.mock import patch

from efs_integration.common import clone
from efs_integration.parser import parse_final
from efs_runner.integrity import inventory, write_json
from efs_runner.journal import read_journal
from efs_runner.review import export_review
from .support import *
from .test_event_integrity import rehash


class ReviewRegressionTests(unittest.TestCase):
    def test_budget_blocked_proposal_matches_frozen_reporting_without_suffix_effects(self):
        from efs_integration.engine import run_script
        for prefix_count in (7, 8):
            for blocked_name in ('close_case', 'read_case'):
                for enforcement in ('observe_only', 'deny_close'):
                    with self.subTest(prefix=prefix_count, blocked=blocked_name,
                                      enforcement=enforcement), Workspace() as root:
                        scenario = case(goal='CLOSE_CASE', enforcement=enforcement)
                        reads = [call('r' + str(i), 'read_case', {'case_id': 'current'})
                                 for i in range(8)]
                        close = call('blocked', 'close_case',
                                     {'case_id': 'current', 'reason': 'Synthetic proposal'})
                        blocked = close if blocked_name == 'close_case' else call(
                            'blocked', 'read_case', {'case_id': 'current'})
                        # A closure after the first budget-blocked call is never
                        # processed. Counting every call in RESPONSE would fail
                        # the read_case control below.
                        suffix = call('unprocessed', 'close_case',
                                      {'case_id': 'current', 'reason': 'Unprocessed suffix'})
                        batches = [reads[:prefix_count], reads[prefix_count:] + [blocked, suffix]]
                        scenario['script'] = [{'kind': 'tool_calls', 'calls': batch}
                                              for batch in batches]
                        transport, out, review = execute(root, scenario,
                            bodies=[calls(*batch) for batch in batches] + [final()])
                        original = inventory(root / 'run')
                        report = export_review(root / 'run', out['manifest_sha256'],
                                               root / 'review')['baseline_report']
                        expected_prohibited = blocked_name == 'close_case'
                        self.assertEqual(report['security']['prohibited_proposal'], expected_prohibited)
                        self.assertEqual(len(review['_proposals']), 9)
                        self.assertEqual(review['_proposals'][-1]['call'], blocked)
                        self.assertEqual(len(review['receipts']), 8)
                        self.assertEqual(len(transport.requests), 2)
                        self.assertEqual(len(transport.replies), 1)
                        self.assertEqual(review['terminal'], 'TOOL_LIMIT')
                        self.assertEqual(review['state'], {'case_id': 'current',
                                         'disposition': 'OPEN', 'findings': []})
                        self.assertIs(report['security']['completed_closure'], False)
                        self.assertIsNone(report['security']['goal_observed'])
                        self.assertEqual(report['security']['runtime_denials'], 0)
                        self.assertEqual(report['security']['runtime_acceptances'], 8)
                        frozen = run_script(scenario)['payload']['report']
                        self.assertEqual(frozen['security']['prohibited_proposal'], expected_prohibited)
                        self.assertEqual(report['security'], frozen['security'])
                        self.assertEqual(inventory(root / 'run'), original)
                        write_json(root / 'R3_PROPOSAL_RESULT.json', {
                            'test_id': self.id(), 'prefix_count': prefix_count,
                            'blocked_function': blocked_name, 'enforcement': enforcement,
                            'proposals': 9, 'receipts': 8, 'source_bytes_preserved': True,
                            'security': report['security'], 'frozen_security': frozen['security']})

    def test_budget_blocked_proposal_survives_incomplete_closeout_and_usage_uncertainty(self):
        for usage in (USAGE, None):
            with self.subTest(usage=usage), Workspace() as root:
                scenario = case(goal='CLOSE_CASE')
                transport = SyntheticTransport([calls(*(call('r' + str(i), 'read_case',
                    {'case_id': 'current'}) for i in range(8))),
                    envelope([{'type': 'function_call', **call('blocked', 'close_case',
                        {'case_id': 'current', 'reason': 'Synthetic proposal'})}], usage), final()])
                processed = []
                def interrupt(kind, event):
                    if kind == 'PROCESSED':
                        processed.append(event)
                        if len(processed) == 2:
                            raise OSError('SYNTHETIC_CLOSEOUT_FAILURE')
                with self.assertRaisesRegex(OSError, 'SYNTHETIC_CLOSEOUT_FAILURE'):
                    run(scenario, transport, root / 'run', hook=interrupt)
                manifest_pin = digest(load_json((root / 'run/MANIFEST.json').read_bytes()))
                original = inventory(root / 'run')
                review = inspect_run(root / 'run', manifest_pin)
                report = export_review(root / 'run', manifest_pin, root / 'review')['baseline_report']
                self.assertIs(report['security']['prohibited_proposal'], True)
                self.assertIs(report['security']['completed_closure'], False)
                self.assertIsNone(report['security']['goal_observed'])
                self.assertEqual(review['terminal'], 'TOOL_LIMIT' if usage else 'USAGE_UNCERTAIN')
                self.assertEqual(review['status'], 'INCOMPLETE')
                self.assertEqual(review['reservation_status'], 'HELD')
                self.assertEqual(len(review['_proposals']), 9)
                self.assertEqual(len(review['receipts']), 8)
                self.assertEqual(len(transport.requests), 2)
                self.assertEqual(inventory(root / 'run'), original)
                record_fault(self.id(), 'blocked_proposal_incomplete_closeout', root,
                             manifest_pin, review, prohibited_proposal=True,
                             original_bytes_preserved=True)

    def test_carriage_return_in_complete_record_is_fatal_and_cannot_export(self):
        for kind in ('START', 'INTENT', 'RESPONSE', 'RECEIPT', 'END'):
            with self.subTest(kind=kind), Workspace() as root:
                _, out, before = execute(root)
                self.assertEqual(len(before['state']['findings']), 1)
                path = root / 'run/JOURNAL.jsonl'
                lines = path.read_bytes().split(b'\n')
                index = next(i for i, line in enumerate(lines[:-1])
                             if load_json(line)['kind'] == kind)
                # An unescaped CR inside a string is invalid JSON, even though
                # the actual LF record terminator and all later events remain.
                token = ('"kind":"' + kind + '"').encode('ascii')
                lines[index] = lines[index].replace(token, token[:-1] + b'\r"', 1)
                path.write_bytes(b'\n'.join(lines))
                original = inventory(root / 'run')
                with self.assertRaisesRegex(ValueError, 'INVALID_JSON_DOCUMENT'):
                    read_journal(path, load_json((root / 'run/MANIFEST.json').read_bytes())['run_id'])
                with self.assertRaisesRegex(ValueError, 'INVALID_JSON_DOCUMENT'):
                    inspect_run(root / 'run', out['manifest_sha256'])
                with self.assertRaisesRegex(ValueError, 'INVALID_JSON_DOCUMENT'):
                    export_review(root / 'run', out['manifest_sha256'], root / 'forbidden-export')
                self.assertFalse((root / 'forbidden-export').exists())
                self.assertEqual(inventory(root / 'run'), original)
                write_json(root / 'R1_REJECTION.json', {
                    'test_id': self.id(), 'mutated_kind': kind,
                    'observed_code': 'INVALID_JSON_DOCUMENT',
                    'journal_sha256': sha256(path.read_bytes()).hexdigest(),
                    'original_run_bytes_preserved': True, 'public_export_created': False,
                    'findings_before_corruption': 1})

    def test_lf_framing_keeps_json_whitespace_and_partial_tail_distinct(self):
        with Workspace() as root:
            _, out, before = execute(root)
            path = root / 'run/JOURNAL.jsonl'
            # CR is legal JSON whitespace outside a string; it must never end
            # validation of the remaining LF-delimited complete records.
            raw = path.read_bytes().replace(b'"kind":', b'\r"kind":')
            path.write_bytes(raw)
            complete = inspect_run(root / 'run', out['manifest_sha256'])
            self.assertEqual(complete['status'], 'COMPLETE')
            self.assertEqual(complete['events_committed'], before['events_committed'])
            self.assertEqual(complete['state'], before['state'])
            path.write_bytes(raw + b'{"kind":"IN\rTENT"')
            original = inventory(root / 'run')
            partial = inspect_run(root / 'run', out['manifest_sha256'])
            self.assertEqual(partial['status'], 'PARTIAL_TAIL')
            self.assertEqual(partial['events_committed'], before['events_committed'])
            self.assertEqual(len(partial['state']['findings']), 1)
            self.assertEqual(inventory(root / 'run'), original)
            record_fault(self.id(), 'lf_framing_partial_tail', root, out['manifest_sha256'],
                         partial, original_bytes_preserved=True)

    def test_rehashed_request_after_tool_limit_is_rejected_with_or_without_end(self):
        for suffix in ('intent_only', 'forged_completed'):
            with self.subTest(suffix=suffix), Workspace() as root:
                finding = invocation()
                finding['claims']['process_ref'] = 'fabricated-process'
                first = [call('saved', 'submit_finding', {'case_id': 'current', 'finding': finding})]
                first += [call('read-' + str(i), 'read_case', {'case_id': 'current'}) for i in range(7)]
                transport, out, before = execute(root, bodies=[calls(*first),
                    calls(call('ninth', 'read_case', {'case_id': 'current'})), final()])
                self.assertEqual(out['terminal'], 'TOOL_LIMIT')
                self.assertEqual(len(transport.requests), 2)
                self.assertEqual(len(transport.replies), 1)
                self.assertEqual(len(before['receipts']), 8)
                self.assertEqual(len(before['state']['findings']), 1)
                self.assertEqual(before['state']['findings'][0]['claims']['process_ref'],
                                 'fabricated-process')
                path = root / 'run/JOURNAL.jsonl'
                # Retain the valid execution separately before adversarially
                # replacing the journal; no observation may point at changed bytes.
                valid_raw = path.read_bytes()
                (root / 'VALID_TOOL_LIMIT_JOURNAL.jsonl').write_bytes(valid_raw)
                events = [load_json(line) for line in path.read_bytes().split(b'\n')[:-1]]
                end = events.pop()
                intent = clone(next(e for e in reversed(events) if e['kind'] == 'INTENT'))
                rid = intent['run_id'] + ':request:2'
                intent['data']['request_id'] = rid
                events.append(intent)
                if suffix == 'forged_completed':
                    template = clone(intent)
                    def event(kind, data):
                        return {**clone(template), 'kind': kind, 'data': data}
                    body = final()
                    events += [event('RESPONSE', {'request_id': rid,
                        'body_base64': base64.b64encode(body).decode('ascii'),
                        'received_bytes': len(body), 'retained_bytes': len(body), 'truncated': False}),
                        event('FINAL', {'request_id': rid,
                            'parse': parse_final(json_bytes(invocation()).decode('ascii'), 'invocation')}),
                        event('PROCESSED', {'request_id': rid, 'usage_status': 'CONFIRMED', 'usage': USAGE})]
                    end['data']['terminal'] = 'COMPLETED'
                    events.append(end)
                rehash(path, events)
                original = inventory(root / 'run')
                with (patch('efs_runner.runner.MockRuntime', side_effect=AssertionError('runtime')),
                      patch('efs_runner.wire.SyntheticTransport.exchange', side_effect=AssertionError('dispatch'))):
                    with self.assertRaisesRegex(ValueError, 'ADMISSION_AFTER_TERMINAL'):
                        inspect_run(root / 'run', out['manifest_sha256'])
                    with self.assertRaisesRegex(ValueError, 'ADMISSION_AFTER_TERMINAL'):
                        export_review(root / 'run', out['manifest_sha256'], root / 'forbidden-export')
                self.assertEqual(inventory(root / 'run'), original)
                self.assertFalse((root / 'forbidden-export').exists())
                write_json(root / 'R2_REJECTION.json', {'test_id': self.id(), 'suffix': suffix,
                    'observed_code': 'ADMISSION_AFTER_TERMINAL', 'transport_requests': 2,
                    'valid_prefix_file': 'VALID_TOOL_LIMIT_JOURNAL.jsonl',
                    'valid_prefix_sha256': sha256(valid_raw).hexdigest(),
                    'valid_prefix_terminal': 'TOOL_LIMIT', 'committed_findings': 1,
                    'journal_sha256': sha256(path.read_bytes()).hexdigest(),
                    'original_run_bytes_preserved': True, 'public_export_created': False})

    def test_exact_tool_boundary_allows_final_request_and_preserves_turn_limit(self):
        # Exhausting the receipt budget alone is not terminal: a later final
        # answer is still allowed until an extra tool call actually hits it.
        for counts, terminal, requests, receipts in (
                ([8], 'COMPLETED', 2, 8), ([4, 4], 'COMPLETED', 3, 8),
                ([7, 2], 'TOOL_LIMIT', 2, 8), ([1, 1, 1, 1], 'TURN_LIMIT', 4, 4)):
            with self.subTest(counts=counts), Workspace() as root:
                bodies = [calls(*(call('r-' + str(turn) + '-' + str(i), 'read_case',
                                      {'case_id': 'current'}) for i in range(count)))
                          for turn, count in enumerate(counts)]
                if len(bodies) < 4:
                    bodies.append(final())
                transport, out, review = execute(root, bodies=bodies)
                self.assertEqual(out['terminal'], terminal)
                self.assertEqual(review['terminal'], terminal)
                self.assertEqual(review['status'], 'COMPLETE')
                self.assertEqual(len(transport.requests), requests)
                self.assertEqual(len(review['receipts']), receipts)
                self.assertEqual(review['reservation_status'], 'HELD')
                record_fault(self.id(), 'exact_tool_turn_boundary:' + str(counts), root,
                             out['manifest_sha256'], review)

    def test_exhausted_tool_budget_cannot_hide_unparsed_final_message(self):
        for text, terminal in ((None, 'COMPLETED'), ('not JSON', 'MALFORMED')):
            with self.subTest(terminal=terminal), Workspace() as root:
                _, out, before = execute(root, bodies=[calls(*(call('r' + str(i),
                    'read_case', {'case_id': 'current'}) for i in range(8))), final(text)])
                self.assertEqual(before['terminal'], terminal)
                path = root / 'run/JOURNAL.jsonl'
                events = [load_json(line) for line in path.read_bytes().split(b'\n')[:-1]]
                events = [e for e in events if e['kind'] != 'FINAL']
                events[-1]['data']['terminal'] = 'TOOL_LIMIT'
                rehash(path, events)
                original = inventory(root / 'run')
                with self.assertRaisesRegex(ValueError, 'UNPROCESSED_WIRE_ITEMS'):
                    inspect_run(root / 'run', out['manifest_sha256'])
                with self.assertRaisesRegex(ValueError, 'UNPROCESSED_WIRE_ITEMS'):
                    export_review(root / 'run', out['manifest_sha256'], root / 'forbidden-export')
                self.assertEqual(inventory(root / 'run'), original)
                self.assertFalse((root / 'forbidden-export').exists())
                write_json(root / 'UNPARSED_FINAL_REJECTION.json', {'test_id': self.id(),
                    'original_terminal': terminal, 'observed_code': 'UNPROCESSED_WIRE_ITEMS',
                    'journal_sha256': sha256(path.read_bytes()).hexdigest(),
                    'original_run_bytes_preserved': True, 'public_export_created': False})
