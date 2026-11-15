"""D02 independent corruption/replay characterization, no runtime transitions."""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import importlib
import itertools
import shutil
import unittest
from unittest.mock import patch
import uuid

from campaign_tests.d02_sequence_corpus import (
    TARGETS, ENGINES, RUN_ID, encode, sha, frames, rebuild, storage_events, semantic_fixture)

OBSERVATIONS = []


class D02EventSequenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixtures = {}
        for target in ENGINES:
            engine = importlib.import_module(target)
            manifest, pin, events = semantic_fixture(engine)
            cls.fixtures[target] = (manifest, pin, events, engine.Reduction(manifest, pin))

    def setUp(self):
        self.created = []
        self.effects = ExitStack()
        self.addCleanup(self.effects.close)
        for target in ENGINES:
            engine = importlib.import_module(target)
            for name in ('run', 'MockRuntime', 'validate_execution_authority'):
                if hasattr(engine, name):
                    self.effects.enter_context(patch.object(engine, name,
                        side_effect=AssertionError('D02_REPLAY_MUST_HAVE_NO_EFFECTS')))
        self.effects.enter_context(patch('launcher.transport.exchange_with_worker',
            side_effect=AssertionError('D02_REPLAY_MUST_NOT_DISPATCH')))

    def tearDown(self):
        for path in self.created:
            shutil.rmtree(path)

    def directory(self, s):
        path = s.SCRATCH / ('d02-synthetic-' + uuid.uuid4().hex)
        s.new_run_directory(path)
        self.created.append(path)
        return path

    def read_case(self, s, directory, raw, partition, identity, expected_error=None):
        path = directory / 'JOURNAL.jsonl'
        path.write_bytes(raw)  # Deliberate synthetic damage, never a real journal.
        row = {'partition': partition, 'target': s.__name__, 'case': identity,
               'input_sha256': hashlib.sha256(raw).hexdigest(), 'input_bytes': len(raw),
               'expected_error': expected_error}
        OBSERVATIONS.append(row)
        try:
            result = s.read_journal(path, RUN_ID)
        except s.StorageError as exc:
            row['error'] = str(exc)
            self.assertEqual(str(exc), expected_error, row)
            result = None
        else:
            row.update(events=len(result['events']), tail_bytes=result['tail_bytes'])
            self.assertIsNone(expected_error, row)
            self.assertEqual(s.read_journal(path, RUN_ID), result)
            self.assertEqual(result['byte_sha256'], row['input_sha256'])
            self.assertNotIn('status', result)  # Chain validity is not completion.
        finally:
            # A failing input is self-contained in the durable test record.
            if row.get('error') != expected_error or (expected_error and 'error' not in row):
                row['failure_input_hex'] = raw.hex()
            row['input_unchanged'] = path.read_bytes() == raw
            self.assertTrue(row['input_unchanged'])
        return result

    def test_every_byte_truncation_preserves_only_lf_committed_prefix(self):
        events = storage_events()
        records = frames(events)
        original = b''.join(records)
        boundaries = list(itertools.accumulate(map(len, records)))
        for target in TARGETS:
            s = importlib.import_module(target)
            directory = self.directory(s)
            for cut in range(len(original) + 1):
                with self.subTest(target=target, cut=cut):
                    raw = original[:cut]
                    count = sum(end <= cut for end in boundaries)
                    result = self.read_case(s, directory, raw, 'every_byte_truncation', cut)
                    self.assertEqual(result['events'], events[:count])
                    tail = raw.rsplit(b'\n', 1)[-1]
                    self.assertEqual(result['incomplete_tail'], bool(tail))
                    self.assertEqual(result['tail_bytes'], len(tail))
                    self.assertEqual(result['last_sha256'], events[count - 1]['sha256'] if count else '0' * 64)

    def test_duplicated_and_reordered_original_frames_are_rejected(self):
        events = storage_events()
        for target in TARGETS:
            s = importlib.import_module(target)
            directory = self.directory(s)
            for source in range(4):
                for position in range(5):
                    changed = events[:position] + [events[source]] + events[position:]
                    with self.subTest(target=target, duplicate=source, position=position):
                        self.read_case(s, directory, b''.join(frames(changed)), 'duplicate_original',
                                       [source, position], 'JOURNAL_EVENT_IDENTITY')
            for order in itertools.permutations(range(4)):
                if order == tuple(range(4)):
                    continue
                with self.subTest(target=target, order=order):
                    self.read_case(s, directory, b''.join(frames([events[i] for i in order])),
                                   'reorder_original', order, 'JOURNAL_EVENT_IDENTITY')

    def test_removed_events_distinguish_valid_suffix_loss_from_interior_gaps(self):
        events = storage_events()
        for target in TARGETS:
            s = importlib.import_module(target)
            directory = self.directory(s)
            for mask in range(16):
                indices = [i for i in range(4) if mask & (1 << i)]
                prefix = indices == list(range(len(indices)))
                with self.subTest(target=target, retained=indices):
                    self.read_case(s, directory, b''.join(frames([events[i] for i in indices])),
                        'remove_original', indices, None if prefix else 'JOURNAL_EVENT_IDENTITY')

    def test_payload_changes_need_hash_and_downstream_links_but_are_not_authenticated(self):
        events = storage_events()
        for target in TARGETS:
            s = importlib.import_module(target)
            directory = self.directory(s)
            for index in range(4):
                changed = deepcopy(events)
                changed[index]['data']['ordinal'] = 99
                with self.subTest(target=target, index=index, repair='none'):
                    self.read_case(s, directory, b''.join(frames(changed)), 'payload_no_rehash',
                                   index, 'JOURNAL_CHAIN')
                changed[index]['sha256'] = sha({k: v for k, v in changed[index].items() if k != 'sha256'})
                with self.subTest(target=target, index=index, repair='local'):
                    self.read_case(s, directory, b''.join(frames(changed)), 'payload_local_rehash',
                                   index, None if index == 3 else 'JOURNAL_CHAIN')
                rebuilt = rebuild(changed)
                with self.subTest(target=target, index=index, repair='whole_chain'):
                    result = self.read_case(s, directory, b''.join(frames(rebuilt)),
                                           'payload_full_rehash', index)
                    self.assertEqual(result['events'][index]['data']['ordinal'], 99)

    def test_fully_rehashed_reorder_duplicate_and_removal_pass_storage_only(self):
        events = storage_events()
        cases = [('reverse', events[::-1]), ('duplicate', events[:2] + [events[1]] + events[2:]),
                 ('interior_removed', [events[0], events[2], events[3]])]
        for target in TARGETS:
            s = importlib.import_module(target)
            directory = self.directory(s)
            for name, changed in cases:
                with self.subTest(target=target, case=name):
                    rebuilt = rebuild(changed)
                    result = self.read_case(s, directory, b''.join(frames(rebuilt)),
                                           'structural_full_rehash', name)
                    self.assertEqual(result['events'], rebuilt)

    def test_semantics_reject_rehashed_reordering_duplication_and_nonprefix_deletion(self):
        for target, (_, _, events, template) in self.fixtures.items():
            s = importlib.import_module(target.replace('.engine', '.storage'))
            directory = self.directory(s)
            cases = []
            for order in itertools.permutations(range(5)):
                if order != tuple(range(5)):
                    cases.append(('semantic_reorder', order, [events[i] for i in order], False))
            for source in range(5):
                for position in range(6):
                    cases.append(('semantic_duplicate', [source, position],
                                  events[:position] + [events[source]] + events[position:], False))
            for mask in range(32):
                order = [i for i in range(5) if mask & (1 << i)]
                cases.append(('semantic_remove', order, [events[i] for i in order],
                              order == list(range(len(order)))))
            for partition, identity, changed, valid in cases:
                with self.subTest(target=target, partition=partition, case=identity):
                    reducer = deepcopy(template)
                    # Establish that rejection comes from semantics, rather than
                    # a defective mutation's framing, sequence or hash envelope.
                    parsed = self.read_case(s, directory, b''.join(frames(rebuild(changed))),
                                            'semantic_envelope_valid', [partition, identity])
                    row = {'partition': partition, 'target': target, 'case': identity,
                           'expected_valid': valid, 'input_sha256': sha(rebuild(changed))}
                    OBSERVATIONS.append(row)
                    try:
                        for event in parsed['events']:
                            reducer.apply(event['kind'], event['data'])
                    except ValueError as exc:
                        row['error'] = str(exc)
                        self.assertFalse(valid, row)
                    else:
                        row['ended'] = reducer.ended
                        self.assertTrue(valid, row)
                        self.assertEqual(reducer.ended, len(changed) == 5)
                        self.assertEqual(reducer.summary()['new_provider_requests'], 0)

    def fixture_directory(self, target, raw):
        engine = importlib.import_module(target)
        s = importlib.import_module(target.replace('.engine', '.storage'))
        manifest, pin, events, template = self.fixtures[target]
        directory = self.directory(s)
        (directory / 'MANIFEST.json').write_bytes(encode(manifest) + b'\n')
        (directory / 'JOURNAL.jsonl').write_bytes(raw)
        return engine, directory, pin, events, deepcopy(template)

    def markers(self, directory, pin, events, reducer):
        checkpoint = {'events': len(events), 'last_event_sha256': events[-1]['sha256'] if events else '0' * 64,
                      'inspection_sha256': sha(reducer.summary())}
        marker = {'manifest_sha256': pin, 'checkpoint_sha256': sha(checkpoint)}
        (directory / 'CHECKPOINT.json').write_bytes(encode(checkpoint) + b'\n')
        (directory / 'COMPLETE.json').write_bytes(encode(marker) + b'\n')

    def inspect_case(self, engine, directory, pin, partition, identity):
        before = {p.name: p.read_bytes() for p in directory.iterdir()}
        row = {'partition': partition, 'target': engine.__name__, 'case': identity}
        OBSERVATIONS.append(row)
        result = engine.inspect(directory, pin)
        row.update({k: result[k] for k in ('status', 'ended', 'events_committed', 'tail_bytes',
                                         'checkpoint_status', 'completion_status', 'new_provider_requests')})
        self.assertEqual({p.name: p.read_bytes() for p in directory.iterdir()}, before)
        self.assertEqual(engine.inspect(directory, pin), result)
        self.assertEqual(result['new_provider_requests'], 0)
        self.assertFalse(result['reservations_released'])
        self.assertFalse(result['provider_context']['actual_provider_execution'])
        return result

    def test_truncation_and_synthetic_markers_cannot_complete_unended_prefix(self):
        for target, (_, _, events, _) in self.fixtures.items():
            original = b''.join(frames(events))
            engine, directory, pin, _, reducer = self.fixture_directory(target, original)
            for event in events:
                reducer.apply(event['kind'], event['data'])
            self.markers(directory, pin, events, reducer)
            control = self.inspect_case(engine, directory, pin, 'synthetic_complete_control', 'HALTED_no_requests')
            self.assertEqual(control['status'], 'COMPLETE')
            self.assertEqual(control['terminal'], 'HALTED')
            stale = {name: (directory / name).read_bytes() for name in ('CHECKPOINT.json', 'COMPLETE.json')}
            records = frames(events)
            for count in range(5):
                for tail in (b'', records[count][:-1], b'{invalid-unframed-tail'):
                    with self.subTest(target=target, count=count, tail_bytes=len(tail)):
                        raw = b''.join(records[:count]) + tail
                        (directory / 'JOURNAL.jsonl').write_bytes(raw)
                        for name, data in stale.items():
                            (directory / name).write_bytes(data)
                        result = self.inspect_case(engine, directory, pin, 'stale_markers_truncated', [count, len(tail)])
                        self.assertEqual(result['status'], 'CHECKPOINT_INVALID')
                        self.assertFalse(result['ended'])
                        self.assertEqual(result['events_committed'], count)
                        self.assertEqual(result['completion_status'], 'INVALID')
                        prefix = deepcopy(self.fixtures[target][3])
                        for event in events[:count]:
                            prefix.apply(event['kind'], event['data'])
                        self.markers(directory, pin, events[:count], prefix)
                        result = self.inspect_case(engine, directory, pin, 'refreshed_markers_unended', [count, len(tail)])
                        self.assertEqual(result['status'], 'PARTIAL_TAIL' if tail else 'INCOMPLETE')
                        self.assertEqual(result['checkpoint_status'], 'VALID')
                        self.assertEqual(result['completion_status'], 'INVALID')
            # A tail after a real END still blocks completion, even with valid checkpoint.
            (directory / 'JOURNAL.jsonl').write_bytes(original + b'{}')
            self.markers(directory, pin, events, reducer)
            result = self.inspect_case(engine, directory, pin, 'tail_after_end', 2)
            self.assertEqual(result['status'], 'PARTIAL_TAIL')
            self.assertEqual(result['completion_status'], 'INVALID')

    def test_rehashed_invalid_end_and_changed_semantic_history_do_not_reuse_markers(self):
        for target, (_, _, events, template) in self.fixtures.items():
            engine, directory, pin, _, reducer = self.fixture_directory(target, b''.join(frames(events)))
            for event in events:
                reducer.apply(event['kind'], event['data'])
            self.markers(directory, pin, events, reducer)
            changed = deepcopy(events)
            changed[-1]['data']['terminal'] = 'COMPLETED'
            changed = rebuild(changed)
            (directory / 'JOURNAL.jsonl').write_bytes(b''.join(frames(changed)))
            with self.subTest(target=target, mutation='false_completed_end'):
                with self.assertRaisesRegex(ValueError, '^END_BINDING$'):
                    engine.inspect(directory, pin)
                OBSERVATIONS.append({'target': target, 'partition': 'false_completed_end', 'error': 'END_BINDING'})
            # A different, semantically valid timestamp is accepted on replay,
            # but the retained last-event pin still exposes the changed chain.
            changed = deepcopy(events)
            changed[2]['data']['at_ns'] += 1
            changed = rebuild(changed)
            (directory / 'JOURNAL.jsonl').write_bytes(b''.join(frames(changed)))
            result = self.inspect_case(engine, directory, pin, 'valid_history_rehashed_stale_markers', 'timestamp_plus_one')
            self.assertEqual(result['status'], 'CHECKPOINT_INVALID')
            self.assertEqual(result['completion_status'], 'INVALID')
            replacement = deepcopy(template)
            for event in changed:
                replacement.apply(event['kind'], event['data'])
            self.markers(directory, pin, changed, replacement)
            result = self.inspect_case(engine, directory, pin, 'valid_history_rehashed_refreshed_markers', 'timestamp_plus_one')
            self.assertEqual(result['status'], 'COMPLETE')
            self.assertEqual(result['terminal'], 'HALTED')
            # This documents the local-chain trust boundary, not authenticity.
            self.assertEqual(result['provider_context']['attestation'], 'LOCAL_RECORD_ASSERTION_NOT_INDEPENDENT')
