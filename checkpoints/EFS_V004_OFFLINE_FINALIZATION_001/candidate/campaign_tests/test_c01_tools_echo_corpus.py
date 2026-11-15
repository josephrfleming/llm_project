"""Independent C01 characterization; no integration/release acceptance claim."""
import base64
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import unittest

from launcher import VENDOR  # Establish the recovered bridge import path.
from efs_bridge import wire
from efs_bridge.storage import canonical
from launcher.engine import make_interface
from launcher.protocol import cells
from campaign_tests.c01_tools_echo_corpus import (
    CORPUS_PATH, SEED, build_corpus, json_exact, oracle,
)


FIXTURE = Path(__file__).parent / 'fixtures/tools_echo'
RESPONSE = json.loads((FIXTURE / 'response.json').read_bytes())
INTERFACE = make_interface(cells()[0]['scenario'])
PREPARED = wire.prepare(INTERFACE, wire.initial_history(INTERFACE), 'c01-synthetic-unsent')
CORPUS = json.loads(CORPUS_PATH.read_bytes())


def wrong_rule_witnesses():
    """Execute seven deliberately wrong comparison rules on reduced witnesses.

    These in-memory test doubles never replace the real mapper or rewrite its
    source. A killed rule must actually disagree with a labeled corpus pair.
    """
    def drop_top_nulls(value):
        return [{k: v for k, v in tool.items() if v is not None} for tool in value]

    def drop_nested_nulls(value):
        if type(value) is dict:
            return {k: drop_nested_nulls(v) for k, v in value.items() if v is not None}
        if type(value) is list:
            return [drop_nested_nulls(v) for v in value]
        return value

    def permitted_copies(returned, requested, any_type=False):
        compared = deepcopy(returned)
        for actual, expected in zip(compared, requested):
            if ('output_schema' not in expected and actual.get('output_schema', 1) is None
                    and (any_type or expected.get('type') == 'function')):
                del actual['output_schema']
        return compared

    rules = [
        ('exact-only-rejects-permitted-null', 'function-count-and-null-subsets', True,
         json_exact),
        ('blanket-null-removal', 'seeded-extra-null', False,
         lambda r, q: json_exact(drop_top_nulls(r), drop_top_nulls(q))),
        ('recursive-null-removal', 'seeded-nested-null', False,
         lambda r, q: json_exact(drop_nested_nulls(r), drop_nested_nulls(q))),
        ('python-bool-number-equality', 'seeded-boolean-number', False,
         lambda r, q: permitted_copies(r, q) == q),
        ('allow-null-for-any-tool-type', 'nonfunction-added-null', False,
         lambda r, q: json_exact(permitted_copies(r, q, any_type=True), q)),
        ('symmetric-requested-null-omission', 'requested-schema-omitted', False,
         lambda r, q: json_exact(drop_top_nulls(r), drop_top_nulls(q))),
        ('ignore-tool-array-order', 'tool-order', False,
         lambda r, q: sorted(json.dumps(t, sort_keys=True) for t in r) ==
                      sorted(json.dumps(t, sort_keys=True) for t in q)),
    ]
    rows = []
    for rule, partition, expected, compare in rules:
        witnesses = []
        for case in CORPUS['cases']:
            if case['partition'] != partition or case['accepted'] is not expected:
                continue
            observed = compare(case['returned'], case['requested'])
            if observed is not expected:
                witnesses.append({'rule': rule, 'case_id': case['id'],
                                  'expected': expected, 'wrong_rule_observed': observed,
                                  'killed': True})
                break
        rows.extend(witnesses or [{'rule': rule, 'killed': False}])
    return rows


def prepared_with_tools(tools):
    sent = wire.request_value(PREPARED)
    sent['tools'] = deepcopy(tools)
    raw = canonical(sent)
    prepared = deepcopy(PREPARED)
    prepared.update(body_base64=base64.b64encode(raw).decode('ascii'),
                    body_bytes=len(raw), body_sha256=hashlib.sha256(raw).hexdigest())
    return prepared


def observe_case(case):
    """Pure helper and mapper observations, retaining unmodified JSON bytes."""
    prepared = prepared_with_tools(case['requested'])
    response = deepcopy(RESPONSE)
    response['tools'] = deepcopy(case['returned'])
    raw = canonical(response)
    exchange = wire.retain_exchange(wire.http_fixture(raw))
    before = (canonical(prepared), canonical(exchange), canonical(case))
    helper = wire._tools_echo_equal(case['returned'], case['requested'])
    mapping, parsed = wire.classify(exchange, prepared=prepared)
    return {'id': case['id'], 'partition': case['partition'],
            'expected_accepted': case['accepted'],
            'oracle_accepted': oracle(case['returned'], case['requested']),
            'helper_accepted': helper, 'mapper_kind': mapping['kind'],
            'mapper_reason': mapping['reason'], 'call_indices': mapping['call_indices'],
            'final_index': mapping['final_index'],
            'inputs_unchanged': before == (canonical(prepared), canonical(exchange), canonical(case)),
            'retained_body_unchanged': base64.b64decode(exchange['body_base64']) == raw,
            'parsed_body_unchanged': json_exact(parsed, response)}


class C01ToolsEchoCorpusTests(unittest.TestCase):
    def test_seeded_corpus_is_reproducible_and_separately_identified(self):
        self.assertEqual(CORPUS['seed'], SEED)
        self.assertEqual(CORPUS, build_corpus())
        ids = [case['id'] for case in CORPUS['cases']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreater(len(ids), 500)
        self.assertEqual(sum(c['partition'] == 'seeded-permitted-subset'
                             for c in CORPUS['cases']), 64)
        self.assertEqual(sum(c['partition'] == 'sanitized-request-null-subsets'
                             for c in CORPUS['cases']), 8)

    def test_independent_oracle_agrees_with_operation_labels(self):
        for case in CORPUS['cases']:
            with self.subTest(case=case['id'], partition=case['partition']):
                self.assertIs(oracle(case['returned'], case['requested']), case['accepted'])

    def test_oracle_preserves_numeric_types_and_signed_zero(self):
        for requested, returned in ((False, 0), (0, 0.0), (1, 1.0), (-0.0, 0.0)):
            with self.subTest(requested=repr(requested), returned=repr(returned)):
                request = [{'type': 'function', 'name': 'number', 'output_schema': requested}]
                response = [{'type': 'function', 'name': 'number', 'output_schema': returned}]
                self.assertFalse(oracle(response, request))
                self.assertFalse(wire._tools_echo_equal(response, request))

    def test_helper_matches_exact_acceptance_oracle(self):
        for case in CORPUS['cases']:
            with self.subTest(case=case['id'], partition=case['partition']):
                before = canonical(case)
                self.assertIs(wire._tools_echo_equal(case['returned'], case['requested']),
                              case['accepted'])
                self.assertEqual(canonical(case), before)

    def test_prepared_mapper_matches_oracle_and_preserves_evidence(self):
        for case in CORPUS['cases']:
            with self.subTest(case=case['id'], partition=case['partition']):
                row = observe_case(case)
                self.assertEqual(row['mapper_kind'], 'TOOLS' if case['accepted']
                                 else 'RETURNED_SETTINGS_MISMATCH')
                if case['accepted']:
                    self.assertEqual(row['call_indices'], [0])
                else:
                    self.assertEqual(row['mapper_reason'], 'tools')
                    self.assertEqual(row['call_indices'], [])
                self.assertIsNone(row['final_index'])
                self.assertTrue(row['inputs_unchanged'])
                self.assertTrue(row['retained_body_unchanged'])
                self.assertTrue(row['parsed_body_unchanged'])

    def test_oracle_distinguishes_known_overbroad_and_overstrict_rules(self):
        rows = wrong_rule_witnesses()
        self.assertEqual(len(rows), 7)
        for row in rows:
            with self.subTest(rule=row['rule']):
                self.assertTrue(row['killed'])
                case = next(c for c in CORPUS['cases'] if c['id'] == row['case_id'])
                self.assertIs(oracle(case['returned'], case['requested']), row['expected'])
                self.assertIsNot(row['wrong_rule_observed'], row['expected'])

    def test_missing_echo_and_unprepared_mapper_are_explicit_limits(self):
        # Inherited optional echo and absent request binding are characterized,
        # not strengthened into a claim that absent tools were verified.
        response = deepcopy(RESPONSE)
        del response['tools']
        exchange = wire.retain_exchange(wire.http_fixture(canonical(response)))
        self.assertEqual(wire.classify(exchange, prepared=PREPARED)[0]['kind'], 'TOOLS')
        response['tools'] = None
        exchange = wire.retain_exchange(wire.http_fixture(canonical(response)))
        self.assertEqual(wire.classify(exchange, prepared=PREPARED)[0]['reason'], 'tools')
        self.assertEqual(wire.classify(exchange, prepared=None)[0]['kind'], 'TOOLS')

    def test_original_outbound_request_remains_exact(self):
        sent = json.loads((FIXTURE / 'request.json').read_bytes())
        self.assertEqual(wire.request_value(PREPARED), sent)
        self.assertTrue(all('output_schema' not in tool for tool in sent['tools']))
