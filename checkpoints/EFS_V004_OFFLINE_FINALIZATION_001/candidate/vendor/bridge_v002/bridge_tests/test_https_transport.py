"""Authored HTTP/parser and local-pipe supervisor tests; no external sockets."""
import base64
from copy import deepcopy
import hashlib
import subprocess
import time
import unittest
from unittest.mock import Mock, patch

from efs_bridge import https_transport as h


def prepared():
    body = b'{"test":"authored"}'
    return {"method": "POST", "url": h.URL, "content_type": "application/json",
            "body_base64": base64.b64encode(body).decode(), "body_bytes": len(body),
            "body_sha256": hashlib.sha256(body).hexdigest(), "client_request_id": "authored-case:0"}


def content_length(body=b'{}', extra=b''):
    return (b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: authored\r\nContent-Length: '
            + str(len(body)).encode() + b'\r\n\r\n' + body + extra)


class HTTPParserTests(unittest.TestCase):
    def test_content_length_every_partial_prefix_is_preserved(self):
        body = b'{"answer":"exact"}'
        raw = content_length(body)
        start = raw.index(b'\r\n\r\n') + 4
        for index in range(len(raw) + 1):
            result = h.parse_http_prefix(raw[:index])
            self.assertEqual(result['body'], raw[start:index] if index >= start else b'')
            self.assertEqual(result['complete'], index == len(raw))
            self.assertIsNone(result['error'])
        result = h.parse_http_prefix(raw)
        self.assertEqual(result['status'], 200)
        self.assertEqual(result['framing'], 'CONTENT_LENGTH')
        self.assertEqual(result['headers']['x-request-id'], 'authored')

    def test_chunked_extensions_trailers_and_partial_body(self):
        header = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n'
        raw = header + b'3;tag="test"\r\nabc\r\n2\r\nde\r\n0\r\nX-Trace: retained-in-raw\r\n\r\n'
        complete = h.parse_http_prefix(raw)
        self.assertTrue(complete['complete'])
        self.assertEqual(complete['body'], b'abcde')
        partial = h.parse_http_prefix(header + b'3\r\nab', eof=True)
        self.assertEqual(partial['body'], b'ab')
        self.assertEqual(partial['error'], 'INCOMPLETE_CHUNK')
        self.assertFalse(partial['complete'])

    def test_close_framing_requires_explicit_clean_socket_eof(self):
        raw = b'HTTP/1.0 200 OK\r\nContent-Type: application/json\r\n\r\n{}'
        self.assertFalse(h.parse_http_prefix(raw)['complete'])
        result = h.parse_http_prefix(raw, eof=True)
        self.assertTrue(result['complete'])
        self.assertEqual(result['body'], b'{}')
        self.assertEqual(result['framing'], 'CLOSE')

    def test_ambiguous_compressed_invalid_or_informational_framing_stops(self):
        cases = [
            (b'HTTP/1.1 100 Continue\r\n\r\n', 'INFORMATIONAL_RESPONSE_UNSUPPORTED'),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n{}', 'AMBIGUOUS_BODY_FRAMING'),
            (b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}', 'DUPLICATE_FRAMING_HEADER'),
            (b'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\ncompressed', 'COMPRESSION_UNSUPPORTED'),
            (b'HTTP/1.1 200 OK\r\n folded\r\n\r\n', 'HEADER_SYNTAX'),
            (content_length(extra=b'EXTRA'), 'EXTRA_RESPONSE_BYTES'),
            (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nxZZ', 'CHUNK_DELIMITER'),
            (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nContent-Length: 0\r\n\r\n', 'FORBIDDEN_TRAILER'),
        ]
        for raw, error in cases:
            with self.subTest(error=error):
                result = h.parse_http_prefix(raw, eof=True)
                self.assertEqual(result['error'], error)
                self.assertFalse(result['complete'])

    def test_header_and_entity_limits_retain_bounded_prefix(self):
        self.assertEqual(h.parse_http_prefix(b'X' * (h.MAX_HEADERS + 1))['error'], 'HEADERS_SIZE')
        raw = content_length(b'x' * (h.MAX_BODY + 1))
        result = h.parse_http_prefix(raw)
        self.assertEqual(result['error'], 'BODY_SIZE')
        self.assertEqual(result['body'], b'x' * h.MAX_BODY)
        chunked = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n40001\r\nabc'
        result = h.parse_http_prefix(chunked)
        self.assertEqual(result['error'], 'BODY_SIZE')
        self.assertEqual(result['body'], b'abc')


class HTTPTransportTests(unittest.TestCase):
    def exchange(self, factory, *, deadline_ns=None, clock=time.monotonic_ns, sink=None):
        return h.exchange_with_worker(prepared(), time.monotonic_ns() + 2_000_000_000 if deadline_ns is None else deadline_ns,
                                      'AUTHORED_FAKE_TOKEN', factory, clock=clock, capture_sink=sink)

    def test_public_factory_rejects_before_credentials_or_process(self):
        supplier = Mock(side_effect=AssertionError('Credential access'))
        with patch.object(h.subprocess, 'Popen', side_effect=AssertionError('Process creation')):
            with self.assertRaises(h.AuthorizationRequired):
                h.disabled_live_transport(supplier)
            with self.assertRaises(h.AuthorizationRequired):
                h.exchange_with_worker(None, 0, object(), None)
        supplier.assert_not_called()

    def test_full_response_exact_capture_replay_and_no_token_in_evidence(self):
        raw = content_length(b'{"ok":true}')
        factory = h.AuthoredWorkerFactory([raw[:11], raw[11:]])
        fragments = []
        result = self.exchange(factory, sink=fragments.append)
        self.assertEqual(result['exchange']['transport_outcome'], 'COMPLETE')
        self.assertEqual(result['exchange']['body'], b'{"ok":true}')
        self.assertEqual(base64.b64decode(result['wire_capture']['raw_base64']), raw)
        self.assertEqual(b''.join(fragments), raw)
        self.assertTrue(result['transport_evidence']['cleanup_confirmed'])
        self.assertTrue(result['transport_evidence']['request_write_started'])
        self.assertTrue(result['transport_evidence']['configuration_sent'])
        self.assertEqual(result['transport_evidence']['request_body_bytes'], prepared()['body_bytes'])
        self.assertEqual(result['transport_evidence']['client_request_id'], prepared()['client_request_id'])
        self.assertNotIn('AUTHORED_FAKE_TOKEN', repr(result))
        self.assertNotIn('AUTHORED_FAKE_TOKEN', repr(factory.request_capture))
        self.assertEqual(h.reconstruct_exchange({k: result[k] for k in ('wire_capture','transport_evidence')}), result['exchange'])
        h.validate_transport_record(result)

    def test_chunked_and_clean_close_responses_complete_through_ipc(self):
        for raw in (b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n1\r\n}\r\n0\r\n\r\n',
                    b'HTTP/1.0 200 OK\r\n\r\n{}'):
            with self.subTest(raw=raw[:30]):
                result = self.exchange(h.AuthoredWorkerFactory([raw[i:i + 3] for i in range(0, len(raw), 3)]))
                self.assertEqual(result['exchange']['transport_outcome'], 'COMPLETE')
                self.assertEqual(result['exchange']['body'], b'{}')

    def test_partial_error_keeps_communicated_prefix_without_complete_body(self):
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc'
        result = self.exchange(h.AuthoredWorkerFactory([raw], eof=False, error='AUTHORED_READ_FAILURE'))
        self.assertEqual(result['exchange']['transport_outcome'], 'NETWORK_ERROR')
        self.assertEqual(result['exchange']['body'], b'abc')
        self.assertFalse(result['exchange']['body_complete'])
        self.assertEqual(base64.b64decode(result['wire_capture']['raw_base64']), raw)
        self.assertEqual(result['transport_evidence']['worker_error'], 'AUTHORED_READ_FAILURE')

    def test_deadline_kills_stalled_worker_and_preserves_partial_data(self):
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc'
        factory = h.AuthoredWorkerFactory([raw], eof=False, stall=True)
        fragments = []
        deadline = time.monotonic_ns() + 60_000_000
        result = self.exchange(factory, deadline_ns=deadline, sink=fragments.append)
        self.assertEqual(result['exchange']['transport_outcome'], 'TIMEOUT')
        self.assertTrue(result['transport_evidence']['cleanup_confirmed'])
        self.assertIsNotNone(factory.process.poll())
        self.assertEqual(result['exchange']['body'], b'abc')
        self.assertEqual(b''.join(fragments), raw)
        self.assertGreaterEqual(result['transport_evidence']['finished_ns'], deadline)

    def test_expiry_during_spawn_prevents_credential_transmission(self):
        current = [1]
        factory = h.AuthoredWorkerFactory([], on_spawn=lambda: current.__setitem__(0, 10))
        result = self.exchange(factory, deadline_ns=10, clock=lambda: current[0])
        self.assertEqual(result['exchange']['transport_outcome'], 'TIMEOUT')
        self.assertIsNone(factory.request_capture)
        self.assertFalse(result['transport_evidence']['configuration_sent'])
        self.assertIs(result['transport_evidence']['request_write_started'], False)

    def test_expiry_during_select_prevents_credential_transmission(self):
        current = [1]
        factory = h.AuthoredWorkerFactory([])
        original = h.select.select
        def late(readers, writers, errors, timeout):
            ready = original(readers, writers, errors, 0)
            current[0] = 10
            return ready
        with patch.object(h.select, 'select', side_effect=late):
            result = self.exchange(factory, deadline_ns=10, clock=lambda: current[0])
        self.assertEqual(result['exchange']['transport_outcome'], 'TIMEOUT')
        self.assertIsNone(factory.request_capture)
        self.assertFalse(result['transport_evidence']['configuration_sent'])

    def test_capture_sink_failure_kills_worker_and_reraises(self):
        factory = h.AuthoredWorkerFactory([content_length(b'x' * 8000)], stall=True, eof=False)
        def fail(_):
            raise OSError('AUTHORED_CAPTURE_FAILURE')
        with self.assertRaisesRegex(OSError, 'AUTHORED_CAPTURE_FAILURE') as caught:
            self.exchange(factory, sink=fail)
        self.assertIsNotNone(factory.process.poll())
        self.assertTrue(caught.exception.transport_record['transport_evidence']['cleanup_confirmed'])

    def test_cleanup_uncertainty_is_fatal_and_retains_record(self):
        factory = h.AuthoredWorkerFactory([content_length()])
        def wrapper(*args, **kwargs):
            process = factory(*args, **kwargs)
            actual_wait = process.wait
            def uncertain(timeout=None):
                actual_wait(timeout)
                raise subprocess.TimeoutExpired('AUTHORED_UNCONFIRMED_WAIT', timeout)
            process.wait = uncertain
            return process
        with self.assertRaises(h.CleanupUnconfirmed) as caught:
            self.exchange(wrapper)
        record = caught.exception.transport_record
        self.assertFalse(record['transport_evidence']['cleanup_confirmed'])
        self.assertEqual(record['exchange']['transport_outcome'], 'NETWORK_ERROR')
        self.assertIsNotNone(factory.process.poll())  # This fake test leaves no actual orphan.

    def test_buffered_extra_frames_are_retained_and_never_complete(self):
        raw = content_length()
        factory = h.AuthoredWorkerFactory([raw, b'EXTRA'], eof=True)
        original = h.select.select
        def fully_queued(readers, writers, errors, timeout):
            ready = original(readers, writers, errors, timeout)
            if ready[0] and not writers:
                self.assertTrue(factory.process.finished.wait(0.5))
            return ready
        with patch.object(h.select, 'select', side_effect=fully_queued):
            result = self.exchange(factory)
        self.assertEqual(base64.b64decode(result['wire_capture']['raw_base64']), raw + b'EXTRA')
        self.assertEqual(result['transport_evidence']['parser_error'], 'EXTRA_RESPONSE_BYTES')
        self.assertEqual(result['exchange']['transport_outcome'], 'NETWORK_ERROR')

    def test_deadline_drains_already_available_response_after_killing_worker(self):
        raw = content_length(b'confirmed-before-deadline-observation')
        factory = h.AuthoredWorkerFactory([raw[:17], raw[17:]], eof=True)
        current = [1]
        original = h.select.select
        def late_response(readers, writers, errors, timeout):
            ready = original(readers, writers, errors, timeout)
            if ready[0] and not writers:
                self.assertTrue(factory.process.finished.wait(0.5))
                current[0] = 10
            return ready
        fragments = []
        with patch.object(h.select, 'select', side_effect=late_response):
            result = self.exchange(factory, deadline_ns=10, clock=lambda: current[0], sink=fragments.append)
        self.assertEqual(result['exchange']['transport_outcome'], 'TIMEOUT')
        self.assertEqual(base64.b64decode(result['wire_capture']['raw_base64']), raw)
        self.assertEqual(b''.join(fragments), raw)
        self.assertTrue(result['transport_evidence']['cleanup_confirmed'])

    def test_metadata_and_capture_tampering_cannot_claim_impossible_success(self):
        result = self.exchange(h.AuthoredWorkerFactory([content_length()]))
        for update in ({'worker_started': False, 'configuration_sent': False, 'request_write_started': False,
                        'phase': 'ADMISSION', 'dispatched_bytes': 0, 'ipc_frames': 0, 'worker_exit_code': None},
                       {'worker_exit_code': None}, {'request_write_started': False}, {'phase': 'DNS'},
                       {'ipc_frames': 0}, {'request_body_bytes': True},
                       {'dispatched_bytes': prepared()['body_bytes'] + 1},
                       {'worker_error': 'CONTRADICTORY_COMPLETE'}, {'client_request_id': 'bad\r\ninjection'}):
            altered = deepcopy(result)
            altered['transport_evidence'].update(update)
            with self.subTest(update=update), self.assertRaises(ValueError):
                h.reconstruct_exchange(altered)
        altered = deepcopy(result)
        altered['wire_capture']['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            h.reconstruct_exchange(altered)

    def test_declared_content_length_rejects_bool_equal_to_one(self):
        result = self.exchange(h.AuthoredWorkerFactory([content_length(b'x')]))
        result['transport_evidence']['declared_content_length'] = True
        with self.assertRaisesRegex(ValueError, 'HTTP_PARSE_BINDING'):
            h.reconstruct_exchange(result)


if __name__ == '__main__':
    unittest.main()
