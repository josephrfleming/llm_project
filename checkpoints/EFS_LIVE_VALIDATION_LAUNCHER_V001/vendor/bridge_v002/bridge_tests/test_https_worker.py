"""Actual worker logic with explicit authored resolver/socket/TLS substitutes."""
import base64
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

from efs_bridge import https_worker as w


class FakeTLS:
    def __init__(self, chunks, *, ragged=False):
        self.chunks = list(chunks); self.ragged = ragged
        self.sent = bytearray(); self.timeouts = []; self.closed = False
        self.handshakes = 0
    def settimeout(self, value): self.timeouts.append(value)
    def do_handshake(self): self.handshakes += 1
    def selected_alpn_protocol(self): return 'http/1.1'
    def send(self, value):
        count = min(7, len(value)); self.sent.extend(value[:count]); return count
    def recv(self, count):
        if self.chunks: return self.chunks.pop(0)
        if self.ragged: raise ssl.SSLEOFError('AUTHORED_RAGGED_TLS_EOF')
        return b''
    def close(self): self.closed = True


class FakeSocket:
    def __init__(self, failure=False): self.connected = []; self.timeouts = []; self.closed = False; self.failure = failure
    def settimeout(self, value): self.timeouts.append(value)
    def connect(self, address):
        self.connected.append(address)
        if self.failure: raise OSError('AUTHORED_CONNECT_FAILURE')
    def close(self): self.closed = True


class FakeContext:
    def __init__(self, tls): self.tls = tls; self.kwargs = None; self.keylog_filename = None; self.protocols = None
    def load_default_certs(self, purpose): self.purpose = purpose
    def set_alpn_protocols(self, protocols): self.protocols = protocols
    def wrap_socket(self, sock, **kwargs): self.kwargs = kwargs; return self.tls


class HTTPSWorkerTests(unittest.TestCase):
    def setup_io(self, chunks=None, *, failure=False, ragged=False):
        raw = FakeSocket(failure)
        tls = FakeTLS([b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}'] if chunks is None else chunks, ragged=ragged)
        context = FakeContext(tls)
        resolver = Mock(return_value=[(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('192.0.2.1', 443)),
                                      (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, '', ('192.0.2.2', 443))])
        socket_factory = Mock(return_value=raw)
        return raw, tls, context, resolver, socket_factory

    def test_one_address_verified_tls_headers_and_exact_body_no_secret_ipc(self):
        raw, tls, context, resolver, factory = self.setup_io()
        events = []
        with patch.object(w.ssl, 'SSLContext', return_value=context) as constructor:
            w.perform_exchange(b'{"x":1}', 'AUTHORED_TOKEN', 'case:1', 100,
                emit_event=events.append, clock=lambda: 1, resolver=resolver, socket_factory=factory)
        resolver.assert_called_once_with('api.openai.com', 443, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        factory.assert_called_once()
        self.assertEqual(raw.connected, [('192.0.2.1', 443)])
        constructor.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(context.protocols, ['http/1.1'])
        self.assertEqual(context.kwargs, {'server_hostname': 'api.openai.com', 'do_handshake_on_connect': False,
                                          'suppress_ragged_eofs': False})
        sent = bytes(tls.sent)
        self.assertTrue(sent.startswith(b'POST /v1/responses HTTP/1.1\r\n'))
        self.assertIn(b'Accept-Encoding: identity\r\nConnection: close\r\n', sent)
        self.assertTrue(sent.endswith(b'\r\n\r\n{"x":1}'))
        self.assertIn(b'Content-Length: 7\r\n', sent)
        self.assertNotIn('AUTHORED_TOKEN', json.dumps(events))
        self.assertEqual([e['bytes'] for e in events if e['type'] == 'sent'][-1], 7)
        self.assertTrue(tls.closed and raw.closed)

    def test_failed_selected_address_never_falls_back_or_retries(self):
        raw, tls, context, resolver, factory = self.setup_io(failure=True)
        with self.assertRaisesRegex(OSError, 'CONNECT_FAILURE'):
            w.perform_exchange(b'{}', 'FAKE', None, 100, clock=lambda: 1, emit_event=lambda _: None,
                               resolver=resolver, socket_factory=factory, context_factory=lambda: context)
        self.assertEqual(len(raw.connected), 1)
        factory.assert_called_once(); resolver.assert_called_once()
        self.assertTrue(raw.closed)
        self.assertEqual(tls.sent, b'')

    def test_late_resolver_return_cannot_start_connection(self):
        raw, tls, context, resolver, factory = self.setup_io()
        now = [1]
        answer = resolver.return_value
        def late(*args): now[0] = 100; return answer
        with self.assertRaises(w.DeadlineExpired):
            w.perform_exchange(b'{}', 'FAKE', None, 100, clock=lambda: now[0], emit_event=lambda _: None,
                               resolver=late, socket_factory=factory, context_factory=lambda: context)
        factory.assert_not_called()

    def test_delayed_progress_commit_cannot_cross_dns_deadline(self):
        raw, tls, context, resolver, factory = self.setup_io()
        now = [1]
        def blocked_progress(_): now[0] = 100
        with self.assertRaises(w.DeadlineExpired):
            w.perform_exchange(b'{}', 'FAKE', None, 100, clock=lambda: now[0], emit_event=blocked_progress,
                               resolver=resolver, socket_factory=factory, context_factory=lambda: context)
        resolver.assert_not_called(); factory.assert_not_called()

    def test_ragged_tls_eof_keeps_data_and_never_emits_clean_eof(self):
        raw, tls, context, resolver, factory = self.setup_io([b'HTTP/1.0 200 OK\r\n\r\npartial'], ragged=True)
        events = []
        with self.assertRaises(ssl.SSLEOFError):
            w.perform_exchange(b'{}', 'FAKE', None, 100, clock=lambda: 1, emit_event=events.append,
                               resolver=resolver, socket_factory=factory, context_factory=lambda: context)
        self.assertFalse(any(e['type'] == 'eof' for e in events))
        self.assertEqual(base64.b64decode(next(e['base64'] for e in events if e['type'] == 'data')),
                         b'HTTP/1.0 200 OK\r\n\r\npartial')
        self.assertFalse(context.kwargs['suppress_ragged_eofs'])
        self.assertTrue(tls.closed)

    def test_invalid_credential_and_client_id_stop_before_resolver(self):
        _, _, context, resolver, factory = self.setup_io()
        for token, cid in (('bad\r\nInjected: yes', None), ('FAKE', 'bad\r\nInjected: yes')):
            with self.subTest(token=token[:3]), self.assertRaises(ValueError):
                w.perform_exchange(b'{}', token, cid, 100, clock=lambda: 1, emit_event=lambda _: None,
                                   resolver=resolver, socket_factory=factory, context_factory=lambda: context)
        resolver.assert_not_called(); factory.assert_not_called()

    def test_parent_death_guard_checks_parent_after_installing_signal(self):
        calls = []
        libc = Mock()
        libc.prctl.side_effect = lambda *args: calls.append(('prctl', args)) or 0
        with patch.object(w.ctypes, 'CDLL', return_value=libc), patch.object(w.os, 'getppid', side_effect=lambda: calls.append(('parent',)) or 42):
            w.parent_death_guard(42)
        self.assertEqual(calls[0][0], 'prctl')
        self.assertEqual(calls[1][0], 'parent')
        with patch.object(w.ctypes, 'CDLL', return_value=libc), patch.object(w.os, 'getppid', return_value=1):
            with self.assertRaisesRegex(ValueError, 'SUPERVISOR_ALREADY_GONE'):
                w.parent_death_guard(42)

    def test_actual_expired_worker_exits_before_config_or_network(self):
        # Explicitly allowed safe subprocess: deadline zero returns before input,
        # resolver/socket/TLS construction. No credential bytes are supplied.
        result = subprocess.run([sys.executable, '-I', '-B', str(Path(w.__file__).resolve()),
                                 '--deadline-ns', '0', '--parent-pid', str(os.getpid())],
                                input=b'', capture_output=True, timeout=2, env={})
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, b'')


if __name__ == '__main__':
    unittest.main()
