#!/usr/bin/env python3
"""Private single HTTPS worker. Never invoked by the disabled public factory.

No retry, redirect, address fallback, proxy, SDK, environment credentials or
key-log inheritance. Linux parent-death protection precedes configuration input.
Stdout is bounded framed progress only; outgoing headers/credentials are not sent.
"""
import argparse
import base64
import ctypes
import hashlib
import json
import os
import re
import resource
import signal
import socket
import ssl
import struct
import sys
import time

MAX_CONFIG = 768 * 1024
MAX_BODY = 512 * 1024
MAX_FRAME = 32 * 1024
HOST = "api.openai.com"
PORT = 443


class DeadlineExpired(Exception):
    pass


def require(condition, code):
    if not condition:
        raise ValueError(code)


def parent_death_guard(expected_parent):
    require(sys.platform.startswith("linux") and type(expected_parent) is int and expected_parent > 1,
            "LINUX_PARENT_GUARD_REQUIRED")
    libc = ctypes.CDLL(None, use_errno=True)
    require(libc.prctl(1, signal.SIGKILL, 0, 0, 0) == 0, "PARENT_DEATH_GUARD_FAILED")
    require(os.getppid() == expected_parent, "SUPERVISOR_ALREADY_GONE")


def protect_credential_process():
    """Reestablish Linux protections after exec, before any credential input.

    RLIMIT_CORE alone does not cover piped crash collectors. Check both the
    soft/hard core limit and PR_GET_DUMPABLE; a failed check never reaches READY.
    This does not erase Python objects or protect against a privileged adversary.
    """
    require(sys.platform.startswith("linux"), "LINUX_PROCESS_PROTECTION_REQUIRED")
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    require(resource.getrlimit(resource.RLIMIT_CORE) == (0, 0), "CORE_LIMIT_VERIFY_FAILED")
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4
    libc.prctl.restype = ctypes.c_int
    require(libc.prctl(4, 0, 0, 0, 0) == 0, "DISABLE_DUMPABILITY_FAILED")
    require(libc.prctl(3, 0, 0, 0, 0) == 0, "DUMPABILITY_VERIFY_FAILED")


def frame(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")
    require(0 < len(raw) <= MAX_FRAME, "WORKER_FRAME_SIZE")
    return struct.pack("!I", len(raw)) + raw


def emit(value):
    raw = memoryview(frame(value))
    while raw:
        count = os.write(1, raw)
        require(count > 0, "WORKER_PIPE_WRITE")
        raw = raw[count:]


def read_exact(fd, count):
    raw = bytearray()
    while len(raw) < count:
        chunk = os.read(fd, count - len(raw))
        require(bool(chunk), "WORKER_INPUT_EOF")
        raw.extend(chunk)
    return bytes(raw)


def read_config():
    length = struct.unpack("!I", read_exact(0, 4))[0]
    require(0 < length <= MAX_CONFIG, "WORKER_INPUT_SIZE")
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, "WORKER_INPUT_DUPLICATE")
            result[key] = value
        return result
    value = json.loads(read_exact(0, length).decode("utf-8"), object_pairs_hook=pairs)
    require(type(value) is dict and set(value) == {"schema", "credential", "body_base64", "body_sha256", "client_request_id"}
            and value["schema"] == "efs-https-worker-input/1", "WORKER_INPUT_KEYS")
    token = value["credential"]
    require(type(token) is str and 1 <= len(token) <= 4096 and all(33 <= ord(c) <= 126 for c in token), "CREDENTIAL_SHAPE")
    body = base64.b64decode(value["body_base64"], validate=True)
    require(len(body) <= MAX_BODY and hashlib.sha256(body).hexdigest() == value["body_sha256"], "REQUEST_BODY_PIN")
    cid = value["client_request_id"]
    require(cid is None or type(cid) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", cid), "CLIENT_REQUEST_ID")
    return body, token, cid


def perform_exchange(body, token, client_request_id, deadline_ns, *, emit_event=emit,
                     clock=time.monotonic_ns, resolver=socket.getaddrinfo,
                     socket_factory=socket.socket, context_factory=None):
    """Actual implementation; tests must inject authored resolver/socket/TLS seams."""
    require(type(body) is bytes and len(body) <= MAX_BODY, "REQUEST_BODY_SIZE")
    require(type(token) is str and 1 <= len(token) <= 4096 and all(33 <= ord(c) <= 126 for c in token), "CREDENTIAL_SHAPE")
    require(client_request_id is None or type(client_request_id) is str and
            re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", client_request_id), "CLIENT_REQUEST_ID")
    raw_sock = tls = None
    def remaining():
        value = deadline_ns - clock()
        if value <= 0:
            raise DeadlineExpired()
        return value / 1_000_000_000
    def stage(name):
        remaining(); emit_event({"type": "stage", "name": name}); remaining()
    def send_all(sock, value, *, body_progress=False):
        sent = 0
        while sent < len(value):
            sock.settimeout(remaining())
            count = sock.send(value[sent:sent + 16384])
            require(type(count) is int and 0 < count <= min(16384, len(value) - sent), "SOCKET_SEND_COUNT")
            sent += count
            if body_progress:
                emit_event({"type": "sent", "bytes": sent})
    try:
        stage("DNS")
        # Deliberately one IPv4 address: no hidden per-address connection retries.
        addresses = resolver(HOST, PORT, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        remaining()
        require(type(addresses) is list and bool(addresses), "DNS_NO_ADDRESS")
        family, socktype, proto, _, address = addresses[0]
        require(family == socket.AF_INET and socktype == socket.SOCK_STREAM and proto == socket.IPPROTO_TCP
                and type(address) is tuple and len(address) == 2 and address[1] == PORT,
                "DNS_ADDRESS_SHAPE")
        stage("TCP")
        raw_sock = socket_factory(family, socktype, proto)
        raw_sock.settimeout(remaining())
        raw_sock.connect(address)
        stage("TLS")
        if context_factory is None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
            context.set_alpn_protocols(["http/1.1"])
            # SSLContext constructed directly does not enable SSLKEYLOGFILE.
            require(context.keylog_filename is None, "TLS_KEYLOG_ENABLED")
        else:
            context = context_factory()
        raw_sock.settimeout(remaining())
        tls = context.wrap_socket(raw_sock, server_hostname=HOST, do_handshake_on_connect=False,
                                  suppress_ragged_eofs=False)
        tls.settimeout(remaining())
        tls.do_handshake()
        require(tls.selected_alpn_protocol() in (None, "http/1.1"), "TLS_ALPN")
        stage("SEND")
        # Header bytes, including credentials, never enter IPC or error messages.
        headers = ("POST /v1/responses HTTP/1.1\r\nHost: api.openai.com\r\n"
                   "Content-Type: application/json\r\nAccept: application/json\r\n"
                   "Accept-Encoding: identity\r\nConnection: close\r\n"
                   "Authorization: Bearer " + token + "\r\nContent-Length: " + str(len(body)) + "\r\n")
        if client_request_id is not None:
            headers += "X-Client-Request-Id: " + client_request_id + "\r\n"
        send_all(tls, (headers + "\r\n").encode("ascii"))
        send_all(tls, body, body_progress=True)
        stage("RECEIVE")
        while True:
            tls.settimeout(remaining())
            part = tls.recv(16384)
            require(type(part) is bytes and len(part) <= 16384, "SOCKET_RECV_SHAPE")
            if not part:
                emit_event({"type": "eof"}); break
            emit_event({"type": "data", "base64": base64.b64encode(part).decode("ascii")})
    finally:
        for obj in (tls, raw_sock):
            if obj is not None:
                try:
                    obj.close()
                except OSError:
                    pass


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--deadline-ns", type=int, required=True)
    parser.add_argument("--parent-pid", type=int, required=True)
    args = parser.parse_args()
    # Before token input and before resolver, socket or TLS construction.
    parent_death_guard(args.parent_pid)
    remaining_ns = args.deadline_ns - time.monotonic_ns()
    if remaining_ns <= 0:
        return 3
    def expired(*_):
        raise DeadlineExpired()
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, remaining_ns / 1_000_000_000)
    try:
        protect_credential_process()
        if time.monotonic_ns() >= args.deadline_ns:
            raise DeadlineExpired()
        emit({"type": "stage", "name": "READY"})
        body, token, cid = read_config()
        perform_exchange(body, token, cid, args.deadline_ns)
        return 0
    except DeadlineExpired:
        try:
            emit({"type": "error", "code": "WORKER_DEADLINE"})
        except (OSError, ValueError, DeadlineExpired):
            pass
        return 3
    except (OSError, ValueError, ssl.SSLError, OverflowError):
        try:
            emit({"type": "error", "code": "WORKER_IO_FAILURE"})
        except (OSError, ValueError, DeadlineExpired):
            pass
        return 2
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError):
        raise SystemExit(2)
