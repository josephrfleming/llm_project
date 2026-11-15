"""Supervised one-attempt HTTPS boundary; public live construction is disabled.

The actual worker factory is private and is never selected implicitly. Authored
worker fixtures use local pipes only. Socket/TLS operations occur only in the
separate worker implementation. The supervisor retains the communicated raw
HTTP prefix, commits optional fragments, and reconstructs HTTP deterministically.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import select
import struct
import subprocess
import sys
import threading
import time

from .storage import canonical

MAX_HEADERS = 32 * 1024
MAX_BODY = 256 * 1024
MAX_RAW = 384 * 1024
MAX_REQUEST = 512 * 1024
MAX_FRAME = 32 * 1024
MAX_FRAMES = 8192
MAX_CONFIG = 768 * 1024
FRAGMENT_SIZE = 4096
MAX_DATA = 16384
IPC_READ_SIZE = 65536
MAX_DRAIN_IPC = 2 * MAX_RAW
# After the first overflowing DATA frame, cleanup can consume the remainder of
# that already-read IPC block plus a bounded available-byte drain. This is an
# observation bound; only the first MAX_RAW HTTP bytes are retained.
MAX_OBSERVED_RAW = MAX_RAW + MAX_DATA + IPC_READ_SIZE + MAX_DRAIN_IPC
CLEANUP_SECONDS = 0.5
WORKER = Path(__file__).resolve().with_name("https_worker.py")
URL = "https://api.openai.com/v1/responses"
STAGES = ("READY", "DNS", "TCP", "TLS", "SEND", "RECEIVE")
ALLOWED_HEADERS = {"content-type", "x-request-id", "openai-processing-ms", "openai-version", "retry-after"}
TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


class AuthorizationRequired(ValueError):
    pass


class CleanupUnconfirmed(ValueError):
    def __init__(self, record):
        super().__init__("HTTPS_WORKER_CLEANUP_UNCONFIRMED")
        self.transport_record = record


def require(condition, code):
    if not condition:
        raise ValueError(code)


def disabled_live_transport(credential_supplier=None):
    """Reject before evaluating credentials, constructing processes, or I/O."""
    raise AuthorizationRequired("LIVE_TRANSPORT_NOT_AUTHORIZED")


def _actual_worker_factory(argv, **kwargs):
    """Future reviewed integration only; no public factory reaches this code."""
    require(argv[3] == str(WORKER), "WORKER_PATH")
    return subprocess.Popen(argv, **kwargs)


def _strict(raw):
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, "IPC_DUPLICATE_KEY")
            out[key] = value
        return out
    def constant(_):
        raise ValueError("IPC_NONFINITE")
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
    canonical(value)
    return value


def _frame(value):
    raw = canonical(value)
    require(len(raw) <= MAX_FRAME, "IPC_FRAME_SIZE")
    return struct.pack("!I", len(raw)) + raw


def _header_lines(block):
    result = []
    lines = block.split(b"\r\n") if block else []
    require(len(lines) <= 256, "HEADER_COUNT")
    for line in lines:
        require(line and not line.startswith((b" ", b"\t")) and b":" in line, "HEADER_SYNTAX")
        name, value = line.split(b":", 1)
        require(TOKEN.fullmatch(name) is not None, "HEADER_NAME")
        value = value.strip(b" \t")
        require(all(byte == 9 or 32 <= byte <= 126 or byte >= 128 for byte in value), "HEADER_VALUE")
        result.append((name.decode("ascii").lower(), value.decode("latin-1")))
    return result


def parse_http_prefix(raw, *, eof=False):
    """Pure strict HTTP/1.0/1.1 response-prefix parser, with decoded body prefix.

Informational responses, compression, ambiguous framing and unsolicited extra
responses are unsupported. Chunk extensions and non-framing trailers are retained
in raw capture. No incomplete body is synthesized or repaired.
"""
    require(type(raw) is bytes and len(raw) <= MAX_RAW and type(eof) is bool, "RAW_PREFIX_INPUT")
    result = {"status": None, "headers": {}, "body": b"", "complete": False,
              "error": None, "framing": None, "declared_content_length": None}
    body = bytearray()
    def done(error=None, complete=False):
        result.update(body=bytes(body[:MAX_BODY]), error=error, complete=complete)
        return result
    header_end = raw.find(b"\r\n\r\n")
    if header_end < 0:
        return done("HEADERS_SIZE" if len(raw) > MAX_HEADERS else "INCOMPLETE_HEADERS" if eof else None)
    if header_end + 4 > MAX_HEADERS:
        return done("HEADERS_SIZE")
    head = raw[:header_end]
    first, separator, header_block = head.partition(b"\r\n")
    matched = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e\x80-\xff]*)?", first)
    if matched is None:
        return done("STATUS_LINE")
    status = int(matched[1])
    result["status"] = status
    if not 100 <= status <= 599:
        return done("STATUS_RANGE")
    if 100 <= status < 200:
        return done("INFORMATIONAL_RESPONSE_UNSUPPORTED")
    try:
        pairs = _header_lines(header_block if separator else b"")
        all_headers = {}
        for name, value in pairs:
            all_headers.setdefault(name, []).append(value)
            if name in ALLOWED_HEADERS:
                require(name not in result["headers"] and len(value) <= 2048, "RETAINED_HEADER_AMBIGUOUS")
                result["headers"][name] = value
        for name in ("content-length", "transfer-encoding", "content-encoding"):
            require(len(all_headers.get(name, [])) <= 1, "DUPLICATE_FRAMING_HEADER")
        length = all_headers.get("content-length", [None])[0]
        transfer = all_headers.get("transfer-encoding", [None])[0]
        encoding = all_headers.get("content-encoding", [None])[0]
        require(encoding is None or encoding.lower() == "identity", "COMPRESSION_UNSUPPORTED")
        require(not (length is not None and transfer is not None), "AMBIGUOUS_BODY_FRAMING")
        if length is not None:
            require(re.fullmatch(r"[0-9]{1,16}", length) is not None, "CONTENT_LENGTH")
            result["declared_content_length"] = int(length)
        if transfer is not None:
            require(transfer.lower() == "chunked", "TRANSFER_ENCODING_UNSUPPORTED")
    except ValueError as exc:
        return done(str(exc))
    offset = header_end + 4
    if status in (204, 304):
        result["framing"] = "NONE"
        return done("EXTRA_RESPONSE_BYTES" if len(raw) > offset else None, complete=len(raw) == offset)
    if length is not None:
        result["framing"] = "CONTENT_LENGTH"
        count = result["declared_content_length"]
        body.extend(raw[offset:offset + min(count, MAX_BODY)])
        if count > MAX_BODY:
            return done("BODY_SIZE")
        available = len(raw) - offset
        if available > count:
            return done("EXTRA_RESPONSE_BYTES")
        if available == count:
            return done(complete=True)
        return done("INCOMPLETE_BODY" if eof else None)
    if transfer is None:
        result["framing"] = "CLOSE"
        body.extend(raw[offset:])
        if len(body) > MAX_BODY:
            return done("BODY_SIZE")
        return done(complete=eof)
    result["framing"] = "CHUNKED"
    position = offset
    while True:
        end = raw.find(b"\r\n", position)
        if end < 0:
            return done("CHUNK_LINE_SIZE" if len(raw) - position > 8192 else "INCOMPLETE_CHUNK" if eof else None)
        if end - position > 8192:
            return done("CHUNK_LINE_SIZE")
        line = raw[position:end]
        number, semi, extensions = line.partition(b";")
        if re.fullmatch(rb"[0-9A-Fa-f]{1,16}", number) is None:
            return done("CHUNK_SIZE")
        if semi and (not extensions or not all(32 <= byte <= 126 for byte in extensions)):
            return done("CHUNK_EXTENSION")
        size = int(number, 16)
        position = end + 2
        if size == 0:
            if raw[position:position + 2] == b"\r\n":
                finish = position + 2
            else:
                trailer_end = raw.find(b"\r\n\r\n", position)
                if trailer_end < 0:
                    return done("TRAILER_SIZE" if len(raw) - position > MAX_HEADERS else "INCOMPLETE_TRAILER" if eof else None)
                if trailer_end - position > MAX_HEADERS:
                    return done("TRAILER_SIZE")
                try:
                    trailers = _header_lines(raw[position:trailer_end])
                    require(not any(name in {"content-length", "transfer-encoding", "content-encoding",
                                             "host", "authorization", "content-type"} for name, _ in trailers),
                            "FORBIDDEN_TRAILER")
                except ValueError as exc:
                    return done(str(exc))
                finish = trailer_end + 4
            return done("EXTRA_RESPONSE_BYTES" if len(raw) != finish else None, complete=len(raw) == finish)
        available = max(0, min(size, len(raw) - position))
        previous_length = len(body)
        body.extend(raw[position:position + min(available, max(0, MAX_BODY - previous_length))])
        if previous_length + size > MAX_BODY:
            return done("BODY_SIZE")
        if available < size:
            return done("INCOMPLETE_CHUNK" if eof else None)
        position += size
        if len(raw) < position + 2:
            return done("INCOMPLETE_CHUNK_DELIMITER" if eof else None)
        if raw[position:position + 2] != b"\r\n":
            return done("CHUNK_DELIMITER")
        position += 2


EVIDENCE_KEYS = {"schema", "phase", "worker_started", "worker_kind", "configuration_sent", "request_write_started",
    "dispatched_bytes", "dispatched_bytes_is_lower_bound", "cleanup_confirmed", "worker_exit_code",
    "deadline_ns", "started_ns", "finished_ns", "cancellation_reason", "parser_error", "worker_error",
    "body_framing", "declared_content_length", "ipc_frames", "request_body_sha256",
    "request_body_bytes", "client_request_id"}
CAPTURE_KEYS = {"schema", "raw_base64", "retained_bytes", "observed_bytes", "truncated", "sha256", "eof"}
REASONS = {"RESPONSE_COMPLETE", "DEADLINE", "PROTOCOL_ERROR", "RAW_SIZE", "WORKER_ERROR",
           "WORKER_EXIT", "SPAWN_FAILED", "IPC_ERROR", "CAPTURE_SINK_ERROR", "CLEANUP_UNCONFIRMED"}


def reconstruct_exchange(record):
    """Re-derive entity bytes and terminal outcome without creating any I/O."""
    require(type(record) is dict and set(record) in (
        {"wire_capture", "transport_evidence"}, {"wire_capture", "transport_evidence", "exchange"}),
        "TRANSPORT_RECORD_KEYS")
    cap, evidence = record["wire_capture"], record["transport_evidence"]
    require(type(cap) is dict and set(cap) == CAPTURE_KEYS and cap["schema"] == "efs-https-wire-capture/1", "CAPTURE_KEYS")
    require(type(evidence) is dict and set(evidence) == EVIDENCE_KEYS and
            evidence["schema"] == "efs-https-transport-evidence/1", "TRANSPORT_EVIDENCE_KEYS")
    raw = base64.b64decode(cap["raw_base64"], validate=True)
    require(type(cap["retained_bytes"]) is int and cap["retained_bytes"] == len(raw) <= MAX_RAW and
            type(cap["observed_bytes"]) is int and len(raw) <= cap["observed_bytes"] <= MAX_OBSERVED_RAW and
            len(raw) == min(cap["observed_bytes"], MAX_RAW) and
            type(cap["truncated"]) is bool and cap["truncated"] is (cap["observed_bytes"] > len(raw)) and
            type(cap["eof"]) is bool and cap["sha256"] == hashlib.sha256(raw).hexdigest(), "CAPTURE_BINDING")
    for key in ("deadline_ns", "started_ns", "finished_ns", "dispatched_bytes", "ipc_frames", "request_body_bytes"):
        require(type(evidence[key]) is int and evidence[key] >= 0, "TRANSPORT_INTEGER")
    require(evidence["finished_ns"] >= evidence["started_ns"] and evidence["ipc_frames"] <= MAX_FRAMES,
            "TRANSPORT_TIME_OR_FRAME_BOUND")
    require(evidence["phase"] in ("ADMISSION", "SPAWN", "SPAWNED", *STAGES), "TRANSPORT_PHASE")
    require(evidence["worker_kind"] in ("AUTHORED_PIPE_WORKER", "ISOLATED_HTTPS_WORKER", "INJECTED_WORKER"), "WORKER_KIND")
    for key in ("worker_started", "configuration_sent", "cleanup_confirmed"):
        require(type(evidence[key]) is bool, "TRANSPORT_BOOLEAN")
    require(evidence["request_write_started"] is None or type(evidence["request_write_started"]) is bool,
            "REQUEST_WRITE_STATE")
    require(evidence["dispatched_bytes_is_lower_bound"] is True and
            evidence["dispatched_bytes"] <= evidence["request_body_bytes"] <= MAX_REQUEST and
            (evidence["worker_exit_code"] is None or type(evidence["worker_exit_code"]) is int), "WORKER_ACCOUNTING")
    require(not evidence["configuration_sent"] or evidence["worker_started"], "CONFIG_WITHOUT_WORKER")
    if not evidence["worker_started"]:
        require(evidence["phase"] in ("ADMISSION", "SPAWN") and evidence["ipc_frames"] == 0 and
                evidence["worker_exit_code"] is None and evidence["cleanup_confirmed"], "NO_WORKER_STATE")
    else:
        require(evidence["phase"] not in ("ADMISSION", "SPAWN"), "STARTED_WORKER_PHASE")
    require(not evidence["worker_started"] or not evidence["cleanup_confirmed"] or
            type(evidence["worker_exit_code"]) is int, "REAP_WITHOUT_EXIT_CODE")
    require(not evidence["dispatched_bytes"] or (evidence["configuration_sent"] and
            evidence["request_write_started"] is True), "SENT_WITHOUT_WRITE")
    require(evidence["request_write_started"] is not True or evidence["configuration_sent"], "WRITE_WITHOUT_CONFIG")
    if not evidence["configuration_sent"]:
        require(evidence["request_write_started"] is False, "UNCONFIGURED_WRITE_STATE")
    if evidence["phase"] in STAGES:
        position = STAGES.index(evidence["phase"])
        minimum_frames = position + 1 + (cap["observed_bytes"] + MAX_DATA - 1) // MAX_DATA
        minimum_frames += int(cap["eof"]) + int(evidence["dispatched_bytes"] > 0)
        require(evidence["ipc_frames"] >= minimum_frames, "IMPOSSIBLE_IPC_FRAME_COUNT")
        if position >= STAGES.index("DNS"):
            require(evidence["configuration_sent"], "NETWORK_PHASE_WITHOUT_CONFIG")
        if position >= STAGES.index("SEND"):
            require(evidence["request_write_started"] is True, "SEND_PHASE_WITHOUT_WRITE")
        else:
            require(evidence["request_write_started"] is not True, "WRITE_BEFORE_SEND_PHASE")
        if evidence["phase"] == "RECEIVE":
            require(evidence["dispatched_bytes"] == evidence["request_body_bytes"], "RECEIVE_BEFORE_BODY_SENT")
    if raw or cap["eof"]:
        require(evidence["worker_started"] and evidence["configuration_sent"] and
                evidence["phase"] == "RECEIVE" and evidence["request_write_started"] is True,
                "RESPONSE_WITHOUT_RECEIVE")
    require(type(evidence["request_body_sha256"]) is str and re.fullmatch(r"[a-f0-9]{64}", evidence["request_body_sha256"]), "REQUEST_PIN")
    require(evidence["client_request_id"] is None or type(evidence["client_request_id"]) is str and
            re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", evidence["client_request_id"]), "CLIENT_REQUEST_ID")
    reason = evidence["cancellation_reason"]
    require(reason in REASONS, "TRANSPORT_REASON")
    require(evidence["worker_error"] is None or type(evidence["worker_error"]) is str and
            re.fullmatch(r"[A-Z0-9_]{1,80}", evidence["worker_error"]), "WORKER_ERROR_CODE")
    parsed = parse_http_prefix(raw, eof=cap["eof"])
    require((evidence["declared_content_length"] is None or type(evidence["declared_content_length"]) is int) and
            evidence["parser_error"] == parsed["error"] and evidence["body_framing"] == parsed["framing"] and
            evidence["declared_content_length"] == parsed["declared_content_length"], "HTTP_PARSE_BINDING")
    if not evidence["cleanup_confirmed"]:
        require(reason == "CLEANUP_UNCONFIRMED", "UNCONFIRMED_CLEANUP_REASON")
    if reason == "RESPONSE_COMPLETE":
        require(parsed["complete"] and parsed["error"] is None and not cap["truncated"] and
                evidence["cleanup_confirmed"] and evidence["worker_error"] is None and
                evidence["finished_ns"] < evidence["deadline_ns"],
                "UNJUSTIFIED_COMPLETE_TRANSPORT")
        outcome = "COMPLETE"
    elif reason == "DEADLINE":
        require(evidence["finished_ns"] >= evidence["deadline_ns"], "UNJUSTIFIED_DEADLINE")
        outcome = "TIMEOUT"
    else:
        if reason == "PROTOCOL_ERROR":
            require(parsed["error"] is not None, "UNJUSTIFIED_PROTOCOL_ERROR")
        if reason == "RAW_SIZE":
            require(cap["truncated"], "UNJUSTIFIED_RAW_SIZE")
        if reason == "WORKER_ERROR":
            require(evidence["worker_error"] is not None, "UNJUSTIFIED_WORKER_ERROR")
        outcome = "NETWORK_ERROR"
    exchange = {"body": parsed["body"], "http_status": parsed["status"], "transport_outcome": outcome,
                "body_complete": parsed["complete"], "headers": parsed["headers"]}
    if "exchange" in record:
        provided = record["exchange"]
        require(type(provided) is dict and set(provided) == set(exchange) and all(
            type(provided[k]) is type(v) and provided[k] == v for k, v in exchange.items()), "EXCHANGE_RECONSTRUCTION")
    return exchange


def validate_transport_record(record):
    reconstruct_exchange(record)


def _cleanup(proc, *, keep_stdout=False):
    if proc is None:
        return True, None
    try:
        if proc.stdin is not None:
            proc.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        if proc.poll() is None:
            proc.kill()
    except (OSError, ValueError):
        pass
    try:
        code = proc.wait(timeout=CLEANUP_SECONDS)
        return type(code) is int and proc.poll() is not None, code
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False, None
    finally:
        if not keep_stdout:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except (OSError, ValueError):
                pass


def exchange_with_worker(prepared, deadline_ns, credential, worker_factory, *, clock=time.monotonic_ns,
                         capture_sink=None):
    """One explicit worker attempt. No retries, redirects, or implicit live I/O.

Process creation itself is not preemptible; expiry is checked again before any
credential bytes are sent. Cleanup has a separate bounded grace and must be
confirmed before successful return. An unconfirmed cleanup is a fatal exception.
"""
    if worker_factory is None or not callable(worker_factory):
        raise AuthorizationRequired("EXPLICIT_WORKER_FACTORY_REQUIRED")
    require(type(deadline_ns) is int and deadline_ns >= 0, "DEADLINE_INPUT")
    require(capture_sink is None or callable(capture_sink), "CAPTURE_SINK")
    require(type(prepared) is dict and prepared.get("method") == "POST" and prepared.get("url") == URL
            and prepared.get("content_type") == "application/json", "PINNED_REQUEST_TARGET")
    body = base64.b64decode(prepared["body_base64"], validate=True)
    require(len(body) <= MAX_REQUEST and type(prepared.get("body_bytes")) is int and
            len(body) == prepared["body_bytes"] and hashlib.sha256(body).hexdigest() == prepared.get("body_sha256"), "REQUEST_BODY_PIN")
    client_request_id = prepared.get("client_request_id")
    require(client_request_id is None or type(client_request_id) is str and
            re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", client_request_id), "CLIENT_REQUEST_ID")
    start = clock()
    require(type(start) is int and start >= 0, "CLOCK_INPUT")
    now = start
    evidence = {"schema": "efs-https-transport-evidence/1", "phase": "ADMISSION", "worker_started": False,
        "worker_kind": "AUTHORED_PIPE_WORKER" if type(worker_factory) is AuthoredWorkerFactory else
            "ISOLATED_HTTPS_WORKER" if worker_factory is _actual_worker_factory else "INJECTED_WORKER",
        "configuration_sent": False, "request_write_started": False,
        "dispatched_bytes": 0, "dispatched_bytes_is_lower_bound": True,
        "cleanup_confirmed": False, "worker_exit_code": None, "deadline_ns": deadline_ns,
        "started_ns": start, "finished_ns": start, "cancellation_reason": None, "parser_error": None,
        "worker_error": None, "body_framing": None, "declared_content_length": None, "ipc_frames": 0,
        "request_body_sha256": prepared["body_sha256"], "request_body_bytes": len(body),
        "client_request_id": client_request_id}
    raw = bytearray(); observed = 0; eof = False; proc = None; pending = bytearray()
    incoming = bytearray(); stage_index = -1; reason = "DEADLINE" if now >= deadline_ns else None
    incoming_error = None; sink_failed = False
    def tick():
        nonlocal now
        value = clock()
        require(type(value) is int and value >= now, "NONMONOTONIC_TRANSPORT_CLOCK")
        now = value
        return value
    def commit_fragments(final=False):
        nonlocal sink_failed
        if capture_sink is None:
            pending.clear()
            return
        while len(pending) >= FRAGMENT_SIZE or final and pending:
            take = min(len(pending), FRAGMENT_SIZE)
            piece = bytes(pending[:take])
            try:
                capture_sink(piece)
            except BaseException:
                sink_failed = True
                raise
            del pending[:take]
            tick()
            if now >= deadline_ns and not final:
                break
    def consume_frame(frame, *, draining=False):
        nonlocal observed, eof, stage_index, reason
        require(evidence["ipc_frames"] < MAX_FRAMES and type(frame) is dict, "IPC_FRAME_BOUND")
        evidence["ipc_frames"] += 1
        kind = frame.get("type")
        if kind == "stage":
            require(set(frame) == {"type", "name"} and frame["name"] in STAGES, "IPC_STAGE")
            new_index = STAGES.index(frame["name"])
            require(new_index == stage_index + 1, "IPC_STAGE_ORDER")
            stage_index = new_index; evidence["phase"] = frame["name"]
            if frame["name"] == "SEND":
                evidence["request_write_started"] = True
        elif kind == "sent":
            require(set(frame) == {"type", "bytes"} and evidence["phase"] == "SEND"
                and type(frame["bytes"]) is int and evidence["dispatched_bytes"] <= frame["bytes"] <= len(body), "IPC_SENT")
            evidence["dispatched_bytes"] = frame["bytes"]
        elif kind == "data":
            require(set(frame) == {"type", "base64"} and evidence["phase"] == "RECEIVE" and not eof, "IPC_DATA")
            part = base64.b64decode(frame["base64"], validate=True)
            require(0 < len(part) <= MAX_DATA, "IPC_DATA_SIZE")
            observed += len(part)
            kept = part[:MAX_RAW - len(raw)]
            raw.extend(kept); pending.extend(kept)
            if not draining:
                commit_fragments()
                if now >= deadline_ns:
                    reason = "DEADLINE"
                elif observed > MAX_RAW:
                    reason = "RAW_SIZE"
        elif kind == "eof":
            require(set(frame) == {"type"} and evidence["phase"] == "RECEIVE" and not eof, "IPC_EOF")
            eof = True
        elif kind == "error":
            require(set(frame) == {"type", "code"} and type(frame["code"]) is str and
                    re.fullmatch(r"[A-Z0-9_]{1,80}", frame["code"]), "IPC_ERROR_CODE")
            evidence["worker_error"] = frame["code"]
            if not draining:
                reason = "WORKER_ERROR"
            if stage_index < STAGES.index("SEND"):
                evidence["request_write_started"] = False
        else:
            raise ValueError("IPC_KIND")
    def consume_buffer(*, draining=False):
        while len(incoming) >= 4 and (draining or reason is None):
            size = struct.unpack("!I", incoming[:4])[0]
            require(0 < size <= MAX_FRAME, "IPC_FRAME_SIZE")
            if len(incoming) < size + 4:
                break
            frame = _strict(bytes(incoming[4:4 + size])); del incoming[:4 + size]
            consume_frame(frame, draining=draining)
            if not draining:
                if reason is None:
                    parsed = parse_http_prefix(bytes(raw), eof=eof)
                    if parsed["error"] is not None:
                        reason_set("PROTOCOL_ERROR")
                    elif parsed["complete"]:
                        reason_set("RESPONSE_COMPLETE")
                if reason is None and tick() >= deadline_ns:
                    reason_set("DEADLINE")
    def reason_set(value):
        nonlocal reason
        reason = value
    try:
        if reason is None:
            evidence["phase"] = "SPAWN"
            argv = [sys.executable, "-I", "-B", str(WORKER), "--deadline-ns", str(deadline_ns),
                    "--parent-pid", str(os.getpid())]
            try:
                proc = worker_factory(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      env={}, close_fds=True, start_new_session=True, bufsize=0)
            except (OSError, ValueError, subprocess.SubprocessError):
                reason = "SPAWN_FAILED"
                evidence["worker_error"] = "SPAWN_FAILED"
            if proc is not None:
                evidence["worker_started"] = True
                evidence["phase"] = "SPAWNED"
                if tick() >= deadline_ns:
                    reason = "DEADLINE"
                else:
                    require(type(credential) is str and 1 <= len(credential) <= 4096 and
                            all(33 <= ord(char) <= 126 for char in credential), "CREDENTIAL_SHAPE")
                    payload = canonical({"schema": "efs-https-worker-input/1", "credential": credential,
                        "body_base64": prepared["body_base64"], "body_sha256": prepared["body_sha256"],
                        "client_request_id": client_request_id})
                    require(len(payload) <= MAX_CONFIG, "WORKER_INPUT_SIZE")
                    config = struct.pack("!I", len(payload)) + payload
                    written = 0
                    out_fd, in_fd = proc.stdout.fileno(), proc.stdin.fileno()
                    os.set_blocking(out_fd, False); os.set_blocking(in_fd, False)
                    while reason is None:
                        if tick() >= deadline_ns:
                            reason = "DEADLINE"; break
                        readable, writable, _ = select.select([out_fd], [in_fd] if written < len(config) else [], [],
                            min(0.05, (deadline_ns - now) / 1_000_000_000))
                        if tick() >= deadline_ns:
                            reason = "DEADLINE"; break
                        if writable:
                            try:
                                count = os.write(in_fd, config[written:written + IPC_READ_SIZE])
                                require(count > 0, "WORKER_STDIN_WRITE")
                                written += count
                                if written == len(config):
                                    evidence["configuration_sent"] = True
                                    evidence["request_write_started"] = None
                                    proc.stdin.close()
                            except (BrokenPipeError, OSError):
                                reason = "WORKER_EXIT"; break
                        if not readable:
                            if proc.poll() is not None:
                                reason = "WORKER_EXIT"
                            continue
                        try:
                            chunk = os.read(out_fd, IPC_READ_SIZE)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            reason = "IPC_ERROR" if incoming else "WORKER_EXIT"
                            break
                        incoming.extend(chunk)
                        consume_buffer()
    except BaseException as exc:
        incoming_error = exc
        reason = "CAPTURE_SINK_ERROR" if sink_failed else "IPC_ERROR"
    finally:
        confirmed, exit_code = _cleanup(proc, keep_stdout=True)
        evidence["cleanup_confirmed"], evidence["worker_exit_code"] = confirmed, exit_code
        # First stop the worker, then consume only bytes already available in
        # IPC. No waits for future data occur after cancellation or deadline.
        try:
            if incoming_error is None:
                consume_buffer(draining=True)
                if proc is not None and proc.stdout is not None and not proc.stdout.closed:
                    drain_fd = proc.stdout.fileno()
                    os.set_blocking(drain_fd, False)
                    drained = 0
                    while drained <= MAX_DRAIN_IPC:
                        try:
                            chunk = os.read(drain_fd, min(IPC_READ_SIZE, MAX_DRAIN_IPC + 1 - drained))
                        except BlockingIOError:
                            break
                        if not chunk:
                            break
                        drained += len(chunk); incoming.extend(chunk)
                        consume_buffer(draining=True)
                    require(drained <= MAX_DRAIN_IPC, "IPC_DRAIN_SIZE")
                if incoming:
                    evidence["worker_error"] = "IPC_TRUNCATED"
                    if reason != "DEADLINE":
                        reason = "IPC_ERROR"
        except BaseException as exc:
            if incoming_error is None:
                incoming_error = exc
                reason = "IPC_ERROR"
        finally:
            if proc is not None and proc.stdout is not None:
                try:
                    proc.stdout.close()
                except (OSError, ValueError):
                    pass
        if incoming_error is None:
            try:
                commit_fragments(final=True)
            except BaseException as exc:
                incoming_error = exc; reason = "CAPTURE_SINK_ERROR"
        tick()
    parsed = parse_http_prefix(bytes(raw), eof=eof)
    if not evidence["cleanup_confirmed"]:
        reason = "CLEANUP_UNCONFIRMED"
    elif now >= deadline_ns and incoming_error is None:
        reason = "DEADLINE"
    elif incoming_error is None and reason not in ("SPAWN_FAILED", "IPC_ERROR"):
        if observed > MAX_RAW:
            reason = "RAW_SIZE"
        elif parsed["error"] is not None:
            reason = "PROTOCOL_ERROR"
        elif evidence["worker_error"] is not None:
            reason = "WORKER_ERROR"
        elif parsed["complete"]:
            reason = "RESPONSE_COMPLETE"
    evidence.update(finished_ns=now, cancellation_reason=reason or "WORKER_EXIT", parser_error=parsed["error"],
                    body_framing=parsed["framing"], declared_content_length=parsed["declared_content_length"])
    capture = {"schema": "efs-https-wire-capture/1", "raw_base64": base64.b64encode(raw).decode("ascii"),
               "retained_bytes": len(raw), "observed_bytes": observed, "truncated": observed > len(raw),
               "sha256": hashlib.sha256(raw).hexdigest(), "eof": eof}
    record = {"wire_capture": capture, "transport_evidence": evidence}
    record["exchange"] = reconstruct_exchange(record)
    if not evidence["cleanup_confirmed"]:
        raise CleanupUnconfirmed(record) from incoming_error
    if incoming_error is not None:
        try:
            incoming_error.transport_record = record
        except Exception:
            pass
        raise incoming_error
    return record


class AuthoredWorkerFactory:
    """Explicit fake worker using local pipes/thread; never a network factory."""
    def __init__(self, raw_chunks, *, eof=True, error=None, exit_code=0, stall=False, on_spawn=None):
        require(type(raw_chunks) is list and all(type(x) is bytes for x in raw_chunks), "AUTHORED_CHUNKS")
        require(sum(map(len, raw_chunks)) <= 2 * MAX_RAW and type(eof) is bool and type(stall) is bool, "AUTHORED_BOUNDS")
        self.raw_chunks = list(raw_chunks); self.eof = eof; self.error = error
        self.exit_code = exit_code; self.stall = stall; self.on_spawn = on_spawn
        self.request_capture = None; self.process = None

    def __call__(self, argv, **kwargs):
        require(kwargs.get("env") == {} and kwargs.get("close_fds") is True
                and kwargs.get("start_new_session") is True, "WORKER_SPAWN_BOUNDARY")
        self.process = _AuthoredProcess(self)
        if self.on_spawn:
            self.on_spawn()
        self.process.start()
        return self.process


class _AuthoredProcess:
    def __init__(self, factory):
        self.factory = factory
        self.input_read, input_write = os.pipe(); output_read, self.output_write = os.pipe()
        os.set_blocking(self.output_write, False)
        self.stdin = os.fdopen(input_write, "wb", buffering=0)
        self.stdout = os.fdopen(output_read, "rb", buffering=0)
        self.stopping = threading.Event(); self.finished = threading.Event()
        self.returncode = None; self.thread = threading.Thread(target=self._run, daemon=True)
    def start(self):
        self.thread.start()
    def _emit(self, value):
        raw = memoryview(_frame(value))
        while raw:
            if self.stopping.is_set():
                raise BrokenPipeError()
            try:
                count = os.write(self.output_write, raw)
            except BlockingIOError:
                self.stopping.wait(0.005)
                continue
            raw = raw[count:]
    def _run(self):
        try:
            data = bytearray()
            while not self.stopping.is_set():
                part = os.read(self.input_read, 65536)
                if not part:
                    break
                data.extend(part)
                require(len(data) <= MAX_CONFIG + 4, "AUTHORED_INPUT_SIZE")
            if self.stopping.is_set() or not data:
                return
            require(len(data) >= 4 and struct.unpack("!I", data[:4])[0] == len(data) - 4, "AUTHORED_INPUT_FRAME")
            value = _strict(bytes(data[4:]))
            body = base64.b64decode(value["body_base64"], validate=True)
            self.factory.request_capture = {"body_base64": value["body_base64"], "body_sha256": value["body_sha256"],
                "credential_received": type(value.get("credential")) is str, "credential_retained": False,
                "client_request_id": value.get("client_request_id")}
            del value
            for stage in STAGES:
                self._emit({"type": "stage", "name": stage})
                if stage == "SEND":
                    self._emit({"type": "sent", "bytes": len(body)})
            for source in self.factory.raw_chunks:
                for at in range(0, len(source), 16384):
                    self._emit({"type": "data", "base64": base64.b64encode(source[at:at + 16384]).decode("ascii")})
            if self.factory.error:
                self._emit({"type": "error", "code": self.factory.error})
            if self.factory.eof and not self.factory.stall:
                self._emit({"type": "eof"})
            if self.factory.stall:
                self.stopping.wait()
        except (OSError, ValueError):
            pass
        finally:
            for fd in (self.input_read, self.output_write):
                try:
                    os.close(fd)
                except OSError:
                    pass
            self.returncode = -9 if self.stopping.is_set() else self.factory.exit_code
            self.finished.set()
    def poll(self):
        return self.returncode if self.finished.is_set() else None
    def kill(self):
        self.stopping.set()
    def wait(self, timeout=None):
        if not self.finished.wait(timeout):
            raise subprocess.TimeoutExpired("AUTHORED_PIPE_WORKER", timeout)
        self.thread.join(timeout=0)
        return self.returncode
