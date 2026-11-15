"""Run the HTTPS supervisor against authored local pipe workers only."""
from copy import deepcopy
import time
from . import wire


class AuthoredHTTPSReplay:
    def __init__(self, factories, *, clock=time.monotonic_ns):
        from .https_transport import AuthoredWorkerFactory
        wire.require(type(factories) is list and len(factories) <= 48 and
                     all(type(f) is AuthoredWorkerFactory for f in factories), 'AUTHORED_WORKERS_ONLY')
        self.factories = list(factories)
        self.clock = clock
        self.requests = []

    def exchange(self, prepared, remaining_ns, *, deadline_ns, capture_sink):
        from .https_transport import exchange_with_worker
        wire.require(type(remaining_ns) is int and remaining_ns > 0 and
                     type(deadline_ns) is int and self.clock() < deadline_ns, 'AUTHORED_EXCHANGE_DEADLINE')
        wire.require(bool(self.factories), 'AUTHORED_WORKERS_EXHAUSTED')
        factory = self.factories.pop(0)
        self.requests.append({'request':deepcopy(prepared), 'deadline_ns':deadline_ns})
        return exchange_with_worker(prepared, deadline_ns, 'INERT_OFFLINE_FIXTURE_CREDENTIAL',
                                    factory, clock=self.clock, capture_sink=capture_sink)


def encoded_http(body, *, status=200, chunked=False):
    wire.require(type(body) is bytes, 'AUTHORED_HTTP_BODY')
    start = b'HTTP/1.1 ' + str(status).encode('ascii') + b' Authored\r\n'
    headers = b'Content-Type: application/json\r\nX-Request-ID: authored-offline\r\nConnection: close\r\n'
    if chunked:
        payload = b''.join(format(len(part),'x').encode('ascii')+b'\r\n'+part+b'\r\n'
                           for part in (body[i:i+137] for i in range(0,len(body),137)))
        return start+headers+b'Transfer-Encoding: chunked\r\n\r\n'+payload+b'0\r\n\r\n'
    return start+headers+b'Content-Length: '+str(len(body)).encode('ascii')+b'\r\n\r\n'+body


def smoke_transport(*, clock=time.monotonic_ns):
    from .fixtures import smoke
    from .https_transport import AuthoredWorkerFactory
    cells, exchanges = smoke()
    factories = []
    for index, exchange in enumerate(exchanges):
        raw = encoded_http(exchange['body'], chunked=index%2==1)
        pieces = [raw[i:i+503] for i in range(0,len(raw),503)]
        factories.append(AuthoredWorkerFactory(pieces))
    return cells, AuthoredHTTPSReplay(factories, clock=clock)
