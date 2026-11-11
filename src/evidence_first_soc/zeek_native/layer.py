from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
from pathlib import Path
from typing import Any, Literal
from pydantic import Field
from evidence_first_soc.ir import Typed, Fact
from .contract import (VERSION, TYPES, FIELDS, TIME_MEANINGS, ENDPOINT_FIELDS,
                       CONNECTION_FAMILIES)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def identity(kind, *parts):
    return kind + '_' + digest(canonical(parts).encode())


class Scope(Typed):
    sensor: str = Field(min_length=1)
    capture: str = Field(min_length=1)


class SourceReference(Typed):
    reference_id: str
    kind: Literal['ZEEK_CONNECTION', 'ZEEK_FILE', 'ZEEK_CERTIFICATE']
    scope: Scope
    source_identifier: str


class Locator(Typed):
    source_record_id: str
    scope: Scope
    family: str
    source_file: str
    file_sha256: str
    byte_offset: int = Field(ge=0)
    byte_length: int = Field(gt=0)
    line: int = Field(ge=1)
    sha256: str


class Endpoint(Typed):
    role: Literal['originator', 'responder']
    address: str
    ip_version: Literal[4, 6]
    entity_id: str
    port: int | None = None
    source_field: str
    # This is an IP address, never a machine/owner/attacker identity.
    entity_type: Literal['IP_ADDRESS'] = 'IP_ADDRESS'


class Observation(Typed):
    version: Literal['zeek-native-evidence/1.0.0'] = VERSION
    source_record_id: str
    observation_type: Literal['connection_summary', 'dns_transaction', 'tls_handshake_observation',
        'http_transaction', 'file_analysis_observation', 'quic_protocol_observation',
        'partial_source_observation', 'unsupported_source_record']
    disposition: Literal['ACCEPTED', 'PARTIAL', 'UNSUPPORTED']
    raw: Locator
    facts: dict[str, Fact]
    original_fields: dict[str, Any]
    unmapped_fields: dict[str, Any]
    endpoints: tuple[Endpoint, ...]
    timestamp_numeric: str | None
    timestamp_meaning: str
    diagnostics: tuple[str, ...]
    observation_status: Literal['OBSERVED'] = 'OBSERVED'
    epistemic_limit: str = 'sensor-reported; not independently verified, authorized, benign, or causal'


def strict_object(raw):
    def pairs(items):
        obj = {}
        for k, v in items:
            if k in obj:
                raise ValueError('duplicate JSON field')
            obj[k] = v
        return obj
    def bad(_):
        raise ValueError('nonfinite JSON number')
    obj = json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)
    if not isinstance(obj, dict):
        raise ValueError('record must be a JSON object')
    return obj


def normalize(raw: bytes, *, scope: Scope, family: str, source_file: str,
              file_sha256: str, offset: int, line: int) -> Observation:
    obj = strict_object(raw)
    rid = identity('source_record', scope.model_dump(), family, source_file, file_sha256,
                   offset, len(raw), line, digest(raw))
    locator = Locator(source_record_id=rid, scope=scope, family=family, source_file=source_file,
        file_sha256=file_sha256, byte_offset=offset, byte_length=len(raw), line=line, sha256=digest(raw))
    fields = FIELDS.get(family, frozenset())
    facts = {k: Fact(value=v, source_path=k) for k,v in obj.items() if k in fields and v is not None}
    opaque = {k:v for k,v in obj.items() if k not in fields}
    diagnostics, endpoints = [], []
    if family in CONNECTION_FAMILIES and (not isinstance(obj.get('uid'), str) or not obj.get('uid')):
        diagnostics.append('SOURCE_CONNECTION_LINK_UNAVAILABLE')
    for role, prefix in [('originator','orig'), ('responder','resp')]:
        field = f'id.{prefix}_h'
        if field not in fields or obj.get(field) is None:
            continue
        try:
            if not isinstance(obj[field], str):
                raise ValueError('invalid address type')
            ip = ipaddress.ip_address(obj[field])
            port = obj.get(f'id.{prefix}_p')
            if port is not None and (type(port) is not int or not 0 <= port <= 65535):
                diagnostics.append('INVALID_PORT:' + prefix)
                port = None
            endpoints.append(Endpoint(role=role, address=obj[field], ip_version=ip.version,
                entity_id=identity('ip_address', scope.model_dump(), str(ip)), port=port, source_field=field))
        except ValueError:
            diagnostics.append('INVALID_IP:' + prefix)
    # parse_float/parse_int retain the exact source numeric spelling, including exponent.
    numeric = json.loads(raw, parse_float=str, parse_int=str).get('ts') if type(obj.get('ts')) in (int,float) else None
    if numeric is None:
        diagnostics.append('TIMESTAMP_UNAVAILABLE')
    if family in TYPES:
        required = {'ts', 'fuid'} if family == 'files' else {'ts','uid', *ENDPOINT_FIELDS}
        diagnostics.extend('MISSING_FIELD:' + k for k in sorted(required) if obj.get(k) is None)
    if opaque:
        diagnostics.append('UNMAPPED_FIELDS_RETAINED')
    disposition = ('ACCEPTED' if not diagnostics else 'PARTIAL') if family in TYPES else ('PARTIAL' if family in FIELDS else 'UNSUPPORTED')
    return Observation(source_record_id=rid, observation_type=TYPES.get(family,
        'partial_source_observation' if family in FIELDS else 'unsupported_source_record'),
        disposition=disposition, raw=locator, facts=facts, original_fields=obj, unmapped_fields=opaque,
        endpoints=tuple(endpoints), timestamp_numeric=numeric,
        timestamp_meaning=TIME_MEANINGS.get(family, 'unmapped source timestamp; no event-time interpretation'),
        diagnostics=tuple(diagnostics))


def read_records(path: Path, scope: Scope, *, source_file=None):
    path = Path(path)
    # A streamed whole-file binding, followed by streamed records (bounded memory).
    with path.open('rb') as stream:
        file_hash = hashlib.file_digest(stream, 'sha256').hexdigest()
    with path.open('rb') as stream:
        offset = 0
        for line, raw in enumerate(stream, 1):
            yield normalize(raw, scope=scope, family=path.stem, source_file=source_file or path.name,
                            file_sha256=file_hash, offset=offset, line=line)
            offset += len(raw)


def trace_raw(observation: Observation, root: Path) -> bytes:
    loc = observation.raw
    root = Path(root).resolve()
    path = (root / loc.source_file).resolve()
    if not path.is_relative_to(root):
        raise ValueError('source locator escapes root')
    with path.open('rb') as f:
        if hashlib.file_digest(f, 'sha256').hexdigest() != loc.file_sha256:
            raise ValueError('source file content changed')
        f.seek(loc.byte_offset)
        raw = f.read(loc.byte_length)
    if digest(raw) != loc.sha256:
        raise ValueError('raw record content changed')
    rebound = normalize(raw, scope=loc.scope, family=loc.family, source_file=loc.source_file,
                        file_sha256=loc.file_sha256, offset=loc.byte_offset, line=loc.line)
    if rebound != observation:
        raise ValueError('observation/source binding mismatch')
    return raw


class SourceIndex:
    """SQLite postings. UID conflicts mark a reference ambiguous, never collapse records.

    Publication requires finish(). Ingestion invalidates the finalized snapshot. Pages
    are keyset pages bound to its canonical digest. Queries never generate record pairs.
    """
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript('''
        PRAGMA foreign_keys=ON;
        CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, family TEXT, body TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS refs(id TEXT PRIMARY KEY, kind TEXT, scope TEXT, value TEXT);
        CREATE TABLE IF NOT EXISTS links(record_id TEXT REFERENCES records(id), ref_id TEXT REFERENCES refs(id),
            relation TEXT, field TEXT, position INTEGER, defines INTEGER,
            PRIMARY KEY(record_id,ref_id,relation,field,position));
        CREATE INDEX IF NOT EXISTS postings ON links(ref_id,record_id);
        CREATE TABLE IF NOT EXISTS endpoints(ref_id TEXT REFERENCES refs(id), record_id TEXT REFERENCES records(id),
            field TEXT, value TEXT, PRIMARY KEY(ref_id,record_id,field));
        ''')
        row = self.db.execute("SELECT value FROM metadata WHERE key='version'").fetchone()
        if row and row[0] != VERSION:
            raise ValueError('index version mismatch')
        self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('version',?)", (VERSION,))
        self.db.commit()

    def close(self):
        self.db.close()

    def add(self, observations):
        with self.db:
            self.db.execute("DELETE FROM metadata WHERE key='snapshot'")
            for o in observations:
                body = o.model_dump_json()
                old = self.db.execute('SELECT body FROM records WHERE id=?', (o.source_record_id,)).fetchone()
                if old:
                    if old[0] != body:
                        raise ValueError('record identity conflict')
                    continue
                self.db.execute('INSERT INTO records VALUES (?,?,?)', (o.source_record_id,o.raw.family,body))
                obj, family = o.original_fields, o.raw.family
                def link(kind, value, field, relation, defines=False, position=-1):
                    if not isinstance(value, str) or not value:
                        return None
                    scope = canonical(o.raw.scope.model_dump())
                    ref = identity(kind.lower(), o.raw.scope.model_dump(), value)
                    self.db.execute('INSERT OR IGNORE INTO refs VALUES (?,?,?,?)', (ref,kind,scope,value))
                    self.db.execute('INSERT INTO links VALUES (?,?,?,?,?,?)',
                        (o.source_record_id,ref,relation,field,position,int(defines)))
                    return ref
                if family in CONNECTION_FAMILIES:
                    ref = link('ZEEK_CONNECTION',obj.get('uid'),'uid','REPORTED_ON_ZEEK_CONNECTION',family=='conn')
                    if ref:
                        for field in ENDPOINT_FIELDS + ('proto',):
                            val = obj.get(field)
                            if val is not None:
                                if field.endswith('_h'):
                                    try: val = str(ipaddress.ip_address(val))
                                    except ValueError: pass
                                self.db.execute('INSERT INTO endpoints VALUES (?,?,?,?)',
                                    (ref,o.source_record_id,field,canonical(val)))
                if family == 'files':
                    link('ZEEK_FILE',obj.get('fuid'),'fuid','ANALYZES_ZEEK_FILE',True)
                    link('ZEEK_FILE',obj.get('parent_fuid'),'parent_fuid','EXTRACTED_FROM_ZEEK_FILE')
                if family == 'x509':
                    link('ZEEK_CERTIFICATE',obj.get('fingerprint'),'fingerprint','REPORTS_ZEEK_CERTIFICATE',True)
                for fam, fields, kind, relation in [
                    ('http',('orig_fuids','resp_fuids'),'ZEEK_FILE','HTTP_REFERENCES_ZEEK_FILE'),
                    ('ssl',('cert_chain_fps','client_cert_chain_fps'),'ZEEK_CERTIFICATE','TLS_REFERENCES_ZEEK_CERTIFICATE')]:
                    if family == fam:
                        for field in fields:
                            values = obj.get(field)
                            if isinstance(values,list):
                                for pos,value in enumerate(values):
                                    link(kind,value,field,relation,position=pos)

    def canonical_digest(self):
        h = hashlib.sha256(VERSION.encode())
        for table, order in [('records','id'),('refs','id'),('links','record_id,ref_id,relation,field,position'),
                             ('endpoints','ref_id,record_id,field')]:
            h.update(table.encode())
            for row in self.db.execute(f'SELECT * FROM {table} ORDER BY {order}'):
                h.update(canonical(row).encode() + b'\n')
        return h.hexdigest()

    def finish(self):
        if self.db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('dangling relationship')
        snapshot = self.canonical_digest()
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO metadata VALUES ('snapshot',?)", (snapshot,))
        return snapshot

    def get(self, record_id):
        row = self.db.execute('SELECT body FROM records WHERE id=?',(record_id,)).fetchone()
        if not row:
            raise KeyError('source record unavailable')
        return Observation.model_validate_json(row[0])

    def reference(self, ref_id) -> SourceReference:
        row = self.db.execute('SELECT kind,scope,value FROM refs WHERE id=?', (ref_id,)).fetchone()
        if not row:
            raise KeyError('source reference unavailable')
        return SourceReference(reference_id=ref_id, kind=row[0],
                               scope=Scope.model_validate_json(row[1]), source_identifier=row[2])

    def reference_status(self, ref_id):
        ref = self.db.execute('SELECT kind FROM refs WHERE id=?',(ref_id,)).fetchone()
        if not ref:
            raise KeyError('source reference unavailable')
        conflicts = [x[0] for x in self.db.execute('''SELECT field FROM endpoints WHERE ref_id=?
            GROUP BY field HAVING count(DISTINCT value)>1 ORDER BY field''', (ref_id,))]
        defined = self.db.execute('SELECT 1 FROM links WHERE ref_id=? AND defines=1 LIMIT 1',(ref_id,)).fetchone()
        return dict(kind=ref[0], status='CONFLICTING' if conflicts else 'RESOLVED' if defined else 'UNRESOLVED',
                    conflicting_fields=conflicts)

    def page(self, ref_id, *, limit=100, cursor=None):
        if not 1 <= limit <= 1000:
            raise ValueError('page size outside 1..1000')
        row = self.db.execute("SELECT value FROM metadata WHERE key='snapshot'").fetchone()
        if not row:
            raise ValueError('finalize source index before retrieval')
        snapshot = row[0]
        after = ''
        if cursor:
            if cursor['snapshot'] != snapshot or cursor['reference'] != ref_id:
                raise ValueError('stale or mismatched cursor')
            after = cursor['after']
        status = self.reference_status(ref_id)
        ids = [x[0] for x in self.db.execute('SELECT DISTINCT record_id FROM links WHERE ref_id=? AND record_id>? ORDER BY record_id LIMIT ?',
            (ref_id,after,limit+1))]
        more = len(ids)>limit
        ids = ids[:limit]
        return dict(reference_id=ref_id, **status, records=[self.get(i) for i in ids],
            cursor=dict(snapshot=snapshot,reference=ref_id,after=ids[-1]) if more else None)

    def connection(self, scope, uid, **kwargs):
        return self.page(identity('zeek_connection',scope.model_dump(),uid), **kwargs)


def validate_claim(index: SourceIndex, *, record_id, predicate, source_type,
                   field=None, value=None, entity_id=None):
    """Closed semantic allowlist. Support means the sensor reported this bound value.

    Existence of a record or reference alone is insufficient. No arbitrary proposition
    (transfer completed, file created, authorized, benign) is accepted.
    """
    try: o = index.get(record_id)
    except KeyError: return False
    if o.observation_type != source_type:
        return False
    if predicate == 'SENSOR_REPORTED_FIELD':
        fact = o.facts.get(field)
        return entity_id == record_id and fact is not None and canonical(fact.value) == canonical(value)
    if predicate == 'SENSOR_REPORTED_ENDPOINT':
        return any(e.entity_id == entity_id and e.source_field == field and e.address == value for e in o.endpoints)
    if predicate == 'SENSOR_REPORTED_REFERENCE':
        row = index.db.execute('SELECT 1 FROM links WHERE record_id=? AND ref_id=? AND field=?',
            (record_id,entity_id,field)).fetchone()
        ref = index.db.execute('SELECT value FROM refs WHERE id=?',(entity_id,)).fetchone()
        return bool(row and ref and ref[0] == value)
    return False
