"""Read-only, snapshot-allowlisted evidence retrieval. IDs never become paths."""
from evidence_first_soc.ingest.adapters import normalize
from .models import BrokerResponse


class EvidenceBroker:
    def __init__(self, graph, case, envelope, store, *, permitted=True, raw_permitted=False, raw_only=()):
        if graph.snapshot != case.created_from_snapshot or envelope.snapshot_binding != graph.snapshot or envelope.case_id != case.case_id:
            raise ValueError('broker snapshot mismatch')
        if envelope.core_event_ids != case.member_event_ids or envelope.case_revision != case.case_revision:
            raise ValueError('broker core membership/revision mismatch')
        self.graph, self.case, self.envelope, self.store = graph, case, envelope, store
        self.permitted, self.raw_permitted = permitted, raw_permitted
        self.events = {e.event_id: e for e in graph.events}
        self.entities = {n.node_id: n for n in graph.nodes}
        self.edges = {e.edge_id: e for e in graph.edges}
        self.raw = {e.raw_reference.raw_record_id: e.raw_reference for e in graph.events}
        # Raw-only records require explicit references supplied by the snapshot owner.
        # They cannot extend an existing graph snapshot, whose raw hash binds normalized inputs.
        if raw_only:
            raise ValueError('raw-only references require a separate raw snapshot; cannot extend graph snapshot')
        self.raw_events = {e.raw_reference.raw_record_id: e.event_id for e in graph.events}

    def retrieve(self, kind, reference, *, snapshot_id=None, level=4):
        sid = self.graph.snapshot.snapshot_id
        def result(state, material=(), reason=''):
            return BrokerResponse(state=state, reference=str(reference), snapshot_id=sid, material=tuple(material), reason=reason)
        if not self.permitted or kind not in ('event_id', 'raw_record_id', 'entity_id', 'edge_id', 'provenance') or level not in (3, 4, 5):
            return result('NOT_PERMITTED')
        if snapshot_id is not None and snapshot_id != sid:
            return result('NOT_IN_SNAPSHOT')
        if level == 5 and not self.raw_permitted:
            return result('NOT_PERMITTED', reason='full raw disclosure requires explicit broker capability')
        if kind == 'provenance':
            if not isinstance(reference, dict):
                return result('NOT_PERMITTED', reason='complete provenance object required')
            rid = reference.get('raw_record_id')
            if rid not in self.raw:
                return result('NOT_IN_SNAPSHOT')
            if reference != self.raw[rid].model_dump(mode='json'):
                return result('NOT_PERMITTED', reason='provenance mismatch')
            reference, kind = rid, 'raw_record_id'
        if not isinstance(reference, str):
            return result('NOT_PERMITTED')
        if kind == 'event_id':
            ids = [reference] if reference in self.events else []
            obj = None
        elif kind == 'raw_record_id':
            ids = [self.raw_events[reference]] if reference in self.raw_events else []
            obj = None
        else:
            obj = (self.entities if kind == 'entity_id' else self.edges).get(reference)
            ids = list(obj.evidence if kind == 'entity_id' else obj.supporting_event_ids) if obj else []
        if not ids:
            return result('NOT_FOUND', reason='absent from bound snapshot; absence is not benign evidence')
        material = []
        try:
            for eid in ids:
                e = self.events[eid]
                ref = self.store.reference(e.raw_reference.raw_record_id)
                raw = self.store.read_raw(ref.raw_record_id)
                if ref != e.raw_reference:
                    return result('SOURCE_UNAVAILABLE', reason='provenance mismatch')
                if normalize(ref, raw) != e:
                    # Verified raw remains inspectable even if normalized replay is unavailable.
                    if level == 5:
                        material.append(dict(event_id=eid, raw_record_id=ref.raw_record_id, raw_utf8=raw.decode('utf-8'),
                            epistemic_status='UNTRUSTED_RAW', provenance=ref.model_dump(mode='json')))
                        return result('AVAILABLE_RAW_ONLY', material, 'normalized replay mismatch')
                    return result('SOURCE_UNAVAILABLE', reason='normalized replay mismatch')
                if level == 5:
                    row = dict(event_id=eid, raw_record_id=ref.raw_record_id, raw_utf8=raw.decode('utf-8'), epistemic_status='UNTRUSTED_RAW', provenance=ref.model_dump(mode='json'))
                elif level == 4:
                    row = e.model_dump(mode='json')
                else:
                    row = e.model_dump(mode='json', include={'event_id', 'event_type', 'facts', 'entities', 'raw_reference', 'provenance'})
                row['membership'] = 'CORE_CASE_MEMBERSHIP' if eid in self.case.member_event_ids else 'CONTEXTUAL_EVIDENCE'
                row['next_reference'] = dict(kind='raw_record_id', reference=ref.raw_record_id, level=5) if level == 4 else dict(kind='event_id', reference=eid, level=4) if level == 3 else None
                material.append(row)
        except (OSError, ValueError, KeyError, UnicodeError) as exc:
            return result('SOURCE_UNAVAILABLE', reason=type(exc).__name__)
        if obj:
            material.insert(0, obj.model_dump(mode='json'))
            if kind == 'entity_id' and obj.strength != 'EXACT':
                return result('IDENTITY_AMBIGUOUS', material, 'identity uncertainty retained; evidence still inspectable')
        return result('AVAILABLE' if set(ids) <= set(self.case.member_event_ids) else 'AVAILABLE_CONTEXT_ONLY', material)
