"""No arbitrary path or database access. Raw fields require an explicit allowlist."""
import json
from .packet import digest


def request(p, q, store, *, permitted_raw_fields=(), supplied=()):
    def result(state, material=()):
        return dict(evidence_query_id=q.evidence_query_id, state=state, material=material)
    if (q.case_id,q.snapshot_id)!=(p.case_id,p.snapshot_id): return result('NOT_PERMITTED')
    if not any((q.requested_event_ids,q.requested_entity_ids,q.requested_raw_fields,q.requested_relation_types)):
        return result('AMBIGUOUS_REQUEST')
    events={e['event_id']:e for e in p.observed_events}
    if set(q.requested_event_ids)-events.keys(): return result('NOT_AVAILABLE')
    entities={e['key'] for row in p.observed_events for e in row['entities']}
    if set(q.requested_entity_ids)-entities: return result('NOT_AVAILABLE')
    relations={e.relation_type for e in p.hard_relations+p.soft_relations}
    if set(q.requested_relation_types)-relations: return result('NOT_AVAILABLE')
    if not q.requested_raw_fields: return result('ALREADY_SUPPLIED')
    if not q.requested_event_ids or q.requested_entity_ids or q.requested_relation_types:
        return result('AMBIGUOUS_REQUEST')
    if set(q.requested_raw_fields)-set(permitted_raw_fields): return result('NOT_PERMITTED')
    material=[]
    for eid in q.requested_event_ids:
        for field in q.requested_raw_fields:
            key=(eid,field)
            if key in supplied: continue
            entry=next((x for x in p.disclosure_catalog if x['event_id']==eid and x['field']==field),None)
            if entry is None: return result('NOT_AVAILABLE')
            ref=p.source_reference_map[eid]
            if store.reference(ref['raw_record_id']).model_dump(mode='json')!=ref:
                raise ValueError('raw lineage mismatch')
            raw=json.loads(store.read_raw(ref['raw_record_id']))
            value=raw
            for part in field.lstrip('/').split('/'):
                value=value[part.replace('~1','/').replace('~0','~')]
            material.append(dict(event_id=eid, source_field=field, value=value, epistemic_status='UNTRUSTED_RAW',
                provenance=ref, disclosure_reason=q.reason, expected_hypothesis_effect=q.expected_hypothesis_effect))
    if len(json.dumps(material).encode())>32768: return result('NOT_PERMITTED')
    return result('AVAILABLE' if material else 'ALREADY_SUPPLIED', material)


def raw_view(p, store, permitted_raw_fields):
    from .contracts import EvidenceQuery
    fields=tuple(sorted(set(permitted_raw_fields)))
    disclosures=[]
    for row in p.observed_events:
        available=tuple(x['field'] for x in p.disclosure_catalog if x['event_id']==row['event_id'] and x['field'] in fields)
        if available:
            q=EvidenceQuery(evidence_query_id='raw-arm-'+row['event_id'],case_id=p.case_id,snapshot_id=p.snapshot_id,
                requested_event_ids=(row['event_id'],),requested_raw_fields=available,
                reason='Frozen bounded raw comparison',expected_hypothesis_effect='Same task facts in source field representation')
            disclosures.extend(request(p,q,store,permitted_raw_fields=fields)['material'])
    # Retain complete task context; replace normalized fact values with source disclosures.
    view=p.model_dump(mode='json')
    required={(x['event_id'],x['field']) for x in p.disclosure_catalog}
    if {(x['event_id'],x['source_field']) for x in disclosures}!=required:
        raise ValueError('raw arm would silently omit task facts')
    for row in view['observed_events']: row.pop('facts')
    return dict(representation='BOUNDED_RAW',case_context=view,raw_disclosures=disclosures,source_packet_sha256=digest(p))
