"""Content-bound cursors and append-only cross-snapshot case lineage.

One-to-one overlap continues a case ID. Merges/splits get new IDs and explicit
predecessors; no identity or grouping rule is inferred from a lineage link.
"""
import base64
import json
from datetime import datetime
from evidence_first_soc.provenance import digest, stable_id
from evidence_first_soc.model_eval.packet import canonical
from evidence_first_soc.temporal_graph.cases import make_case, catalog
from evidence_first_soc.temporal_graph.hypotheses import derive
from evidence_first_soc.claim_validation.pipeline import investigate

VERSION = 'history/6.1.0'


def page(items, *, binding, cursor=None, limit=20):
    if not 1 <= limit <= 1000:
        raise ValueError('page limit must be 1..1000')
    items = list(items)
    fingerprint = digest(canonical(dict(binding=binding, items=items)))
    start = 0
    if cursor:
        try:
            obj = json.loads(base64.urlsafe_b64decode(cursor.encode()))
            if obj['binding'] != fingerprint or type(obj['offset']) is not int or not 0 <= obj['offset'] <= len(items):
                raise ValueError('cursor binding mismatch')
            start = obj['offset']
        except Exception as exc:
            raise ValueError('invalid or stale cursor') from exc
    end = min(start+limit, len(items))
    token = base64.urlsafe_b64encode(canonical(dict(binding=fingerprint, offset=end))).decode() if end < len(items) else None
    return dict(items=items[start:end], next_cursor=token, total=len(items), binding=fingerprint)


class Archive:
    def __init__(self, store):
        self.store = store
        self.root = store.root / 'history'
        self.root.mkdir(parents=True, exist_ok=True)

    def snapshots(self):
        result = []
        for path in sorted(self.root.glob('*.json')):
            body = json.loads(path.read_bytes())
            if path.stem != stable_id('history', canonical(body).decode()):
                raise ValueError('historical artifact content mismatch')
            result.append(body)
        result.sort(key=lambda x: x['sequence'])
        previous = None
        for i, body in enumerate(result, 1):
            if body['sequence'] != i or body['previous'] != previous:
                raise ValueError('historical chain fork or gap')
            previous = stable_id('history', canonical(body).decode())
        return result

    def capture(self, graph, cases, *, event_index, timestamp, budget=None, graph_context=None):
        if type(event_index) is not int or event_index<len(graph.events):
            raise ValueError('event index must cover the snapshot')
        cases=tuple(cases)
        members=[i for c in cases for i in c.member_event_ids]
        if len(members)!=len(set(members)) or set(members)!={e.event_id for e in graph.events}:
            raise ValueError('capture cases must partition the complete snapshot')
        instant=datetime.fromisoformat(timestamp)
        if instant.tzinfo is None: raise ValueError('timestamp requires timezone')
        timestamp=instant.isoformat()
        prior = self.snapshots()
        if prior and (event_index <= prior[-1]['event_index'] or instant < datetime.fromisoformat(prior[-1]['timestamp'])):
            raise ValueError('history must advance monotonically')
        previous = prior[-1]['cases'] if prior else []
        historical_ids={c['case']['case_id'] for s in prior for c in s['cases']}
        lookup = catalog(graph)
        overlaps = {c.case_id: [p for p in previous if set(p['case']['member_event_ids']) & set(c.member_event_ids)] for c in cases}
        usage = {}
        for ps in overlaps.values():
            for p in ps: usage[p['case']['case_id']] = usage.get(p['case']['case_id'],0)+1
        from evidence_first_soc.temporal_graph.context import GraphContext
        owner = graph_context or GraphContext(graph, self.store)
        owner.assert_graph(graph)
        graph = owner.graph
        context_index = owner.context_index()
        rows = []
        for c in sorted(cases, key=lambda c:c.case_id):
            parents = overlaps[c.case_id]
            if len(parents)==1 and usage[parents[0]['case']['case_id']]==1:
                old = parents[0]['case']
                c = make_case(graph,c.member_event_ids,c.excluded_edge_ids,old['case_id'],old['case_revision']+1,_catalog=lookup)
            elif c.case_id in historical_ids:
                c=make_case(graph,c.member_event_ids,c.excluded_edge_ids,stable_id('case3',c.case_id,'lineage',str(len(prior)+1)),1,_catalog=lookup,override=c.grouping_override_reason)
            hs = derive(graph,c)
            env, suggestions, claims, valid = investigate(graph,c,hs,self.store,budget=budget,graph_context=owner,context_index=context_index)
            rows.append(dict(case=c.model_dump(mode='json'), envelope=env.model_dump(mode='json'),
                hypotheses=[h.model_dump(mode='json') for h in hs], claims=claims.model_dump(mode='json'),
                next_evidence=[s.model_dump(mode='json') for s in suggestions], validation=valid,
                predecessors=[p['case']['case_id'] for p in parents],
                transition='MERGE' if len(parents)>1 else 'SPLIT' if parents and usage[parents[0]['case']['case_id']]>1 else 'REVISION' if parents else 'CREATED'))
        graph_path = self.root / (graph.snapshot.snapshot_id+'.graph')
        self.store.immutable_write(graph_path, canonical(graph))
        body = dict(sequence=len(prior)+1, previous=stable_id('history',canonical(prior[-1]).decode()) if prior else None,
            event_index=event_index, timestamp=timestamp, snapshot_id=graph.snapshot.snapshot_id, policy_version=VERSION, cases=rows)
        self.store.immutable_write(self.root/(stable_id('history',canonical(body).decode())+'.json'),canonical(body))
        return body

    def history(self, case_id):
        return [dict(sequence=s['sequence'],event_index=s['event_index'],timestamp=s['timestamp'],snapshot_id=s['snapshot_id'],**c)
            for s in self.snapshots() for c in s['cases'] if c['case']['case_id']==case_id]

    def show(self, case_id, revision=None, snapshot_id=None, at=None):
        rows = self.history(case_id)
        if revision is not None:
            rows=[r for r in rows if r['case']['case_revision']==revision]
        if snapshot_id:
            rows=[r for r in rows if r['snapshot_id']==snapshot_id]
            if revision is None:
                snapshots=[s for s in self.snapshots() if s['snapshot_id']==snapshot_id]
                rows=[r for r in rows if snapshots and r['sequence']==snapshots[-1]['sequence']]
        if at:
            instant=datetime.fromisoformat(at)
            if instant.tzinfo is None: raise ValueError('timestamp requires timezone')
            snapshots=[s for s in self.snapshots() if datetime.fromisoformat(s['timestamp'])<=instant]
            rows=[r for r in rows if snapshots and r['sequence']==snapshots[-1]['sequence']]
        elif revision is None and snapshot_id is None:
            snapshots=self.snapshots()
            rows=[r for r in rows if snapshots and r['sequence']==snapshots[-1]['sequence']]
        if not rows: raise ValueError('case revision not found or retired at requested snapshot')
        return rows[-1]

    def adjacent(self, case_id, revision, step):
        if step not in (-1,1): raise ValueError('step must be -1 or 1')
        return self.show(case_id,revision+step)

    def diff(self, case_id, left, right):
        a,b=self.show(case_id,left),self.show(case_id,right)
        def delta(x,y): return dict(added=sorted(set(y)-set(x)),removed=sorted(set(x)-set(y)))
        return dict(case_id=case_id,from_revision=left,to_revision=right,
          events=delta(a['case']['member_event_ids'],b['case']['member_event_ids']),
          context=delta(a['envelope']['contextual_event_ids'],b['envelope']['contextual_event_ids']),
          deferred=delta(a['envelope']['deferred_event_ids'],b['envelope']['deferred_event_ids']),
          hypotheses=dict(before=a['hypotheses'],after=b['hypotheses']), claims=dict(before=a['claims'],after=b['claims']),
          grouping_reasons=dict(before=a['case']['grouping_reasons'],after=b['case']['grouping_reasons']),
          snapshots=[a['snapshot_id'],b['snapshot_id']],policy_versions=[a['case']['grouping_algorithm_version'],b['case']['grouping_algorithm_version'],VERSION])

    def graph(self, snapshot_id):
        from evidence_first_soc.temporal_graph.models import Graph
        # Snapshot ID must come from the verified archive, never a user path.
        if snapshot_id not in {s['snapshot_id'] for s in self.snapshots()}: raise ValueError('snapshot not archived')
        graph=Graph.model_validate_json((self.root/(snapshot_id+'.graph')).read_bytes())
        if graph.snapshot.snapshot_id != snapshot_id: raise ValueError('snapshot mismatch')
        from evidence_first_soc.temporal_graph.builder import build
        if build(graph.events,graph.candidates,store=self.store,time_evidence=dict(graph.times)) != graph:
            raise ValueError('historical graph replay mismatch')
        return graph

    def event_history(self, event_id):
        return [dict(snapshot_id=s['snapshot_id'],event_index=s['event_index'],case_id=c['case']['case_id'],revision=c['case']['case_revision'],
            membership='CORE' if event_id in c['case']['member_event_ids'] else 'CONTEXT' if event_id in c['envelope']['contextual_event_ids'] else 'DEFERRED')
            for s in self.snapshots() for c in s['cases'] if event_id in set(c['case']['member_event_ids']+c['envelope']['contextual_event_ids']+c['envelope']['deferred_event_ids'])]

    def trace(self, claim_id):
        results=[]
        for s in self.snapshots():
            matches=[(c,n) for c in s['cases'] for n in c['claims']['nodes'] if n['node_id']==claim_id]
            if not matches: continue
            graph=self.graph(s['snapshot_id']); events={e.event_id:e for e in graph.events}
            for c,n in matches:
                results.append(dict(snapshot_id=s['snapshot_id'],case_id=c['case']['case_id'],revision=c['case']['case_revision'],claim=n,
                    relations=[e for e in c['claims']['edges'] if claim_id in (e['source'],e['target'])],
                    evidence=[dict(event=events[i].model_dump(mode='json'),provenance=events[i].raw_reference.model_dump(mode='json'),
                        raw_verified=self.store.verify(events[i].raw_reference.raw_record_id)) for i in n['evidence_ids']]))
        if not results: raise ValueError('claim not found')
        return results

    def reverse(self, raw_id):
        if not self.store.verify(raw_id): raise ValueError('raw verification failed')
        result=[]
        for s in self.snapshots():
            graph=self.graph(s['snapshot_id']); ids={e.event_id for e in graph.events if e.raw_reference.raw_record_id==raw_id}
            for c in s['cases']:
                visible=set(c['case']['member_event_ids']+c['envelope']['contextual_event_ids']+c['envelope']['deferred_event_ids'])
                if ids & visible:
                    result.append(dict(snapshot_id=s['snapshot_id'],case_id=c['case']['case_id'],revision=c['case']['case_revision'],events=sorted(ids),
                        claims=[n['node_id'] for n in c['claims']['nodes'] if ids & set(n['evidence_ids'])],
                        hypotheses=[h['hypothesis_id'] for h in c['hypotheses'] if any(x['evidence_id'] in ids for x in h['supported_by']+h['contradicted_by'])]))
        return result


def publish_current(store, graph, journal, routing_manifest):
    """Publish existing canonical graph/journal contracts without the optional view export.

    The legacy exporter rehashes the entire journal for every derived edge. Its
    combined view remains available on explicit `graph export`; readers of the
    canonical graph/journal do not require that redundant materialization.
    """
    from pathlib import Path
    from evidence_first_soc.temporal_graph.cases import replay
    replay(journal)
    root=store.root/'graphs'/graph.snapshot.snapshot_id
    root.mkdir(parents=True,exist_ok=True)
    jid=stable_id('journal',canonical(journal).decode())
    store.immutable_write(root/'graph.json',canonical(graph))
    store.immutable_write(root/(jid+'.json'),canonical(journal))
    store.immutable_write(root/'routing.json',canonical({'manifest':str(Path(routing_manifest).resolve())}))
    pointer=store.root/'graphs/current.json'; temporary=pointer.with_suffix('.tmp')
    temporary.write_bytes(canonical(dict(snapshot_id=graph.snapshot.snapshot_id,journal_id=jid)))
    temporary.replace(pointer)
    return root
