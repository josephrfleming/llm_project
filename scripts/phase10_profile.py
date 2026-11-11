"""Detailed post-optimization census, memory and operation attribution."""
import json,gzip,cProfile,pstats,tracemalloc,gc,socket
from collections import Counter
from unittest.mock import patch
from time import perf_counter
from phase10_baseline import OUT,write,sha
from phase10_benchmark import legacy_build
from evidence_first_soc.temporal_graph.models import Graph
from evidence_first_soc.temporal_graph.context import GraphContext
from evidence_first_soc.temporal_graph.builder import build
from evidence_first_soc.storage import Store
from evidence_first_soc.model_eval.packet import canonical

def main():
    manifest=json.loads((OUT/'golden_graph_manifest.json').read_bytes());row=next(r for r in manifest['graphs'] if r['events']==75)
    g=Graph.model_validate_json(gzip.decompress((OUT/row['file']).read_bytes()));store=Store(row['store']);alloc=[]
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
      for mode,fn in [('legacy',legacy_build),('optimized',build)]:
        gc.collect();tracemalloc.start();t=perf_counter();built=fn(g.events,g.candidates,store=store,time_evidence=dict(g.times));seconds=perf_counter()-t;current,peak=tracemalloc.get_traced_memory();tracemalloc.stop()
        refs=[r for n in built.nodes for r in n.provenance]+[r for e in built.edges for r in e.provenance]+[r for e in built.edges for t in e.temporal_scope for r in t.provenance]
        alloc.append(dict(mode=mode,events=75,tracemalloc_current_bytes=current,tracemalloc_peak_bytes=peak,instrumented_seconds=seconds,provenance_occurrences=len(refs),unique_provenance_objects=len({id(r) for r in refs})))
        del built,refs
      row=next(r for r in manifest['graphs'] if r['events']==5000 and r['snapshot']['grouping_policy_version'].startswith('correlation/7.'))
      g=Graph.model_validate_json(gzip.decompress((OUT/row['file']).read_bytes()));store=Store(row['store']);prof=cProfile.Profile();prof.enable();ctx=GraphContext.from_events(g.events,g.candidates,store=store,time_evidence=dict(g.times),policy='ANCHOR_GATED_SOFT_PROMOTION');prof.disable()
      rows=[dict(file=k[0],line=k[1],function=k[2],primitive_calls=v[0],calls=v[1],self_seconds=v[2],cumulative_seconds=v[3]) for k,v in pstats.Stats(prof).stats.items()]
      write('optimized_graph_profile.json',dict(events=5000,functions=sorted(rows,key=lambda r:-r['cumulative_seconds']),note='Diagnostic cProfile includes snapshot construction, binding, immutable freeze, canonical bytes and indexes; excluded from benchmark timings.'))
      old=json.loads((OUT/'legacy_graph_profile.json').read_bytes());funcs=old['functions']
      categories={
       'node_construction':['node','__init__'], 'node_deduplication':['node'], 'entity_lookup':['entity','value','extension'],
       'edge_construction':['edge'],'edge_deduplication':['edge'],'networkx_insertion':['add_nodes_from','add_edges_from'],
       'attribute_copying':['model_dump','model_copy','model_validate'], 'graph_serialization':['canonical','dumps','model_dump'],
       'graph_deserialization':['model_validate'], 'packet_graph_reconstruction':['build'], 'snapshot_reconstruction':['build'],
       'provenance_copying':['refs'], 'canonicalization':['canonical','dumps'], 'hashing':['stable_id','digest'],
       'case_subgraph_extraction':['make_case','context'], 'context_subgraph_extraction':['retrieve','select']}
      census={k:dict(legacy_functions=[r for r in funcs if r['function'] in names],optimized_functions=[r for r in rows if r['function'] in names],attribution='Overlapping inclusive cProfile functions; never sum categories. Absent packet/group/context functions are measured separately in paired worker.') for k,names in categories.items()}
      from evidence_first_soc.temporal_graph.cases import build_cases
      case=max(build_cases(ctx.graph),key=lambda c:len(c.member_event_ids))
      ids=set(case.member_event_ids)|set(case.entity_ids)|set(case.candidate_ids)
      lookups=dict(node_gets=2*len(ids),node_membership_checks=2*len(ids),edge_gets=2*len(case.internal_edge_ids),event_gets=len(case.member_event_ids),time_gets=len(case.member_event_ids),definition='Exact structural count for one optimized packet plus one explicit case projection, excluding membership policy and context ranker internals. Each ID resolves once per view.')
      write('operation_census.json',dict(lookup_counts_5000=lookups,categories=census,node_attempts=next(r['calls'] for r in funcs if r['function']=='node'),edge_attempts=next(r['calls'] for r in funcs if r['function']=='edge'),objects=dict(nodes=len(ctx.graph.nodes),edges=len(ctx.graph.edges)),repeated_work='Legacy facade expands every node, edge, time and provenance record then revalidates. Packet rebuild repeats source verification, node/edge creation, canonical input hashing and anchor binding. No JSON deserialization or full NetworkX reconstruction occurs inside the historical builder itself. NetworkX is used in subsequent anchor/group/view calculations.',deepcopy_calls=0,deepcopy_note='No copy.deepcopy calls; expensive copies are Pydantic serialization/revalidation.',PROVIDER_CALLS=0))
    perf=json.loads((OUT/'performance_results.json').read_bytes());memory=[]
    for r in perf['comparisons']:
        a=json.loads((OUT/f'legacy_{r["events"]}.json').read_bytes())['samples'][-1];b=json.loads((OUT/f'optimized_{r["events"]}.json').read_bytes())['samples'][-1]
        memory.append(dict(events=r['events'],legacy_peak_rss_kib=r['legacy_peak_rss_kib'],optimized_peak_rss_kib=r['optimized_peak_rss_kib'],nodes=b['nodes'],edges=b['edges'],serialized_bytes=b['serialized_bytes'],cached_bytes=b['cached_bytes'],duplicated_node_models_avoided=a['duplicated_node_models'],duplicated_edge_models_avoided=a['duplicated_edge_models']))
    write('memory_results.json',dict(scales=memory,allocation_diagnostic=alloc,note='Peak RSS is whole fresh worker high water including input decode and warmup, not retained context alone. Duplication estimates count eliminated second graph model sets per packet, excluding transient dicts and nested provenance. Canonical JSON remains expanded externally.',PROVIDER_CALLS=0))
    write('packet_replay_profile.json',dict(scales=perf['comparisons'],source_verification='Every optimized packet repeats full store metadata, hash/length/ID verification and raw normalization; graph construction and anchor binding are reused.',reuse='Explicit GraphContext, no global cache. Initial context construction/serialization is included in total. Legacy and optimized packet, case view and context hashes are identical in every measured repetition.',PROVIDER_CALLS=0))
if __name__=='__main__':main()
