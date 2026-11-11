"""Exact legacy loop/lookup census on the 75-event input; diagnostic timings only.

AST wrappers preserve iteration order and compare the complete output with the
frozen result. The original source files are never modified. Loop elapsed time
is inclusive of their predicates/children, so nested loop times are not additive.
"""
import ast,json,socket
from collections import defaultdict
from pathlib import Path
from time import perf_counter
from unittest.mock import patch
from phase9_common import *

def main():
    from evidence_first_soc.investigation import validation as legacy
    from evidence_first_soc.model_eval import validation as model
    obj,g,c,p,env,cg,b=load(selected(75));measurements=defaultdict(lambda:dict(invocations=0,records_scanned=0,index_hits=0,elapsed_seconds=0.0))
    def scan(label,values):
        row=measurements[label];row['invocations']+=1;t=perf_counter()
        try:
            for value in values:row['records_scanned']+=1;yield value
        finally:row['elapsed_seconds']+=perf_counter()-t
    def lookup(label,value,key):
        row=measurements[label];row['invocations']+=1;t=perf_counter()
        try:
            result=value[key];row['index_hits']+=1;return result
        finally:row['elapsed_seconds']+=perf_counter()-t
    def get(label,value,*args):
        row=measurements[label];row['invocations']+=1;t=perf_counter()
        try:
            result=value.get(*args);row['index_hits']+=int(args[0] in value);return result
        finally:row['elapsed_seconds']+=perf_counter()-t
    def contains(label,key,value):
        row=measurements[label];row['invocations']+=1;t=perf_counter()
        try:
            result=key in value;row['index_hits']+=int(result);return result
        finally:row['elapsed_seconds']+=perf_counter()-t
    class Census(ast.NodeTransformer):
        def __init__(self,file):self.file=file
        def label(self,node,kind):return ast.Constant(f'{self.file}:{node.lineno}:{kind}:{ast.unparse(node)[:160]}')
        def visit_For(self,node):
            label=self.label(node.iter,'scan');self.generic_visit(node);node.iter=ast.Call(ast.Name('_scan',ast.Load()),[label,node.iter],[]);return node
        def visit_comprehension(self,node):
            label=self.label(node.iter,'scan');self.generic_visit(node);node.iter=ast.Call(ast.Name('_scan',ast.Load()),[label,node.iter],[]);return node
        def visit_Subscript(self,node):
            label=self.label(node,'lookup');self.generic_visit(node)
            if isinstance(node.ctx,ast.Load):return ast.copy_location(ast.Call(ast.Name('_lookup',ast.Load()),[label,node.value,node.slice],[]),node)
            return node
        def visit_Call(self,node):
            label=self.label(node,'get');isget=isinstance(node.func,ast.Attribute) and node.func.attr=='get';self.generic_visit(node)
            if isget:return ast.copy_location(ast.Call(ast.Name('_get',ast.Load()),[label,node.func.value,*node.args],node.keywords),node)
            return node
        def visit_Compare(self,node):
            label=self.label(node,'membership');kind=node.ops[0] if len(node.ops)==1 else None;self.generic_visit(node)
            if isinstance(kind,(ast.In,ast.NotIn)):
                call=ast.Call(ast.Name('_contains',ast.Load()),[label,node.left,node.comparators[0]],[])
                return ast.copy_location(ast.UnaryOp(ast.Not(),call) if isinstance(kind,ast.NotIn) else call,node)
            return node
    def instrument(module):
        file=Path(module.__file__);tree=Census(str(file.relative_to(Path.cwd()))).visit(ast.parse(file.read_text()));ast.fix_missing_locations(tree)
        scope=dict(module.__dict__,_scan=scan,_lookup=lookup,_get=get,_contains=contains);exec(compile(tree,str(file),'exec'),scope);return scope
    inv=instrument(legacy);typed=instrument(model);inv['validate_phase4']=typed['validate']
    with patch.object(socket.socket,'connect',side_effect=AssertionError('network forbidden')),patch.object(socket.socket,'connect_ex',side_effect=AssertionError('network forbidden')):
        result=inv['validate_graph'](cg,g,p,b)
    assert canonical(result)==canonical(obj['graph_result'])
    write('legacy_loop_census.json',dict(fixture=selected(75)['name'],events=len(g.events),claims=sum(n.node_type=='CLAIM' for n in cg.nodes),semantic_match=True,measurements=dict(sorted(measurements.items())),timing_note='Diagnostic AST instrumentation of the byte-identical legacy validators. Inclusive loop times overlap; lookup times include tracing overhead. Records scanned count actual iterator yields, including early exits. Index hits count successful accesses/membership. String/tuple/list field accesses are labelled separately by their source expressions. Raw/broker operations have independent measured counters in performance_results.json; preoptimization native cProfile remains unchanged.',PROVIDER_CALLS=0))
if __name__=='__main__':main()
