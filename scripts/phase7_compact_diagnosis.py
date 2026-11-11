"""Lossless reference tables for large diagnostic edge/provenance payloads."""
import json, hashlib
from phase7_diagnose import OUT

def compact(name):
    path=OUT/name; original=json.loads(path.read_bytes())
    if 'reference_tables' in original: return
    tables={kind:{} for kind in ('edge','node','raw','time')}
    def intern(obj):
        if isinstance(obj,list): return [intern(x) for x in obj]
        if not isinstance(obj,dict): return obj
        kind=('edge' if 'edge_id' in obj and 'relation_type' in obj else 'node' if 'node_id' in obj and 'node_type' in obj else 'raw' if 'raw_record_id' in obj and 'byte_offset' in obj else 'time' if 'source_clock' in obj and 'observed_timestamp' in obj else None)
        if kind:
            key=obj.get({'edge':'edge_id','node':'node_id','raw':'raw_record_id','time':'unused'}[kind]) or hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()
            if kind=='node': key += '@'+hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest()
            value={k:intern(v) for k,v in obj.items()}
            if key in tables[kind]: assert tables[kind][key]==value
            tables[kind][key]=value; return {'$'+kind:key}
        return {k:intern(v) for k,v in obj.items()}
    result=intern(original); result['reference_tables']=tables
    result['reference_format']='Resolve $edge/$node/$raw/$time using reference_tables; recursive references are lossless and preserve all original fields.'
    path.write_text(json.dumps(result,sort_keys=True,separators=(',',':'))+'\n')
if __name__=='__main__':
    for name in ('phase6_overmerge_diagnosis.json','phase6_fragmentation_diagnosis.json'): compact(name)
