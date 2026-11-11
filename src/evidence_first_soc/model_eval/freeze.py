"""Offline freeze manifest; evaluation access is for integrity checks, never tuning."""
import json
from pathlib import Path
from hashlib import sha256


def verify_cases(catalog):
    rows=json.loads(Path(catalog).read_bytes())
    ids=set(); families={}
    for row in rows:
        if row['case_key'] in ids or row['queried']: raise ValueError('duplicate or queried evaluation/development case')
        ids.add(row['case_key'])
        payload=Path(row['path']).read_bytes()
        if sha256(payload).hexdigest()!=row['sha256']: raise ValueError('case bytes changed')
        obj=json.loads(payload)
        # Ignore only attacker-owned comment suffix, preserving command behavior.
        obj['EventData']['CommandLine']=obj['EventData']['CommandLine'].split(' # ',1)[0]
        key=(row['split'],row['family'])
        if key in families and families[key]!=obj: raise ValueError('matched sensor content changed')
        families[key]=obj
    dev={r['family'] for r in rows if r['split']=='development'}
    evaluation={r['family'] for r in rows if r['split']=='evaluation'}
    if dev & evaluation: raise ValueError('split leakage')
    return dict(cases=len(rows),families=len(families),evaluation_unqueried=True)


def verify_freeze(path):
    entries=json.loads(Path(path).read_bytes())
    for name,expected in entries.items():
        if sha256(Path(name).read_bytes()).hexdigest()!=expected: raise ValueError('frozen artifact changed: '+name)
    return len(entries)
