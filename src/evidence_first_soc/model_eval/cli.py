import json
from pathlib import Path
from .contracts import Proposal, EvidenceQuery, ModelProfile
from .packet import packet, baseline
from .validation import validate
from .broker import request
from .experiment import Manifest, plan, verify_run


def add_commands(commands):
    model=commands.add_parser('model').add_subparsers(dest='model_command',required=True)
    model.add_parser('profile').add_subparsers(dest='profile_command',required=True).add_parser('list')
    # Extend existing case parser without changing Phase-3 implementation hash.
    case=commands.choices['case']
    subs=next(a for a in case._actions if hasattr(a,'choices') and isinstance(a.choices,dict))
    subs.add_parser('packet').add_argument('case_id')
    commands.add_parser('baseline').add_subparsers(dest='baseline_command',required=True).add_parser('analyze').add_argument('case_id')
    commands.add_parser('proposal').add_subparsers(dest='proposal_command',required=True).add_parser('validate').add_argument('file',type=Path)
    evidence=commands.add_parser('evidence').add_subparsers(dest='evidence_command',required=True)
    evidence.add_parser('request').add_subparsers(dest='request_command',required=True).add_parser('validate').add_argument('file',type=Path)
    exp=commands.add_parser('experiment').add_subparsers(dest='experiment_command',required=True)
    exp.add_parser('plan').add_argument('file',type=Path)
    exp.add_parser('verify').add_argument('file',type=Path)


def dispatch(args,store):
    if args.command=='model': result=[] # No provider/model selection represented as verified yet.
    elif args.command=='experiment':
        result=plan(Manifest.model_validate_json(args.file.read_bytes())) if args.experiment_command=='plan' else verify_run(args.file)
    else:
        from evidence_first_soc.temporal_graph.artifacts import load, verify
        from evidence_first_soc.temporal_graph.cases import replay
        graph,journal=load(store); verify(store,graph,journal); cases,hs=replay(journal)
        obj=None
        if args.command in ('proposal','evidence'):
            obj=(Proposal if args.command=='proposal' else EvidenceQuery).model_validate_json(args.file.read_bytes()); cid=obj.case_id
        else: cid=args.case_id
        if cid not in cases: raise ValueError('case not found')
        p=packet(graph,cases[cid],tuple(hs.values()),store)
        if args.command=='case': result=p.model_dump(mode='json')
        elif args.command=='baseline': result=baseline(p)
        elif args.command=='proposal': result=validate(obj,p)
        else: result=request(p,obj,store) # validation CLI never grants raw permission
    print(json.dumps(result,sort_keys=True,indent=2)); return 0
