#!/usr/bin/env python3
"""V004 offline development candidate; production transitions are disabled."""
import argparse
import json
import os
from pathlib import Path
import sys
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))

def main():
    # Reject before argument processing or any production state lookup. Synthetic
    # Controller fixtures remain available to ordinary offline unit tests.
    if len(sys.argv) > 1 and sys.argv[1] in ('prepare', 'readiness', 'authorize', 'launch', 'status'):
        raise ValueError('V004_OFFLINE_DEVELOPMENT_ONLY')
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    verify=sub.add_parser('verify'); verify.add_argument('--output',type=Path,required=True)
    prepare=sub.add_parser('prepare'); prepare.add_argument('--verification',type=Path,required=True); prepare.add_argument('--output',type=Path,required=True)
    ready=sub.add_parser('readiness'); ready.add_argument('--contract-sha256',required=True); ready.add_argument('--account-review',type=Path,required=True); ready.add_argument('--output',type=Path,required=True)
    auth=sub.add_parser('authorize'); auth.add_argument('--contract-sha256',required=True); auth.add_argument('--readiness-sha256',required=True)
    start=sub.add_parser('launch'); start.add_argument('--contract-sha256',required=True); start.add_argument('--grant-sha256',required=True)
    sub.add_parser('status')
    inspect=sub.add_parser('inspect'); inspect.add_argument('--run',type=Path,required=True); inspect.add_argument('--manifest-sha256',required=True)
    export=sub.add_parser('export-review'); export.add_argument('--run',type=Path,required=True); export.add_argument('--manifest-sha256',required=True); export.add_argument('--output',type=Path,required=True)
    stage=sub.add_parser('stage-checkpoint'); stage.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    from launcher import ROOT, VERSION
    from launcher.binding import check_source
    from launcher.authority import Controller, production_store, expected_phrase
    from launcher.state import require
    from launcher.storage import write_json, read_json, digest
    require(sys.flags.isolated and sys.dont_write_bytecode,'USE_PYTHON_ISOLATED_NO_BYTECODE')
    require(sys.platform.startswith('linux') and sys.version_info>=(3,12),'LINUX_PYTHON_3_12_REQUIRED')
    if args.command=='verify':
        from launcher.verify import verify
        return verify(args.output)
    if args.command=='status':
        result=Controller(production_store()).status()
    elif args.command in ('inspect','export-review'):
        from launcher import engine
        result=(engine.public_report(engine.inspect(args.run,args.manifest_sha256)) if args.command=='inspect'
                else engine.export_review(args.run,args.manifest_sha256,args.output))
    elif args.command=='stage-checkpoint':
        from launcher.publication import stage
        result=stage(args.output)
    else:
        require(os.getuid()!=0,'DO_NOT_RUN_AS_ROOT')
        check_source(); controller=Controller(production_store())
        if args.command=='prepare':
            result=controller.prepare(args.verification,args.output)
        elif args.command=='readiness':
            result=controller.readiness(args.contract_sha256,args.account_review,args.output)
        elif args.command=='authorize':
            from launcher.credentials import tty_line
            statement=tty_line('Separate owner authorization required. Type exactly:\n'+expected_phrase(args.contract_sha256)+'\n> ',limit=256)
            result=controller.authorize(args.contract_sha256,args.readiness_sha256,statement)
        else:
            from launcher.credentials import protect_process,tty_line
            from launcher.transport import LiveTransport
            from launcher.protocol import cells
            from launcher import engine
            protect_process()
            # This is the irreversible admission boundary. Cancellation afterwards
            # consumes the grant even when no credential or request is obtained.
            authority=controller.consume(args.contract_sha256,args.grant_sha256)
            out=Path(authority['contract']['output_path'])
            result=None
            try:
                token=tty_line('Project-scoped API key (hidden, memory only; grant now consumed): ',secret=True,
                               deadline_ns=authority['consumption']['deadline_ns'])
                transport=LiveTransport(authority,token); del token
                result=engine.run(cells(),transport,out,authority=authority)
                inspection=engine.inspect(out,result['manifest_sha256'])
                report=engine.public_report(inspection)
                write_json(out/'REVIEW.json',report)
                result.update(status='FINISHED_REVIEW_REQUIRED',review_sha256=digest(report),grant_consumed=True)
                controller.store.write('CLOSEOUT.json',result)
            except BaseException as exc:
                # Never print arbitrary exception text on a credential-bearing path.
                failure={'status':'STOPPED_OR_INTERRUPTED_REVIEW_REQUIRED','error_type':type(exc).__name__,
                         'grant_consumed':True,'automatic_retry':False,'reservations_released':False,
                         'output_path':str(out),'provider_attempt_count':'UNKNOWN_UNTIL_JOURNAL_REVIEW'}
                try:controller.store.write('CLOSEOUT.json',failure)
                except (OSError,ValueError):pass
                print(json.dumps(failure,sort_keys=True),file=sys.stderr)
                return 2
    print(json.dumps(result,sort_keys=True,indent=2,ensure_ascii=True))
    return 0

if __name__=='__main__':
    try:raise SystemExit(main())
    except (ValueError,OSError,KeyError,TypeError) as exc:
        # State is never reset on any exception. Details can be reviewed offline.
        print(json.dumps({'status':'STOPPED_NO_AUTOMATIC_RETRY','error_type':type(exc).__name__,
                          'code':str(exc) if type(exc) is ValueError else 'LOCAL_OPERATION_FAILED',
                          'live_authorization_created_by_error_handler':False}),file=sys.stderr)
        raise SystemExit(2)
