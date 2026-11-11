import argparse
import duckdb
import json
import sys
from pathlib import Path
from evidence_first_soc.ingest import ingest_file, SOURCES
from evidence_first_soc.ingest.adapters import normalize
from evidence_first_soc.storage import Store
from evidence_first_soc.case_builder import build_case

def main(argv=None):
    parser = argparse.ArgumentParser(description="Evidence-first SOC telemetry core")
    parser.add_argument("--data-dir", default="data")
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("ingest", "normalize"):
        sub = commands.add_parser(command)
        sub.add_argument("file", type=Path)
        sub.add_argument("--source", choices=SOURCES, required=True)
        sub.add_argument("--sensor", required=True)
    sub = commands.add_parser("verify")
    sub.add_argument("raw_record_id")
    sub = commands.add_parser("query")
    sub.add_argument("--event-type")
    sub.add_argument("--limit", type=int, default=100)
    sub = commands.add_parser("case-build")
    sub.add_argument("--window-seconds", type=int, default=60)
    commands.add_parser("export-parquet")
    from evidence_first_soc.routing.artifacts import add_commands, dispatch
    add_commands(commands)
    from evidence_first_soc.temporal_graph.artifacts import add_commands as add_graph_commands, dispatch as graph_dispatch
    add_graph_commands(commands)
    from evidence_first_soc.model_eval.cli import add_commands as add_model_commands, dispatch as model_dispatch
    add_model_commands(commands)
    from evidence_first_soc.claim_validation.investigation_cli import add_commands as add_investigation_commands, dispatch as investigation_dispatch
    add_investigation_commands(commands)
    from evidence_first_soc.history.cli import add_commands as add_history_commands, handles as history_handles, dispatch as history_dispatch
    add_history_commands(commands)
    from evidence_first_soc.routing.diagnostics import add_commands as add_routing_diagnostics, dispatch as routing_diagnostics_dispatch
    add_routing_diagnostics(commands)
    from evidence_first_soc.claim_validation.cli import add_commands as add_validation_commands, dispatch as validation_dispatch
    add_validation_commands(commands)
    from evidence_first_soc.endpoint_v1.cli import add_commands as add_endpoint_commands, dispatch as endpoint_dispatch
    add_endpoint_commands(commands)
    from evidence_first_soc.endpoint_v1.handoff import add_commands as add_handoff_commands, dispatch as handoff_dispatch
    add_handoff_commands(commands)
    from evidence_first_soc.policy.response import add_commands as add_response_commands, dispatch as response_dispatch
    add_response_commands(commands)
    from evidence_first_soc.policy.authorization import add_commands as add_authorization_commands, dispatch as authorization_dispatch
    add_authorization_commands(commands)
    from evidence_first_soc.policy.executor import add_commands as add_executor_commands, dispatch as executor_dispatch
    add_executor_commands(commands)
    args = parser.parse_args(argv)
    store = Store(args.data_dir)
    try:
        if args.command == 'executor':
            return executor_dispatch(args, store)
        if args.command == 'authorization':
            return authorization_dispatch(args, store)
        if args.command == 'response':
            return response_dispatch(args, store)
        if args.command == 'endpoint-handoff':
            return handoff_dispatch(args, store)
        if args.command == 'endpoint':
            return endpoint_dispatch(args, store)
        if args.command == 'validate':
            return validation_dispatch(args, store)
        if args.command == 'routing':
            return routing_diagnostics_dispatch(args, store)
        if history_handles(args, store):
            return history_dispatch(args, store)
        if args.command == 'case' and args.case_command in ('investigate', 'context-explain', 'disclose', 'retrieve'):
            return investigation_dispatch(args, store)
        if args.command in ('model','baseline','proposal','evidence','experiment') or (args.command=='case' and args.case_command=='packet'):
            return model_dispatch(args,store)
        if args.command in ('graph','case','hypothesis'):
            return graph_dispatch(args,store)
        if args.command in ('rules','route','replay-routing','candidate'):
            return dispatch(args,store)
        if args.command in ("ingest", "normalize"):
            refs = ingest_file(args.file, args.source, args.sensor, store)
            if args.command == "normalize":
                # Validate every record before publishing normalized events.
                events = [normalize(ref, store.read_raw(ref.raw_record_id)) for ref in refs]
                for event in events:
                    store.save_event(event)
                print(json.dumps([e.event_id for e in events]))
            else:
                print(json.dumps([r.raw_record_id for r in refs]))
        elif args.command == "verify":
            valid = store.verify(args.raw_record_id)
            print(json.dumps({"raw_record_id": args.raw_record_id, "valid": valid}))
            return 0 if valid else 1
        elif args.command == "query":
            print(json.dumps(store.query(args.event_type, args.limit), default=str))
        elif args.command == "case-build":
            events = store.events()
            for event in events:
                store.read_raw(event.raw_reference.raw_record_id)
            case = build_case(events, args.window_seconds)
            path = store.root / "cases" / (case.case_id + ".json")
            store.immutable_write(path, case.model_dump_json(indent=2).encode())
            print(path)
        else:
            path = store.root / "normalized" / "events.parquet"
            store.export_parquet(path)
            print(path)
        return 0
    except (duckdb.Error, ValueError, OSError, TypeError, AttributeError, OverflowError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
