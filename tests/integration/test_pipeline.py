import json
from pathlib import Path
import duckdb
import jsonschema
import pytest
from evidence_first_soc.cli import main
from evidence_first_soc.ir import Event
from evidence_first_soc.case_builder import Case
from evidence_first_soc.claims import Claim

ROOT = Path(__file__).resolve().parents[2]

def test_cli_pipeline(tmp_path, fixtures, capsys):
    root = tmp_path / "data"
    args = ["--data-dir", str(root)]
    for source in ("suricata", "zeek", "sysmon", "wazuh"):
        assert main(args + ["normalize", str(fixtures / f"{source}.jsonl"), "--source", source, "--sensor", "lab"]) == 0
    assert main(args + ["query", "--event-type", "dns"]) == 0
    assert main(args + ["case-build"]) == 0
    assert main(args + ["export-parquet"]) == 0
    with duckdb.connect() as db:
        assert db.execute("SELECT count(*) FROM read_parquet(?)", [str(root / "normalized" / "events.parquet")]).fetchone()[0] == 12
    schema = json.loads((ROOT / "schemas/security_event.schema.json").read_text())
    for path in (root / "normalized").glob("*.json"):
        event = json.loads(path.read_text())
        jsonschema.validate(event, schema, format_checker=jsonschema.FormatChecker())
        assert main(args + ["verify", event["raw_reference"]["raw_record_id"]]) == 0
    case = json.loads(next((root / "cases").glob("*.json")).read_text())
    jsonschema.validate(case, json.loads((ROOT / "schemas/case.schema.json").read_text()), format_checker=jsonschema.FormatChecker())
    claim = {"claim_id":"claim-test", "statement":"Possible activity", "epistemic_status":"MODEL_INFERENCE", "supported_by":[{"event_id":case["events"][0]["event_id"]}], "derived_by":{"source_event_ids":[case["events"][0]["event_id"]], "transformation":"future.stub", "output_id":"claim-test", "timestamp":"2026-01-01T00:00:00Z"}}
    parsed = Claim.model_validate(claim)
    jsonschema.validate(parsed.model_dump(mode="json"), json.loads((ROOT / "schemas/claim.schema.json").read_text()), format_checker=jsonschema.FormatChecker())

@pytest.mark.parametrize("name,model", [("security_event", Event), ("case", Case), ("claim", Claim)])
def test_schema_matches_types(name, model):
    schema = json.loads((ROOT / f"schemas/{name}.schema.json").read_text())
    assert schema == model.model_json_schema()
    jsonschema.Draft202012Validator.check_schema(schema)

def test_disabled_interfaces():
    from evidence_first_soc.models import DisabledModelRouter, Route
    from evidence_first_soc.policy import DisabledExecutor
    with pytest.raises(NotImplementedError):
        DisabledModelRouter().reason(None, Route.FRONTIER)
    with pytest.raises(NotImplementedError):
        DisabledExecutor().execute(None, None, None)

def test_index_tampering_blocks_case(store, fixtures):
    from evidence_first_soc.ingest import ingest_file
    from evidence_first_soc.ingest.adapters import normalize
    ref = ingest_file(fixtures / "sysmon.jsonl", "sysmon", "lab", store)[0]
    event = normalize(ref, store.read_raw(ref.raw_record_id))
    store.save_event(event)
    payload = event.model_dump(mode="json")
    payload["facts"]["image"]["value"] = "altered"
    with store.connect() as db:
        db.execute("UPDATE events SET payload = ?", [json.dumps(payload)])
    with pytest.raises(ValueError, match="differs from raw replay"):
        store.events()

def test_all_schema_contracts():
    from evidence_first_soc.ir import RawReference
    from evidence_first_soc.policy import ResponseProposal, PolicyDecision, AnalystApproval
    for name, model in [("raw_reference", RawReference), ("response_proposal", ResponseProposal), ("policy_decision", PolicyDecision), ("analyst_approval", AnalystApproval)]:
        schema = json.loads((ROOT / f"schemas/{name}.schema.json").read_text())
        assert schema == model.model_json_schema()
        jsonschema.Draft202012Validator.check_schema(schema)
