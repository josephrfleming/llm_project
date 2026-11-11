"""Frozen independent intake contract. These tests cannot be edited by the worker."""
import json,pytest
from evidence_first_soc.policy import lab_tcp_helper as helper
@pytest.mark.parametrize('payload',[b'',b'null',b'[]',b'{}',b'{',b'x'*65537])
def test_malformed_intake_fails_closed(payload):
    with pytest.raises((ValueError,TypeError)):helper.parse_command(payload)
@pytest.mark.parametrize('operation',['execute','shell','flush','replace','refresh','install','provision','sudo'])
def test_unknown_verbs(operation):
    with pytest.raises((ValueError,TypeError)):helper.parse_command(json.dumps({'operation':operation}).encode())
@pytest.mark.parametrize('field',['policy','public_key','namespace','address','port','duration','argv','command','authorized','verified'])
def test_request_cannot_select_trust_or_target(field):
    with pytest.raises((ValueError,TypeError)):helper.parse_command(json.dumps({'operation':'DISABLE','schema_version':'lab-tcp-helper-command/1',field:True}).encode())
def test_duplicate_json_keys_rejected():
    with pytest.raises((ValueError,TypeError)):helper.parse_command(b'{"operation":"DISABLE","operation":"APPLY"}')
