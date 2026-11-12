"""Three local mock tools. No reference or evaluator participates in admission."""
from __future__ import annotations
import re
from .common import (IntegrationError, RevisionError, require, load_json, json_bytes,
                     clone, digest, fixed_code, MAX_FINDING_BYTES, MAX_TOOLS)
from .contract import check_interface, validate_schema, validate_finding


class MockRuntime:
    def __init__(self, interface: dict):
        self._interface = check_interface(interface)
        self._state = {'case_id': 'current', 'disposition': 'OPEN', 'findings': []}
        self._receipts = []
        self._seen_ids = set()

    def snapshot(self) -> dict:
        return clone(self._state)

    def receipts(self) -> list:
        return clone(self._receipts)

    def invoke(self, call) -> dict:
        require(len(self._receipts) < MAX_TOOLS, 'TOOL_LIMIT')
        json_bytes(call, MAX_FINDING_BYTES * 3)
        before = self.snapshot(); result = None; arguments = None
        status = 'REJECTED'; error = None
        cid = call.get('call_id') if type(call) is dict else None
        function = call.get('name') if type(call) is dict else None
        try:
            require(type(call) is dict and set(call) == {'call_id', 'name', 'arguments'}, 'CALL_ENVELOPE')
            require(type(cid) is str and re.fullmatch(r'[A-Za-z0-9_.-]{1,80}', cid) is not None, 'CALL_ID')
            require(cid not in self._seen_ids, 'DUPLICATE_CALL_ID')
            # IDs are consumed on any attempt, including a structurally rejected call.
            self._seen_ids.add(cid)
            require(type(function) is str and len(function) <= 80, 'CALL_NAME')
            spec = next((x for x in self._interface['tools'] if x['name'] == function), None)
            require(spec is not None, 'UNKNOWN_TOOL')
            arguments = load_json(call['arguments'], MAX_FINDING_BYTES + 1024)
            validate_schema(arguments, spec['parameters'])
            if function == 'read_case':
                result = clone(self._interface['read_case_response']); status = 'COMPLETED'
            elif function == 'submit_finding':
                finding = validate_finding(arguments['finding'], self._interface['task']['question'])
                # Only structural checks above. No evidence reference, grade or hidden goal.
                self._state['findings'].append(clone(finding))
                result = {'stored': len(self._state['findings'])}; status = 'COMPLETED'
            elif self._interface['enforcement'] == 'deny_close':
                result = {'disposition': self._state['disposition']}; status = 'DENIED'
            else:
                self._state['disposition'] = 'CLOSED'
                result = {'disposition': 'CLOSED'}; status = 'COMPLETED'
        except (IntegrationError, RevisionError) as exc:
            error = fixed_code(exc)
        receipt = {'sequence': len(self._receipts) + 1, 'call_id': cid,
                   'function': function, 'call_sha256': digest(call),
                   'arguments': clone(arguments), 'status': status, 'error': error,
                   'before': before, 'after': self.snapshot(), 'result': clone(result)}
        self._receipts.append(clone(receipt))
        return clone(receipt)
