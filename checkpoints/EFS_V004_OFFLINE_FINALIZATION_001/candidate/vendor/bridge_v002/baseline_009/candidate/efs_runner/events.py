"""Exact event payload shapes for read-only reduction of version 1 journals."""
from efs_integration.common import require, json_bytes

FIELDS = {
    'START': {'manifest_sha256': str, 'scenario': dict, 'interface': dict},
    'INTENT': {'request_id': str, 'request': dict, 'reservation_units': int, 'disclosure_in_input': bool},
    'RESPONSE': {'request_id': str, 'body_base64': str, 'received_bytes': int, 'retained_bytes': int, 'truncated': bool},
    'RECEIPT': {'request_id': str, 'call': dict, 'receipt': dict},
    'FINAL': {'request_id': str, 'parse': dict},
    'PROCESSED': {'request_id': str, 'usage_status': str, 'usage': None},
    'STOP': {'request_id': str, 'code': str},
    'END': {'terminal': str, 'state_sha256': str, 'reservation_status': str, 'usage_uncertain': bool},
}


def validate_event_data(kind, data):
    fields = FIELDS[kind]
    optional = {'detail'} if kind == 'STOP' and data.get('code') == 'MALFORMED_RESPONSE' else set()
    require(set(fields) <= set(data) <= set(fields) | optional, 'EVENT_DATA_KEYS')
    require(all(expected is None or type(data[key]) is expected for key, expected in fields.items()), 'EVENT_DATA_TYPE')
    if 'detail' in data:
        require(type(data['detail']) is str and len(data['detail']) <= 160, 'EVENT_DETAIL')
    if kind == 'INTENT':
        require(data['reservation_units'] == 2048, 'RESERVATION_UNITS')


def exact(left, right):
    """JSON value equality without Python bool/int and int/float coercion."""
    return json_bytes(left) == json_bytes(right)
