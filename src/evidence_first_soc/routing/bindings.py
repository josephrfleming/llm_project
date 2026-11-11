"""Versioned semantic paths bridge Sigma to unchanged Phase-1 flat facts."""
from ipaddress import ip_address

BINDING_VERSION = 'security-ir-binding/1.0.0'
# Sigma field: (semantic IR path, Phase-1 fact key, exact Python value type)
BINDINGS = {
    'ProcessGuid': ('process.guid', 'process_guid', str),
    'ParentProcessGuid': ('process.parent.guid', 'parent_process_guid', str),
    'Image': ('process.executable', 'image', str),
    'CommandLine': ('process.command_line', 'command_line', str),
    'ParentImage': ('process.parent.executable', 'parent_image', str),
    'DestinationIp': ('network.destination.ip', 'dst_ip', str),
    'DestinationPort': ('network.destination.port', 'dst_port', int),
    'User': ('user.name', 'user', str),
    'Computer': ('host.name', 'host', str),
    'QueryName': ('dns.question.name', 'dns_name', str),
    'TargetFilename': ('file.path', 'filename', str),
    'AuthenticationSuccess': ('authentication.success', 'auth_success', bool),
}
CATEGORIES = {'process_creation': 'process_creation', 'network_connection': 'network_connection',
              'authentication': 'authentication', 'dns': 'dns', 'alert': 'alert', 'file': 'file'}

def read_field(event, field):
    _, key, kind = BINDINGS[field]
    fact = event.facts.get(key)
    if fact is None or fact.value is None or fact.unknown_reason:
        return 'MISSING', None
    value = fact.value
    if type(value) is not kind or (kind is str and not value):
        return 'MALFORMED', None
    if field == 'DestinationPort' and not 0 <= value <= 65535:
        return 'MALFORMED', None
    if field == 'DestinationIp':
        try:
            ip_address(value)
        except ValueError:
            return 'MALFORMED', None
    return 'PRESENT', value
