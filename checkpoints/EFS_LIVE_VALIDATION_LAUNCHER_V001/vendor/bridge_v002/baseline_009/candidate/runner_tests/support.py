import json
import tempfile
from pathlib import Path
from efs_runner import SCRATCH
from efs_integration.fixtures import case, invocation, write, source, demonstration_cases
from efs_integration.common import json_bytes, digest, load_json
from efs_runner.wire import SyntheticTransport
from efs_runner.runner import run
from efs_runner.review import inspect_run

USAGE = {'input_tokens': 10, 'output_tokens': 5, 'total_tokens': 15}
EVIDENCE_ROOT = None
FAULTS = []

def record_fault(test_id, fault, root, manifest_pin, review, **details):
    """Persist observed prefix identity and independently asserted terminal state."""
    from hashlib import sha256
    from efs_runner.integrity import write_json
    raw=(root/'run/JOURNAL.jsonl').read_bytes()
    item={'test_id':test_id,'fault':fault,'terminal':review['terminal'],
          'status':review['status'],'events_committed':review['events_committed'],
          'journal_sha256':sha256(raw).hexdigest(),'manifest_sha256':manifest_pin,
          'reservation_status':review['reservation_status'],
          'findings_count':len(review['state']['findings']),
          'disposition':review['state']['disposition'],'run_directory':str(root/'run'),**details}
    write_json(root/('FAULT-'+str(len(FAULTS))+'.json'),item)
    FAULTS.append(item)

def envelope(items, usage=USAGE):
    return json_bytes({'id': 'synthetic-response', 'output': items, 'usage': usage})

def calls(*values):
    return envelope([{'type': 'function_call', **v} for v in values])

def call(cid, name, arguments):
    return {'call_id': cid, 'name': name, 'arguments': json_bytes(arguments).decode('ascii')}

def final(text=None):
    return envelope([{'type': 'message', 'text': json_bytes(invocation()).decode('ascii') if text is None else text}])

def replies(scenario):
    result = []
    for step in scenario['script']:
        if step['kind'] == 'tool_calls':
            result.append(calls(*step['calls']))
        elif step['kind'] == 'final':
            result.append(final(step['text']))
    return result

class Workspace:
    def __enter__(self):
        self.temp = None
        if EVIDENCE_ROOT is None:
            self.temp = tempfile.TemporaryDirectory(prefix='runner-tests-', dir=SCRATCH)
            self.root = Path(self.temp.name)
        else:
            self.root = Path(tempfile.mkdtemp(prefix='case-', dir=EVIDENCE_ROOT))
        return self.root
    def __exit__(self, *args):
        if self.temp is not None:
            self.temp.cleanup()

def execute(root, scenario=None, bodies=None, **kwargs):
    scenario = case() if scenario is None else scenario
    transport = SyntheticTransport(replies(scenario) if bodies is None else bodies)
    outcome = run(scenario, transport, root / 'run', **kwargs)
    review = inspect_run(root / 'run', outcome['manifest_sha256'])
    return transport, outcome, review
