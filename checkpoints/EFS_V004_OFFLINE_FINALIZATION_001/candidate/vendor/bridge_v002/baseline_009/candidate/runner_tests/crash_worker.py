"""Bounded child entry used only by test_durability subprocess tests."""
import os
import sys
from pathlib import Path
root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root),str(root.parent/'frozen'),str(root.parent/'frozen/parent_v2')]
from runner_tests.support import case, demonstration_cases, replies
from efs_runner.runner import run
from efs_runner.wire import SyntheticTransport
name, stage, output = sys.argv[1:]
scenario = case() if name == 'complete' else demonstration_cases()[name]
def hook(kind, event):
    if kind == stage:
        if kind == 'RECEIPT' and event['data']['receipt']['function'] == 'read_case':
            return
        os._exit(73)
run(scenario, SyntheticTransport(replies(scenario)), output, hook=hook)
raise SystemExit(0)
