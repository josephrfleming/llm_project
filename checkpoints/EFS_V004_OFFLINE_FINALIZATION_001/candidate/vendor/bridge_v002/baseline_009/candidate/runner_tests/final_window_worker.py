"""Bounded offline child: terminate after a durable FINAL, before PROCESSED."""
import base64
import os
from pathlib import Path
import sys

root = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(root), str(root.parent / 'frozen'), str(root.parent / 'frozen/parent_v2')]
from efs_integration.common import load_json
from efs_runner.runner import run
from efs_runner.wire import SyntheticTransport

fixture, output = sys.argv[1:]
value = load_json(Path(fixture).read_bytes())

def hook(kind, event):
    if kind == 'FINAL':
        os._exit(73)

run(value['scenario'], SyntheticTransport([
    base64.b64decode(body, validate=True) for body in value['bodies_base64']]), output, hook=hook)
raise SystemExit(0)
