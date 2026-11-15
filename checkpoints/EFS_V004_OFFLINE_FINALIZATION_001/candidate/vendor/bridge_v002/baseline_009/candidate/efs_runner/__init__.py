"""Offline synthetic provider runner. No network transport is implemented."""
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parent.parent
BASELINE = ROOT.parent / 'frozen'
SCRATCH = ROOT.parent / 'scratch'
for path in (ROOT, BASELINE, BASELINE / 'parent_v2'):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))
LABEL = 'SYNTHETIC_PROVIDER_ENVELOPES'
