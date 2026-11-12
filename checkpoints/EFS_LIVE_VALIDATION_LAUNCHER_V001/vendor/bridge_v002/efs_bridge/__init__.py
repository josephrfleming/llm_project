"""Separately versioned, offline-only provider bridge engineering candidate."""
from pathlib import Path
import sys

VERSION = '2.0.0-disabled-transport.1'
ROOT = Path(__file__).resolve().parent.parent
BASE = ROOT / 'baseline_009'
LABEL = 'AUTHORED_HTTP_FIXTURES_NO_PROVIDER_OBSERVATIONS'
HTTPS_LABEL = 'AUTHORED_HTTPS_WORKER_FIXTURES'
for path in (BASE / 'candidate', BASE / 'frozen', BASE / 'frozen' / 'parent_v2'):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

