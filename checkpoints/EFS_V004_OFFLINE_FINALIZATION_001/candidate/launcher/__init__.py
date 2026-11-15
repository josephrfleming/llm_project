"""Source-separated single-use launcher. Importing never authorizes or dispatches."""
from pathlib import Path
import sys
ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / 'vendor' / 'bridge_v002'
VERSION = '4.0.0-offline-candidate.1'
LIVE = 'AUTHORIZED_LIVE_PROVIDER_WITH_SYNTHETIC_CASE'
OFFLINE = 'AUTHORED_HTTPS_WORKER_FIXTURES'
EXERCISE = 'EFS_V004_PROSPECTIVE_DISABLED_001'
if str(VENDOR) not in sys.path:
    sys.path.insert(0, str(VENDOR))
