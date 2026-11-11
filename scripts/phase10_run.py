"""Sequential offline evaluation avoids benchmark contention."""
import subprocess,sys
from pathlib import Path
for script in ['phase10_evaluate','phase10_quality','phase10_benchmark','phase10_pipeline']:
    with Path('build/phase10',script+'.log').open('w') as log:
        subprocess.run([sys.executable,'scripts/'+script+'.py'],stdout=log,stderr=subprocess.STDOUT,check=True)
    print(script,'PASS',flush=True)
