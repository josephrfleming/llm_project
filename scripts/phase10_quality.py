"""Use the exact Phase-8 equivalence/quality harness, with isolated output only."""
import phase8_evaluate as harness
from phase10_baseline import OUT

def main():
    # Its read/write helper closes over Phase-8 OUT; replace writes only.
    # Baseline input remains the frozen Phase-8 manifest, never rewritten.
    target=OUT/'quality';target.mkdir(exist_ok=True)
    def write(name,data):
        import json
        (target/name).write_text(json.dumps(data,sort_keys=True,indent=2)+'\n')
    harness.write=write
    harness.main()
if __name__=='__main__':main()
