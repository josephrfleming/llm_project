"""Actual child-process exits at fixed offline commit boundaries, for tests."""
from pathlib import Path
import os
import sys
sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from efs_bridge import engine, fixtures, wire

def main():
    event = sys.argv[1]
    if event not in ('INTENT','DISPATCH','HTTP','RECEIPT','FINAL'):
        raise ValueError('FIXED_CRASH_BOUNDARY_REQUIRED')
    output = Path(sys.argv[2])
    cell, exchanges = fixtures.fixture('write_RAW')
    def hook(kind, record):
        if kind == event:
            os._exit(73)
    engine.run([cell], wire.LiteralHTTPTransport(exchanges), output, hook=hook)
    raise AssertionError('CRASH_BOUNDARY_NOT_REACHED')

if __name__ == '__main__':
    main()
