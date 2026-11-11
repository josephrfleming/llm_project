"""Read-only verification; never authenticates, binds, or creates sessions."""
import sys
from scripts.phase12e import protocol as p
from evidence_first_soc.zeek_detection.rules import frozen_hash
from evidence_first_soc.smoke_gate.protocol import verify


def main():
    if len(sys.argv) != 2:
        raise SystemExit('Expected separately authorized protocol hash')
    assert frozen_hash() == p.RULE_HASH
    verify(p.ROOT)
    print(p.verify(sys.argv[1], installed=True))


if __name__ == '__main__':
    main()
