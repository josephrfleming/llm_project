"""Read-only access to finalized Phase 11C indexes, preserving historical bytes."""
import sqlite3
from pathlib import Path
from evidence_first_soc.zeek_native.layer import SourceIndex
from evidence_first_soc.zeek_native.contract import VERSION

class FrozenSourceIndex(SourceIndex):
    def __init__(self,path):
        self.db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro',uri=True)
        try:
            assert self.db.execute("SELECT value FROM metadata WHERE key='version'").fetchone()==(VERSION,)
            assert self.db.execute("SELECT value FROM metadata WHERE key='snapshot'").fetchone()
        except Exception:
            self.db.close()
            raise ValueError('unsupported or unfinalized source index') from None
