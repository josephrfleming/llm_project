from pathlib import Path
import pytest
from evidence_first_soc.storage import Store

@pytest.fixture
def store(tmp_path):
    return Store(tmp_path / "data")

@pytest.fixture
def fixtures():
    return Path(__file__).parent / "fixtures"
