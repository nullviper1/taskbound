import pytest

from scripts.rig import rig


@pytest.fixture
def lab(tmp_path):
    with rig(tmp_path) as r:
        yield r
