from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def sample_log_path():
    return SAMPLES / "auth_sample.log"


@pytest.fixture
def classic_log_path():
    return SAMPLES / "auth_classic_format.log"
