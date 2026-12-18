from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def fixtures_dir() -> Path:
    return ROOT / "tests" / "dev" / "fixtures"


@pytest.fixture
def policy_path() -> Path:
    return ROOT / "config" / "policy.json"
