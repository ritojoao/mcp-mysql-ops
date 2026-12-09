"""Shell scripts that the docs say to run directly must keep the executable bit."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DIRECT_SCRIPTS = ["scripts/test-docker.sh", "scripts/record-fixtures.sh"]


@pytest.mark.parametrize("rel", DIRECT_SCRIPTS)
def test_direct_script_is_executable(rel: str) -> None:
    path = ROOT / rel
    assert path.is_file(), f"{rel} is missing"
    assert os.access(path, os.X_OK), f"{rel} must be executable (chmod +x, git mode 100755)"
