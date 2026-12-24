"""Regressions for the test script, the auth dependencies and the contributor docs."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "test-docker.sh"


def _run_script(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run test-docker.sh with fake `docker` and `uv` binaries; return it and the docker calls."""
    bash = shutil.which("bash")
    if os.name != "posix" or bash is None:
        pytest.skip("needs a POSIX shell")
    log = tmp_path / "docker.log"
    fakes = {"docker": f'#!/bin/sh\necho "$*" >> "{log}"\n', "uv": "#!/bin/sh\nexit 0\n"}
    for name, body in fakes.items():
        (tmp_path / name).write_text(body, encoding="utf-8")
        (tmp_path / name).chmod(0o755)
    proc = subprocess.run(
        [bash, str(SCRIPT)],
        env={"PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}", "FSTRIM": "0", **env},
        capture_output=True,
        text=True,
        timeout=60,
    )
    return proc, log.read_text(encoding="utf-8").splitlines() if log.exists() else []


def test_script_removes_its_own_containers_and_prunes_nothing(tmp_path: Path) -> None:
    proc, calls = _run_script(tmp_path, MIN_FREE_GB="0")
    assert proc.returncode == 0, proc.stderr
    assert "rm -f prova-mysql-ops-src prova-mysql-ops-rep" in calls
    assert not [c for c in calls if "prune" in c]


def test_disk_preflight_applies_without_free_path(tmp_path: Path) -> None:
    proc, calls = _run_script(tmp_path, MIN_FREE_GB="1000000")
    assert proc.returncode == 3, proc.stderr
    assert "need MIN_FREE_GB=1000000" in proc.stderr
    assert not [c for c in calls if c.startswith("run ")]


def test_disk_preflight_says_when_it_is_skipped(tmp_path: Path) -> None:
    proc, _ = _run_script(tmp_path, MIN_FREE_GB="1", FREE_PATH=str(tmp_path / "absent"))
    assert proc.returncode == 0, proc.stderr
    assert "skipping disk preflight" in proc.stderr


def test_optional_auth_plugins_can_run() -> None:
    """MariaDB ed25519 needs PyNaCl; caching_sha2_password full auth needs cryptography."""
    import cryptography  # noqa: F401
    import nacl.bindings  # noqa: F401
    from pymysql import _auth

    assert len(_auth.ed25519_password(b"secret", b"s" * 32)) == 64


def test_project_declares_the_auth_extras() -> None:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"pymysql[ed25519,rsa]>=' in text
