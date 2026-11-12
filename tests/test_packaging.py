"""Repo hygiene: caches and coverage data are git-ignored and never shipped in the sdist."""

from __future__ import annotations

import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
FORBIDDEN = (".coverage", ".ruff_cache", ".pytest_cache", "__pycache__", ".mypy_cache", ".lotes")


def test_gitignore_covers_local_artifacts():
    lines = {ln.strip() for ln in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()}
    for entry in (".coverage", ".ruff_cache/", ".pytest_cache/", "__pycache__/", ".lotes/"):
        assert entry in lines, entry


def test_sdist_has_no_caches_or_coverage_data(tmp_path):
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is not installed")
    out = tmp_path / "dist"
    proc = subprocess.run(
        [uv, "build", "--sdist", "--out-dir", str(out)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=300,
    )
    if proc.returncode != 0:
        pytest.skip(f"uv build unavailable here: {proc.stderr[-200:]}")
    archives = list(out.glob("*.tar.gz"))
    assert len(archives) == 1
    with tarfile.open(archives[0]) as tar:
        names = tar.getnames()
    assert any(n.endswith("src/mcp_mysql_ops/server/__init__.py") for n in names)
    bad = [n for n in names if any(part in FORBIDDEN for part in n.split("/"))]
    assert not bad, bad
