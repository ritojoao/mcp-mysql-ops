"""Release hygiene: changelog and package version agree."""

from __future__ import annotations

import re
from pathlib import Path

from mcp_mysql_ops import __version__

ROOT = Path(__file__).resolve().parent.parent


def _changelog() -> str:
    return (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


def test_changelog_top_version_equals_package_version():
    versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\]", _changelog(), re.M)
    assert versions and versions[0] == __version__


def test_changelog_unreleased_is_empty_after_release():
    body = _changelog().split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
    assert body.strip() == ""


def test_changelog_compare_links_cover_the_version():
    text = _changelog()
    assert f"[{__version__}]: " in text and "[Unreleased]: " in text
