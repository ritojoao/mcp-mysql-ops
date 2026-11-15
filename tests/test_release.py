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


def test_unreleased_may_hold_notes_but_never_the_released_version():
    """Notes for the next release may pile up under Unreleased before a bump; the top dated
    section must be the package version, and Unreleased must not repeat its heading."""
    text = _changelog()
    body = text.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
    assert f"## [{__version__}]" not in body
    top = re.search(r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})", text, re.M)
    assert top and top.group(1) == __version__


def test_changelog_has_a_verified_section_for_the_version():
    section = _changelog().split(f"## [{__version__}]", 1)[1].split("\n## [", 1)[0]
    assert "### Verified" in section


def test_changelog_compare_links_cover_the_version():
    text = _changelog()
    assert f"[{__version__}]: " in text and "[Unreleased]: " in text
    assert f"/compare/v{__version__}...HEAD" in text


def test_server_json_version_equals_package_version():
    import json
    from pathlib import Path

    data = json.loads((Path(__file__).resolve().parent.parent / "server.json").read_text("utf-8"))
    assert data["version"] == __version__
    assert all(p["version"] == __version__ for p in data["packages"])
