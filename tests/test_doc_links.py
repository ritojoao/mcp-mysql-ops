"""Relative links and anchors in the README and docs/ must resolve."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)\)")


def _slug(heading: str) -> str:
    text = re.sub(r"[`*_]", "", heading.strip().lower())
    text = re.sub(r"[^\w\s-]", "", text)
    return re.sub(r"\s", "-", text)


def _anchors(path: Path) -> set[str]:
    in_fence = False
    out: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("```"):
            in_fence = not in_fence
        elif not in_fence and (m := re.match(r"#{1,6}\s+(.*)", line)):
            out.add(_slug(m.group(1)))
    return out


def _links(path: Path) -> list[str]:
    text = re.sub(r"```.*?```", "", path.read_text(encoding="utf-8"), flags=re.S)
    return LINK.findall(text)


def test_docs_exist():
    names = {p.name for p in DOCS}
    assert {"README.md", "tools.md", "configuration.md"} <= names


@pytest.mark.parametrize("doc", DOCS, ids=lambda p: p.name)
def test_relative_links_resolve(doc: Path):
    bad: list[str] = []
    for link in _links(doc):
        if re.match(r"[a-z][a-z0-9+.-]*:", link):  # http, https, mailto
            continue
        target, _, anchor = link.partition("#")
        dest = doc if not target else (doc.parent / target).resolve()
        if not dest.exists():
            bad.append(f"{link}: file not found")
        elif anchor and dest.suffix == ".md" and anchor not in _anchors(dest):
            bad.append(f"{link}: no such heading")
    assert not bad, f"{doc.name}: " + "; ".join(bad)
