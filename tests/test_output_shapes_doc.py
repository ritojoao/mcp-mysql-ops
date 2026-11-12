"""docs/output-shapes.md is generated from the fake-driven tool results and must stay current."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "output-shapes.md"


def _gen():
    spec = importlib.util.spec_from_file_location(
        "gen_output_shapes", ROOT / "scripts" / "gen_output_shapes.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_checked_in_doc_equals_regenerated_doc():
    gen = _gen()
    assert DOC.read_text(encoding="utf-8") == gen.render(), (
        "run: uv run python -I scripts/gen_output_shapes.py"
    )


def test_every_registered_tool_appears_in_the_doc():
    gen = _gen()
    text = DOC.read_text(encoding="utf-8")
    tools = gen.registered_tools()
    assert len(tools) >= 40
    missing = [t for t in tools if f"\n## {t}\n" not in text]
    assert not missing, missing


def test_most_tools_have_a_recorded_shape():
    shapes = _gen().collect()
    unrecorded = sorted(k for k, v in shapes.items() if v is None)
    assert len(unrecorded) <= 3, unrecorded  # a fixture exists for (nearly) every tool


def test_golden_snapshot_tools_match_the_doc_keys():
    import json

    gen = _gen()
    shapes = gen.collect()
    for path in (ROOT / "tests" / "golden").glob("*.json"):
        golden = json.loads(path.read_text(encoding="utf-8"))
        current = shapes[golden["tool"]]
        assert current is not None
        # the doc may lack keys that need richer data than this fixture, but never retype one
        for key, kind in current["keys"].items():
            if key in golden["keys"] and "null" not in (kind, golden["keys"][key]):
                assert golden["keys"][key] == kind, (golden["tool"], key)
