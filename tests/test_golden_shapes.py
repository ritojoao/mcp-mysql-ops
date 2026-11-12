"""Output contract: key-shape snapshots of five tools, built from the existing fake sessions.

``tests/golden/<tool>.json`` records the top-level keys and their JSON types and the keys of one
``findings[]`` item. Adding a key is always fine. Removing a key or changing its type fails the
test unless the CHANGELOG ``### Changed`` entries under ``[Unreleased]`` mention the tool by name
(a release cut empties Unreleased, so the snapshot must be refreshed by then). Refresh the
snapshots with ``UPDATE_GOLDEN=1 uv run python -I -m pytest -q tests/test_golden_shapes.py``.
Policy text: docs/tools.md, "Output stability".
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import Settings
from tests import test_failover_readiness as fr
from tests.fakes import PROFILES, profile_session
from tests.test_round6 import td_session

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path(__file__).resolve().parent / "golden"
REQUIRED_FINDING_KEYS = {"id", "severity", "area", "title", "detail", "recommendation"}
SEVERITIES = {"critical", "warning", "info"}
_PROFILE = next(p for p in PROFILES if p.id == "mysql-8.0.36")


def type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int | float):
        return "number"
    if isinstance(value, str):
        return "str"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    return type(value).__name__


def shape(result: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"keys": {k: type_name(v) for k, v in sorted(result.items())}}
    items = [f for f in result.get("findings") or [] if isinstance(f, dict)]
    if items:
        merged: dict[str, str] = {}
        for f in items:
            for k, v in f.items():
                if merged.get(k, "null") == "null":
                    merged[k] = type_name(v)
        out["finding_keys"] = dict(sorted(merged.items()))
    return out


def _failover_source(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    monkeypatch.setattr(fr.failover, "replication_status", lambda s, include_raw=False: s.res)
    monkeypatch.setattr(
        fr.failover, "_processlist_table", lambda s: "information_schema.PROCESSLIST"
    )
    good = fr._res(server_id="2", gtid_mode="ON", gtid_executed=f"{fr.UUID}:1-100")
    behind = fr._res(server_id="3", gtid_mode="ON", gtid_executed=f"{fr.UUID}:1-90", lag=5)
    settings, opener = fr._fleet(
        {"good": fr._session(fr.MYSQL84, good), "behind": fr._session(fr.MYSQL84, behind)}
    )
    src = fr._source([("2", "good"), ("3", "behind")])
    assert isinstance(settings, Settings)
    return tools.failover_readiness(src, settings=settings, source_name="default", opener=opener)


def _calls(monkeypatch: pytest.MonkeyPatch) -> dict[str, Callable[[], dict[str, Any]]]:
    return {
        "health_check": lambda: tools.health_check(profile_session(_PROFILE), budget_seconds=0),
        "replication_status": lambda: tools.replication_status(profile_session(_PROFILE)),
        "config_review": lambda: tools.config_review(profile_session(_PROFILE)),
        "table_detail": lambda: tools.table_detail(td_session(), "app", "orders"),
        "failover_readiness": lambda: _failover_source(monkeypatch),
    }


FINDINGS_ALWAYS = {"health_check", "config_review", "failover_readiness"}
TOOLS = [
    "health_check",
    "replication_status",
    "config_review",
    "table_detail",
    "failover_readiness",
]


def _changed_text() -> str:
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    body = text.split("## [Unreleased]", 1)[1].split("\n## [", 1)[0]
    m = re.search(r"^### Changed\n(.*?)(?=^### |\Z)", body, re.S | re.M)
    return m.group(1) if m else ""


def diff_shapes(old: dict[str, Any], new: dict[str, Any]) -> list[str]:
    """Removed or retyped keys, old versus new. A ``null`` on either side is compatible."""
    problems: list[str] = []
    for section in ("keys", "finding_keys"):
        before, after = old.get(section) or {}, new.get(section) or {}
        for key, kind in before.items():
            if key not in after:
                problems.append(f"{section}.{key} removed")
            elif "null" not in (kind, after[key]) and kind != after[key]:
                problems.append(f"{section}.{key} retyped {kind} -> {after[key]}")
    return problems


@pytest.mark.parametrize("tool", TOOLS)
def test_output_shape_matches_golden(tool, monkeypatch):
    result = _calls(monkeypatch)[tool]()
    assert isinstance(result, dict)
    json.dumps(result, default=str)
    new = shape(result)
    path = GOLDEN / f"{tool}.json"
    if os.environ.get("UPDATE_GOLDEN") == "1":
        GOLDEN.mkdir(exist_ok=True)
        path.write_text(json.dumps({"tool": tool, **new}, indent=2) + "\n", encoding="utf-8")
    old = json.loads(path.read_text(encoding="utf-8"))
    problems = diff_shapes(old, new)
    if problems:
        assert re.search(rf"`?{re.escape(tool)}`?", _changed_text()), (
            f"{tool} output contract changed ({'; '.join(problems)}) without a CHANGELOG "
            f"'### Changed' entry under [Unreleased] that names the tool"
        )


@pytest.mark.parametrize("tool", TOOLS)
def test_findings_carry_the_required_fields(tool, monkeypatch):
    result = _calls(monkeypatch)[tool]()
    findings = result.get("findings", [])  # replication_status / table_detail add it when firing
    if tool == "table_detail":  # findings are grouped by topic in a dict, not a flat list
        assert isinstance(findings, dict)
        return
    assert isinstance(findings, list)
    if tool in FINDINGS_ALWAYS:
        assert findings, f"{tool} fake session produced no findings to check"
    for f in findings:
        assert REQUIRED_FINDING_KEYS <= set(f), f
        assert f["severity"] in SEVERITIES
        assert all(isinstance(f[k], str) for k in REQUIRED_FINDING_KEYS)


def test_snapshot_set_is_exactly_the_five_tools():
    assert sorted(p.stem for p in GOLDEN.glob("*.json")) == sorted(TOOLS)


def test_diff_detects_removed_and_retyped_keys():
    old = {"keys": {"a": "str", "b": "list", "c": "null"}, "finding_keys": {"id": "str"}}
    grown = {
        "keys": {"a": "str", "b": "list", "c": "dict", "d": "str"},
        "finding_keys": {"id": "str"},
    }
    assert diff_shapes(old, grown) == []
    assert diff_shapes(old, {"keys": {"a": "str", "c": "str"}, "finding_keys": {}}) == [
        "keys.b removed",
        "finding_keys.id removed",
    ]
    retyped = {"keys": {"a": "list", "b": "list", "c": "null"}, "finding_keys": {"id": "str"}}
    assert diff_shapes(old, retyped) == ["keys.a retyped str -> list"]
