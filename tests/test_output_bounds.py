"""Output bounds: every tool stays inside MCP_MAX_RESPONSE_KB and every `limit` has a cap.

Each registered tool runs through the server layer on a session that answers every query with
hundreds of wide rows. The response must fit the budget and say so when it was cut, and a
`limit` of a billion must reach the database as no more than the documented cap.
"""

from __future__ import annotations

import contextlib
import re
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client

from mcp_mysql_ops import server
from mcp_mysql_ops.budget import _longest_list, json_size, trim_to_budget
from mcp_mysql_ops.db import Settings
from tests.fakes import MYSQL84, FakeSession

ROOT = Path(__file__).resolve().parent.parent
BUDGET_KB = 16
ROWS = 100
HUGE_LIMIT = 10**9

# Documented caps (docs/tools.md, "Output limits"): tool -> (parameter, default, cap).
CAPS: dict[str, tuple[str, int, int]] = {
    "connection_summary": ("limit", 50, 1000),
    "variables": ("limit", 200, 2000),
    "processlist": ("limit", 50, 1000),
    "client_activity": ("limit", 20, 200),
    "account_workload": ("limit", 20, 200),
    "slow_log": ("limit", 50, 500),
    "long_transactions": ("limit", 50, 1000),
    "lock_waits": ("limit", 50, 1000),
    "top_queries": ("limit", 10, 200),
    "query_review": ("limit", 20, 200),
    "index_advice": ("limit", 10, 25),
    "error_log": ("limit", 50, 500),
    "binlog_events": ("limit", 50, 200),
    "workload_sample": ("limit", 20, 200),
    "memory_usage": ("limit", 20, 200),
    "io_hotspots": ("limit", 20, 200),
    "table_sizes": ("limit", 20, 1000),
    "index_sizes": ("limit", 30, 1000),
    "unused_indexes": ("limit", 50, 1000),
    "schema_review": ("limit", 200, 1000),
    "fleet_overview": ("max_findings_per_target", 5, 50),
}

# Tools one fake session cannot drive: they compose many collectors or need several targets.
# Their result still goes through trim_to_budget (test_run_trims_any_result).
NOT_DRIVEN = {
    "health_check",
    "access_check",
    "list_targets",
    "fleet_overview",
    "config_drift",
    "schema_diff",
}

# `limit` is applied in Python to a fixed-size fetch, so it is not a SQL bound.
IN_MEMORY = {
    "query_review",
    "workload_sample",
    "schema_review",
    "account_workload",
    "unused_indexes",
    "variables",
}

# These fetch one row above the cap to tell whether more exist.
FETCH_ONE_MORE = {"connection_summary"}

ARGS: dict[str, Any] = {
    "pid": 1,
    "code": "backup_no_pitr",
    "table": "t",
    "schema": "db",
    "digest": "a" * 32,
    "operation": "add_index",
}

# A few columns so rows passed through unchanged are not empty; every other column the code
# reads is answered by WideRow.__missing__.
_COLUMNS = ("Id", "User", "Host", "db", "Command", "Time", "State", "Info", "name", "value")


class WideRow(dict):
    """A row that has every column the code reads, and answers any other column too."""

    def __missing__(self, key: str) -> str:
        return "1234"

    def get(self, key: str, default: Any = None) -> Any:
        return self[key]


class HugeSession(FakeSession):
    def __init__(self, log: list[tuple[str, Any]]):
        super().__init__(MYSQL84)
        self.log = log

    def all(self, sql, args=None):
        self.log.append((sql, args))
        return [WideRow.fromkeys(_COLUMNS, "1234") for _ in range(ROWS)]

    def one(self, sql, args=None):
        row = self.all(sql, args)[0]
        if "log_output" in sql:  # slow_log checks the log goes to a table first
            row.update(log_output="TABLE", slow_query_log="ON")
        return row

    def scalar(self, sql, args=None):
        self.log.append((sql, args))
        return 1


@pytest.fixture
def huge(monkeypatch):
    log: list[tuple[str, Any]] = []

    @contextlib.contextmanager
    def opener(settings):
        yield HugeSession(log)

    monkeypatch.setattr(server, "open_session", opener)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    server.set_settings(Settings(host="h", port=1, user="u", password="pw-secret-1"))
    yield log
    server.set_settings(None)


def _ints(log: list[tuple[str, Any]]) -> list[int]:
    """Every integer the statements carry: bound parameters and LIMIT literals."""
    found: list[int] = []
    for sql, args in log:
        found += [a for a in (args or ()) if isinstance(a, int) and not isinstance(a, bool)]
        found += [int(n) for n in re.findall(r"\bLIMIT\s+(\d+)", sql, re.I)]
    return found


async def _call(name: str, **extra: Any) -> dict[str, Any]:
    async with Client(server.mcp) as client:
        listed = {t.name: t for t in await client.list_tools()}
        props = listed[name].input_schema.get("properties", {})
        args = {k: v for k, v in ARGS.items() if k in props} | extra
        result = await client.call_tool(name, args)
        return result.structured_content


async def _registered() -> list[str]:
    async with Client(server.mcp) as client:
        return sorted(t.name for t in await client.list_tools())


async def test_every_limit_argument_has_a_documented_cap():
    names = set(await _registered())
    assert set(CAPS) <= names
    async with Client(server.mcp) as client:
        for tool in await client.list_tools():
            if "limit" in tool.input_schema.get("properties", {}):
                assert tool.name in CAPS, f"{tool.name} has a limit but no documented cap"


@pytest.mark.slow
async def test_each_tool_response_fits_the_budget_with_a_marker(huge, monkeypatch):
    names = [n for n in await _registered() if n not in NOT_DRIVEN]
    assert len(names) > 25
    for name in names:
        monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "0")
        raw = await _call(name)
        monkeypatch.setenv("MCP_MAX_RESPONSE_KB", str(BUDGET_KB))
        out = await _call(name)
        assert json_size(out) <= BUDGET_KB * 1024, f"{name} exceeds the budget"
        if json_size(raw) > BUDGET_KB * 1024:
            assert "response_truncated" in out, f"{name} was cut without a marker"
            assert out["response_truncated"]["limit_kb"] == BUDGET_KB


@pytest.mark.slow
async def test_limit_above_the_cap_never_reaches_the_database(huge, monkeypatch):
    for name, (param, _default, cap) in CAPS.items():
        if name in NOT_DRIVEN:
            continue
        huge.clear()
        if name in IN_MEMORY:
            # limit trims a fixed-size fetch in Python: feed it more rows than the cap
            monkeypatch.setattr(sys.modules[__name__], "ROWS", cap + 50)
            out = await _call(name, **{param: HUGE_LIMIT})
            longest = _longest_list(out)
            assert longest is None or longest[0] <= cap, f"{name}: a list of {longest[0]} items"
            assert HUGE_LIMIT not in _ints(huge)
            continue
        await _call(name, **{param: HUGE_LIMIT})
        ints = _ints(huge)
        assert HUGE_LIMIT not in ints, f"{name}: {param} is passed through unbounded"
        bound = cap + 1 if name in FETCH_ONE_MORE else cap
        assert bound in ints, f"{name}: {param} not clamped to the cap {cap}: {sorted(set(ints))}"


@pytest.mark.slow
async def test_limit_below_one_is_clamped(huge):
    for name, (param, _default, _cap) in CAPS.items():
        if name in NOT_DRIVEN:
            continue
        huge.clear()
        await _call(name, **{param: -7})
        assert -7 not in _ints(huge), f"{name}: {param}=-7 reaches the database"


def test_fleet_overview_caps_findings_per_target():
    from mcp_mysql_ops.collectors import fleet

    src = (ROOT / "src/mcp_mysql_ops/collectors/fleet.py").read_text(encoding="utf-8")
    assert "clamp(max_findings_per_target, 1, 50)" in src
    assert fleet.DEFAULT_MAX_FINDINGS_PER_TARGET == CAPS["fleet_overview"][1]


def test_run_trims_any_result(huge, monkeypatch):
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", str(BUDGET_KB))
    big = {"rows": [{"c": "x" * 100} for _ in range(5000)]}
    out = server.run(lambda s: big)
    assert json_size(out) <= BUDGET_KB * 1024
    assert out["response_truncated"]["trimmed_paths"] == ["rows"]
    assert out["rows"] and out["truncated"] is True


def test_trim_returns_over_limit_result_when_no_list_can_shrink():
    big = {
        "findings": [{"id": "a", "detail": "x" * 5000} for _ in range(10)],
        "blob": "y" * 3000,
    }
    out = trim_to_budget(big, 1)
    assert json_size(out) > 1024
    assert out["response_truncated"]["items_kept"] == {"findings": {"kept": 1, "of": 10}}
    assert out["findings"] == big["findings"][:1]
    assert out["truncated"] is True
    assert out["blob"] == big["blob"]


# --- the audit itself must be able to fail -------------------------------------------------


def _limit_violation(fn: Any, cap: int) -> str | None:
    """What the limit test does, for any tool function: None when it is capped."""
    log: list[tuple[str, Any]] = []
    fn(HugeSession(log), limit=HUGE_LIMIT)
    ints = _ints(log)
    if HUGE_LIMIT in ints or cap not in ints:
        return f"limit not clamped to {cap}: {sorted(set(ints))}"
    return None


def uncapped_tool(s, limit: int = 10):
    return {"rows": s.all("SELECT * FROM t LIMIT %s", [limit])}


def capped_tool(s, limit: int = 10):
    return {"rows": s.all("SELECT * FROM t LIMIT %s", [max(1, min(limit, 200))])}


def test_audit_flags_a_deliberately_uncapped_tool():
    assert _limit_violation(uncapped_tool, 200) is not None
    assert _limit_violation(capped_tool, 200) is None


def test_audit_flags_a_result_that_skipped_the_budget():
    big = {"rows": [{"c": "x" * 100} for _ in range(5000)]}
    assert json_size(big) > BUDGET_KB * 1024 and "response_truncated" not in big
    assert "response_truncated" in trim_to_budget(big, BUDGET_KB)


# --- documentation -------------------------------------------------------------------------


def test_docs_list_every_cap():
    text = (ROOT / "docs" / "tools.md").read_text(encoding="utf-8")
    assert "## Output limits" in text
    section = text.split("## Output limits", 1)[1].split("\n## ", 1)[0]
    assert "MCP_MAX_RESPONSE_KB" in section
    for name, (param, default, cap) in CAPS.items():
        row = re.search(rf"^\| `{name}` \| `{param}` \| {default} \| {cap} \|", section, re.M)
        assert row, f"docs/tools.md Output limits has no row for {name} ({param} {default}/{cap})"
