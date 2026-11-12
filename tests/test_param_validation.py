"""Hostile arguments against every registered tool, through FastMCP's in-process client.

The tool list comes from ``list_tools()``, so a new tool is covered without editing this file.
Each call must come back as a result or a structured tool error, never an unhandled exception,
and no statement may carry hostile text as raw SQL: a hostile value is either a bound parameter
or a backtick-quoted identifier built by ``quote_ident``.
"""

from __future__ import annotations

import contextlib
import functools
import inspect
import re
import time
from typing import Any

import pytest
from fastmcp import Client

from mcp_mysql_ops import server, tools as tools_module
from mcp_mysql_ops.collectors.roles import quote_ident
from mcp_mysql_ops.db import Settings, check_read_only
from tests.fakes import MYSQL84, FakeSession
from tests.test_output_bounds import _COLUMNS, WideRow

LONG = "x" * 5000
INJECTION = "x'; DROP TABLE t; --"

HOSTILE: dict[str, list[Any]] = {
    "limit": [-1, 0, 10**12],
    "max_findings_per_target": [-5, 10**9],
    "schema": ["", LONG, "db%", "d_b*", "db`; DROP TABLE t;--", INJECTION, "a\x00b"],
    "table": ["", LONG, "t%", "t*", "t`; DROP TABLE t;--", INJECTION, "a\nb"],
    "target": ["no-such-target", "", LONG, "../etc/passwd", INJECTION],
    "digest": ["", LONG, "zz%", INJECTION],
    "pid": [-1, 0, 10**15],
}
BENIGN: dict[str, Any] = {
    "pid": 1,
    "code": "backup_no_pitr",
    "table": "t",
    "schema": "db",
    "digest": "a" * 32,
    "operation": "add_index",
    "schema_a": "db",
    "schema_b": "db2",
}
_PY_ERRORS = re.compile(
    r"Traceback|KeyError|TypeError|AttributeError|IndexError|AssertionError|NameError|"
    r"ZeroDivisionError|object has no attribute|not subscriptable|unexpected SQL",
)


class _Fake(FakeSession):
    """Answers every statement; records SQL. ``wide`` makes each row carry every column."""

    def __init__(self, log: list[tuple[str, Any]], wide: bool):
        super().__init__(MYSQL84, [(".", [])])
        self.log, self.wide = log, wide

    def all(self, sql, args=None):
        check_read_only(sql)
        self.log.append((sql, args))
        if not self.wide:
            return []
        return [WideRow.fromkeys(_COLUMNS, "1") for _ in range(3)]

    def scalar(self, sql, args=None):
        check_read_only(sql)
        self.log.append((sql, args))
        return 1

    def one(self, sql, args=None):
        rows = self.all(sql, args)
        return rows[0] if rows else {}


@pytest.fixture(params=[False, True], ids=["empty-rows", "wide-rows"])
def log(request, monkeypatch):
    calls: list[tuple[str, Any]] = []

    @contextlib.contextmanager
    def opener(settings):
        yield _Fake(calls, request.param)

    monkeypatch.setattr(server, "open_session", opener)
    monkeypatch.setattr(time, "sleep", lambda _s: None)
    for name, fn in vars(tools_module).items():  # sampling tools default to a real time.sleep
        if inspect.isfunction(fn) and "sleep" in inspect.signature(fn).parameters:
            monkeypatch.setattr(
                tools_module,
                name,
                functools.partial(fn, sleep=lambda _s: None, clock=time.monotonic),
            )
    server.set_settings(Settings(host="h", port=1, user="u", password="pw-secret-1"))
    yield calls
    server.set_settings(None)


def _raw_hostile(sql: str, value: str) -> bool:
    """True when ``value`` sits in the statement text other than as a quoted identifier."""
    if not value or value not in sql:
        return False
    try:
        quoted = quote_ident(value)
    except ValueError:
        return True
    return value in sql.replace(quoted, "")


@pytest.mark.slow
async def test_hostile_arguments_never_escape_as_exceptions_or_raw_sql(log):
    async with Client(server.mcp) as client:
        tools = await client.list_tools()
        assert len(tools) >= 41
        problems: list[str] = []
        for tool in tools:
            props = tool.input_schema.get("properties", {})
            base = {k: v for k, v in BENIGN.items() if k in props}
            for param, values in HOSTILE.items():
                if param not in props:
                    continue
                for value in values:
                    log.clear()
                    args = {**base, param: value}
                    where = f"{tool.name}({param}={str(value)[:30]!r})"
                    try:
                        result = await client.call_tool(tool.name, args, raise_on_error=False)
                    except Exception as exc:  # transport-level failure is also a bug
                        problems.append(f"{where}: raised {type(exc).__name__}: {exc}")
                        continue
                    if result.is_error:
                        text = " ".join(getattr(c, "text", "") for c in result.content)
                        if _PY_ERRORS.search(text) or text.startswith("Error calling tool"):
                            problems.append(f"{where}: unstructured error: {text[:160]}")
                    if isinstance(value, str):
                        for sql, _ in log:
                            if _raw_hostile(sql, value):
                                problems.append(f"{where}: raw text in SQL: {sql[:120]!r}")
    assert not problems, "\n".join(problems)


async def test_unknown_target_is_a_structured_error(log):
    async with Client(server.mcp) as client:
        for tool in await client.list_tools():
            if "target" not in tool.input_schema.get("properties", {}):
                continue
            base = {k: v for k, v in BENIGN.items() if k in tool.input_schema["properties"]}
            result = await client.call_tool(
                tool.name, {**base, "target": "no-such-target"}, raise_on_error=False
            )
            if tool.name in {"fleet_overview", "config_drift", "schema_diff"}:
                continue  # these take target lists and report per target
            assert result.is_error, tool.name
            assert "unknown target" in " ".join(getattr(c, "text", "") for c in result.content)
            assert log == [], f"{tool.name} reached the database for an unknown target"


def test_every_tool_with_a_target_parameter_passes_it_on():
    """A tool that accepts ``target`` but never forwards it would query the default server."""
    import ast
    from pathlib import Path

    missing = []
    for path in sorted(Path(server.__file__).parent.glob("*.py")):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.FunctionDef) and any(a.arg == "target" for a in node.args.args):
                used = [
                    n
                    for n in ast.walk(node)
                    if isinstance(n, ast.Name) and n.id == "target" and isinstance(n.ctx, ast.Load)
                ]
                if not used:
                    missing.append(node.name)
    assert not missing, f"tools ignore their target argument: {missing}"
