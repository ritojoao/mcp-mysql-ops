"""Contract every registered tool must meet: read-only annotations, documented parameters,
a row bound (or a stated reason for none) and README / docs/tools.md names that match."""

from __future__ import annotations

import re

import pytest
from fastmcp import Client

from mcp_mysql_ops.server import READ_ONLY, mcp
from tests.test_output_bounds import CAPS
from tests.test_server import DOCS_TOOLS, README, _readme_tool_names

BOUND_PARAMS = ("limit", "max_findings_per_target")

# Tools without a row-count parameter, and why their output is still bounded.
UNBOUNDED_OK = {
    "list_targets": "one row per configured target",
    "health_check": "fixed sections; findings capped by min_severity and the response budget",
    "config_drift": "fixed variable list per target pair",
    "schema_diff": "capped by MYSQL_SCHEMA_SCAN_LIMIT and the response budget",
    "upgrade_check": "fixed rule list",
    "config_review": "fixed rule list",
    "perf_schema_readiness": "fixed instrument groups and consumers",
    "server_info": "fixed fields",
    "server_status": "fixed counters",
    "connection_summary": "aggregates by user and host, capped in SQL",
    "session_detail": "one pid, fixed sections",
    "status_sample": "fixed counter list",
    "ddl_progress": "only in-flight DDL, a handful of rows",
    "ddl_advice": "one table, fixed advice fields",
    "cluster_status": "one row per cluster member",
    "backup_readiness": "fixed checks",
    "failover_readiness": "at most 10 replicas (MAX_REPLICAS) with 11 fixed checks each",
    "access_check": "one row per configured target",
    "explain_finding": "one catalog entry",
    "replication_status": "one row per channel or replica",
    "innodb_status": "fixed sections of one statement",
    "deadlock_analysis": "the latest detected deadlock only",
    "innodb_metrics": "fixed metric list",
    "table_detail": "one table; partition list capped by PARTITION_DETAIL_LIMIT",
    "explain_digest": "one digest",
    "digest_detail": "one digest; at most 50 schema rows and 500 histogram buckets",
    "variables": "name filter required, response budget applies",
    "users": "capped in SQL and by the response budget",
}


async def _tools():
    async with Client(mcp) as client:
        return {t.name: t for t in await client.list_tools()}


async def test_every_tool_is_read_only_annotated():
    for name, tool in (await _tools()).items():
        ann = tool.annotations
        assert ann is not None, name
        assert ann.read_only_hint is True, name
        assert ann.destructive_hint is False, name
        assert ann.idempotent_hint is True, name
    assert READ_ONLY["readOnlyHint"] is True


async def test_every_parameter_is_documented():
    undocumented = []
    for name, tool in (await _tools()).items():
        text = tool.description or ""
        for param, spec in tool.input_schema.get("properties", {}).items():
            if spec.get("description") or re.search(rf"\b{re.escape(param)}\b", text):
                continue
            undocumented.append(f"{name}.{param}")
    assert undocumented == []


async def test_every_tool_has_a_description():
    short = [n for n, t in (await _tools()).items() if len((t.description or "").strip()) < 20]
    assert short == []


async def test_every_tool_bounds_rows_or_states_why_not():
    tools = await _tools()
    bounded = {
        n
        for n, t in tools.items()
        if any(p in t.input_schema.get("properties", {}) for p in BOUND_PARAMS)
    }
    assert bounded == set(CAPS), "tools with a bound parameter must have a documented cap"
    assert set(UNBOUNDED_OK) == set(tools) - bounded, "classify every tool: capped or reasoned"
    for name, (param, _default, cap) in CAPS.items():
        assert param in tools[name].input_schema["properties"], name
        assert cap >= 1


@pytest.mark.parametrize("path", [README, DOCS_TOOLS], ids=["README", "docs/tools.md"])
async def test_doc_tables_match_registered_tools(path):
    registered = set(await _tools())
    documented = _readme_tool_names(path)
    assert registered - documented == set(), f"missing from {path.name}"
    assert documented - registered == set(), f"{path.name} lists unknown tools"
