"""Round 12/13 integration: targets file, error mapping, schema review, response budget."""

from __future__ import annotations

import json
import time

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import server, tools
from mcp_mysql_ops.collectors import fleet
from mcp_mysql_ops.db import Settings

from .conftest import HOST, PORT, REPLICA_PORT, ROOT_PASSWORD, root_connect

pytestmark = pytest.mark.integration

SCHEMA = "r12_fixture"
WIDE = "r12_wide"
WRONG_PASSWORD = "definitely-wrong-pw"


@pytest.fixture
def targets_settings(tmp_path):
    (tmp_path / "root.pw").write_text(ROOT_PASSWORD + "\n")
    (tmp_path / "bad.pw").write_text(WRONG_PASSWORD + "\n")
    targets = {
        "source": {"host": HOST, "port": PORT, "user": "root", "password_file": "root.pw"},
        "badpw": {"host": HOST, "port": PORT, "user": "root", "password_file": "bad.pw"},
    }
    if REPLICA_PORT:
        targets["replica"] = {
            "host": HOST,
            "port": int(REPLICA_PORT),
            "user": "root",
            "password_file": "root.pw",
        }
    f = tmp_path / "targets.json"
    f.write_text(json.dumps(targets))
    env = {
        "MYSQL_HOST": HOST,
        "MYSQL_PORT": str(PORT),
        "MYSQL_USER": "root",
        "MYSQL_PASSWORD": ROOT_PASSWORD,
        "MYSQL_TARGETS_FILE": str(f),
    }
    settings = Settings.from_env(env)
    server.set_settings(settings)
    try:
        yield settings
    finally:
        server.set_settings(None)


@pytest.fixture
def fixture_schema(root):
    with root.cursor() as c:
        c.execute(f"DROP DATABASE IF EXISTS {SCHEMA}")
        c.execute(f"CREATE DATABASE {SCHEMA}")
        # MySQL and MariaDB reject type/signedness mismatches in a FOREIGN KEY, but accept a
        # shorter child VARCHAR: that is the mismatch the review reports here.
        c.execute(f"CREATE TABLE {SCHEMA}.parent (id VARCHAR(30) PRIMARY KEY) ENGINE=InnoDB")
        c.execute(
            f"""CREATE TABLE {SCHEMA}.child (
                   id INT PRIMARY KEY,
                   parent_id VARCHAR(20) NOT NULL,
                   label VARCHAR(20) CHARACTER SET utf8mb3 NOT NULL,
                   KEY idx_parent (parent_id),
                   CONSTRAINT fk_child_parent FOREIGN KEY (parent_id) REFERENCES parent (id)
               ) ENGINE=InnoDB"""
        )
    try:
        yield SCHEMA
    finally:
        with root.cursor() as c:
            c.execute(f"DROP DATABASE IF EXISTS {SCHEMA}")


@pytest.fixture
def wide_schema(root):
    with root.cursor() as c:
        c.execute(f"DROP DATABASE IF EXISTS {WIDE}")
        c.execute(f"CREATE DATABASE {WIDE}")
        for i in range(60):
            c.execute(f"CREATE TABLE {WIDE}.t_with_a_rather_long_table_name_{i:03d} (id INT)")
    try:
        yield WIDE
    finally:
        with root.cursor() as c:
            c.execute(f"DROP DATABASE IF EXISTS {WIDE}")


async def test_list_targets_and_replica_role(targets_settings):
    async with Client(server.mcp) as client:
        res = await client.call_tool("list_targets", {})
    text = json.dumps(res.data if res.data is not None else res.structured_content)
    assert "source" in text and "badpw" in text
    assert ROOT_PASSWORD not in text and WRONG_PASSWORD not in text
    assert "source" in targets_settings.target_names()
    if not REPLICA_PORT:
        pytest.skip("WITH_REPLICA=1 not set")
    assert "replica" in text
    rep = server.run(tools.replication_status, target="replica")
    assert rep["replica"]["is_replica"] is True
    src = server.run(tools.replication_status, target="source")
    assert src["replica"]["is_replica"] is not True


def test_unknown_target_lists_valid_names(targets_settings):
    with pytest.raises(ToolError) as err:
        server.run(tools.variables, "max_connections", 5, target="nope")
    msg = str(err.value)
    assert "nope" in msg and "source" in msg and "default" in msg


def test_wrong_password_maps_to_1045_hint_without_retry(targets_settings):
    t0 = time.monotonic()
    with pytest.raises(ToolError) as err:
        server.run(tools.variables, "max_connections", 5, target="badpw")
    elapsed = time.monotonic() - t0
    msg = str(err.value)
    assert "1045" in msg and "authentication failed" in msg
    assert WRONG_PASSWORD not in msg and ROOT_PASSWORD not in msg
    assert elapsed < 0.5  # a retry would have waited the 0.5 s backoff


def test_schema_review_and_health_check_report_column_findings(root_settings, fixture_schema):
    server.set_settings(root_settings)
    try:
        rep = server.run(tools.schema_review, schema=fixture_schema)
        hc = server.run(tools.health_check, sections=["schema_columns"])
    finally:
        server.set_settings(None)
    fk = rep["fk_type_mismatch"]
    assert fk["count"] >= 1
    assert any("parent_id" in json.dumps(i) for i in fk["items"])
    utf = rep["utf8mb3_columns"]
    assert utf["count"] >= 1 and any("label" in json.dumps(i) for i in utf["items"])
    assert any(f["id"].startswith("fk_type_mismatch") for f in hc["findings"])
    assert "schema_columns" in json.dumps(hc) or hc["overall"] in ("ok", "warning", "critical")
    assert not any(s["check"] == "schema_columns" for s in hc["skipped_checks"])


def test_response_budget_truncates_table_sizes(root_settings, wide_schema, monkeypatch):
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "1")
    server.set_settings(root_settings)
    try:
        out = server.run(tools.table_sizes, schema=wide_schema, limit=100, fresh_stats=False)
    finally:
        server.set_settings(None)
    assert out["response_truncated"]["limit_kb"] == 1
    assert any(v.get("truncated") for v in _dicts(out))
    json.loads(json.dumps(out, default=str))


def test_response_budget_truncates_processlist(root_settings, monkeypatch):
    monkeypatch.setenv("MCP_MAX_RESPONSE_KB", "1")
    conns = [root_connect() for _ in range(12)]
    server.set_settings(root_settings)
    try:
        out = server.run(tools.processlist, include_sleeping=True, limit=100)
    finally:
        server.set_settings(None)
        for c in conns:
            c.close()
    assert out["response_truncated"]["limit_kb"] == 1
    json.loads(json.dumps(out, default=str))


@pytest.mark.skipif(not REPLICA_PORT, reason="WITH_REPLICA=1 not set")
def test_fleet_and_config_drift_on_source_and_replica(targets_settings):
    out = fleet.config_drift(targets_settings, targets=["source", "replica"])
    assert out["compared_targets"] == ["replica", "source"]
    names = {d["variable"] for d in out["differences"]}
    assert "server_id" not in names and "server_uuid" not in names
    over = fleet.fleet_overview(targets_settings, ["status"], opener=fleet.open_session)
    by_name = {t["name"]: t for t in over["targets"]}
    assert by_name["badpw"]["status"] == "unreachable"
    assert by_name["source"]["status"] == "ok" and by_name["replica"]["status"] == "ok"
    assert WRONG_PASSWORD not in json.dumps(over)


def _dicts(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _dicts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _dicts(v)
