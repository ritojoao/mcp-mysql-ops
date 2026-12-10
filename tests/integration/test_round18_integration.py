"""Round 18 integration: schema_diff against a live server."""

from __future__ import annotations

import dataclasses

import pytest

from mcp_mysql_ops.collectors import fleet
from mcp_mysql_ops.collectors.innodb import transaction_health
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration

TMP_TABLE = "r18_diff_tmp"


def test_schema_diff_same_server_sees_temporary_table(root, root_settings):
    st = dataclasses.replace(root_settings, targets={"twin": root_settings})
    try:
        with root.cursor() as c:
            c.execute(f"DROP TABLE IF EXISTS opsdb.{TMP_TABLE}")
        same = fleet.schema_diff(st, "default", "twin", "opsdb")
        assert same["errors"] == [] and same["identical"] is True
        assert same["tables_compared"] >= 2

        with root.cursor() as c:
            c.execute(f"CREATE TABLE opsdb.{TMP_TABLE} (id INT PRIMARY KEY, v VARCHAR(10))")
        with_tmp = fleet.schema_diff(st, "default", "twin", "opsdb")
        # both targets are the same server, so the temporary table is on both sides
        assert with_tmp["identical"] is True
        assert with_tmp["tables_compared"] == same["tables_compared"] + 1
    finally:
        with root.cursor() as c:
            c.execute(f"DROP TABLE IF EXISTS opsdb.{TMP_TABLE}")


def test_config_review_plugin_inventory_returns(monitor_settings):
    from mcp_mysql_ops import tools
    from mcp_mysql_ops.db import open_session

    with open_session(monitor_settings) as s:
        rep = tools.config_review(s)
    plugins = rep["plugins"]
    assert plugins["available"] is True and plugins["plugins_active"] >= 1, plugins
    assert not {f["id"] for f in rep["findings"]} & {"plugin_inventory_error"}


def test_innodb_metrics_transactions_section(monitor_settings):
    from mcp_mysql_ops import tools
    from mcp_mysql_ops.db import open_session

    with open_session(monitor_settings) as s:
        out = tools.innodb_metrics(s)
    assert "transactions" in out or "transactions" in out.get("errors", {}), out


def test_transaction_health_reads_the_read_write_split(monitor_settings):
    """READ_WRITE is reserved; an unquoted alias made the split fail with a syntax error."""
    with open_session(monitor_settings) as s:
        tx = transaction_health(s, s.status(["Com_commit", "Com_rollback"]))
    reason = tx["instrumentation"].get("reason", "")
    assert "syntax" not in reason.lower(), tx["instrumentation"]
