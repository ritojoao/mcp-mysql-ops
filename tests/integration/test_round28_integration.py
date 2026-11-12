"""Round 28 features against a live server: gh-ost and pt-online-schema-change leftovers in
schema_review, the encryption-at-rest count, and the digest regression block."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def test_osc_leftovers_live(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb._x_gho")
        c.execute("DROP TABLE IF EXISTS opsdb.osc_t")
        c.execute("CREATE TABLE opsdb._x_gho (id INT PRIMARY KEY) ENGINE=InnoDB")
        c.execute("CREATE TABLE opsdb.osc_t (id INT PRIMARY KEY) ENGINE=InnoDB")
        # information_schema.TRIGGERS only lists triggers the caller holds TRIGGER on.
        c.execute("GRANT TRIGGER ON opsdb.* TO 'mcp_monitor'@'%'")
        c.execute(
            "CREATE TRIGGER opsdb.pt_osc_opsdb_osc_t_ins AFTER INSERT ON opsdb.osc_t "
            "FOR EACH ROW SET @pt_osc = 1"
        )
    try:
        with open_session(monitor_settings) as s:
            rep = tools.schema_review(s, schema="opsdb")
        osc = rep["osc_leftovers"]
        assert osc["available"] is True, osc
        assert any(i["table_name"] == "_x_gho" for i in osc["shadow_tables"]["items"]), osc
        assert any(
            i["trigger_name"] == "pt_osc_opsdb_osc_t_ins" for i in osc["triggers"]["items"]
        ), osc
        by_id = {f["id"]: f for f in rep["findings"]}
        assert by_id["osc_orphan_shadow_table"]["severity"] == "warning"
        assert by_id["osc_orphan_triggers"]["severity"] == "critical"
    finally:
        with root.cursor() as c:
            c.execute("DROP TRIGGER IF EXISTS opsdb.pt_osc_opsdb_osc_t_ins")
            c.execute("REVOKE TRIGGER ON opsdb.* FROM 'mcp_monitor'@'%'")
            c.execute("DROP TABLE IF EXISTS opsdb._x_gho")
            c.execute("DROP TABLE IF EXISTS opsdb.osc_t")


def test_encryption_at_rest_live(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.schema_review(s, schema="opsdb")
    enc = rep["encryption_at_rest"]
    assert "available" in enc, enc
    if enc["available"]:
        assert enc["count"] >= 0 and enc["source"]
    else:
        assert enc.get("reason")


def test_digest_regression_block_live(monitor_settings):
    with open_session(monitor_settings) as s:
        first = tools.query_review(s, store_key="round28-live")
        second = tools.query_review(s, store_key="round28-live")
    if first.get("available") is False:
        pytest.skip("performance_schema off")
    assert first["regression"]["status"] == "no_baseline"
    assert second["regression"]["status"] in ("compared", "reset")
