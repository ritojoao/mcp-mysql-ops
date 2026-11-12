"""Round 27 features against a live server: performance_schema readiness and the per-table
statistics freshness section of table_detail."""

from __future__ import annotations

import re

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session
from mcp_mysql_ops.rules import catalog

pytestmark = pytest.mark.integration

STATE_CHANGING = re.compile(r"\b(SET|UPDATE|INSERT|DELETE|TRUNCATE|CALL)\b")


def test_perf_schema_readiness_live(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.perf_schema_readiness(s)
    assert out["available"] is True and out["performance_schema"] is True, out
    assert "skipped_checks" not in out, out.get("skipped_checks")
    assert out["consumers"]["checked"] > 0
    assert {g["group"] for g in out["instruments"]["groups"]} >= {"statement", "wait_io", "memory"}
    assert out["digest"]["max_digest_length"] and out["digest"]["digest_rows"] >= 0
    assert isinstance(out["lost_counters"], dict)


def test_perf_schema_readiness_health_section(monitor_settings):
    with open_session(monitor_settings) as s:
        rep = tools.health_check(s, sections=["perf_schema_readiness"])
    assert "perf_schema_readiness" in rep["timings"]
    for f in rep["findings"]:
        assert f["id"] in catalog.CATALOG, f["id"]
        for text in (f["title"], f["detail"], f["recommendation"]):
            assert not STATE_CHANGING.search(text), (f["id"], text)


def test_table_detail_stats_freshness_live(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.stats_fresh_t")
        c.execute(
            "CREATE TABLE opsdb.stats_fresh_t (id INT PRIMARY KEY, a INT, KEY ia (a)) "
            "ENGINE=InnoDB STATS_PERSISTENT=1 STATS_AUTO_RECALC=0 STATS_SAMPLE_PAGES=12"
        )
        c.execute("INSERT INTO opsdb.stats_fresh_t VALUES (1, 1), (2, 2), (3, 3)")
        c.execute("ANALYZE TABLE opsdb.stats_fresh_t")
        c.fetchall()
    try:
        with open_session(monitor_settings) as s:
            d = tools.table_detail(s, "opsdb", "stats_fresh_t")
        f = d["stats_freshness"]
        assert f["table_options"].get("stats_auto_recalc") == "0", f
        assert f["table_options"].get("stats_sample_pages") == "12", f
        assert f["auto_recalc_effective"] == "OFF"
        assert f["available"] is True, f
        assert f["stats_n_rows"] == 3 and f["age_days"] is not None
        assert "table_stats_drift" not in d["findings"]  # tiny table, not hot
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.stats_fresh_t")
