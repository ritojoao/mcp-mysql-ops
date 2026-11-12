"""table_detail.stats_freshness and the table_stats_drift finding (round 27)."""

from __future__ import annotations

import re
from datetime import datetime

import pymysql

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.rules import catalog

from .fakes import MARIADB118, MYSQL84
from .test_round6 import HEAD, td_session

STATE_CHANGING = re.compile(r"\b(SET|UPDATE|INSERT|DELETE|TRUNCATE|CALL)\b")
HOT_IO = {
    "operations": 50000,
    "fetches": 1,
    "inserts": 1,
    "updates": 1,
    "deletes": 1,
    "timer_wait": 1,
}


def _session(info=MYSQL84, *, n_rows=100, table_rows=5000, options="", hot=True, extra=()):
    head = dict(HEAD, table_rows=table_rows, create_options=options)
    s = td_session(
        info,
        head=(head,),
        extra=[
            *extra,
            (
                r"stat_name = 'n_diff_pfx01'",
                [
                    {
                        "index_name": "PRIMARY",
                        "stat_value": 1000,
                        "last_update": datetime(2026, 9, 1),
                    },
                    {"index_name": "idx_a", "stat_value": 2, "last_update": datetime(2026, 10, 20)},
                ],
            ),
            (
                r"SHOW GLOBAL VARIABLES WHERE",
                [
                    {"Variable_name": "innodb_stats_auto_recalc", "Value": "ON"},
                    {"Variable_name": "innodb_stats_persistent", "Value": "ON"},
                ],
            ),
            (
                r"FROM mysql\.innodb_table_stats",
                [{"last_update": datetime(2026, 9, 1), "n_rows": n_rows}],
            ),
            (
                r"table_io_waits_summary_by_table",
                [dict(HOT_IO, operations=50000 if hot else 3)],
            ),
        ],
    )
    return s


def test_mysql84_drift_on_hot_table_yields_finding():
    d = tools.table_detail(
        _session(options="stats_auto_recalc=0 stats_sample_pages=40"), "app", "orders"
    )
    f = d["stats_freshness"]
    assert f["available"] and f["stats_n_rows"] == 100 and f["rows_diff"] == 4900
    assert f["rows_drift_pct"] == 98.0
    assert f["table_options"] == {"stats_auto_recalc": "0", "stats_sample_pages": "40"}
    assert f["auto_recalc_effective"] == "OFF" and f["innodb_stats_auto_recalc"] == "ON"
    assert f["worst_drift_index"]["index"] == "idx_a"
    assert f["worst_drift_index"]["age_days"] == 23.0
    assert [x["id"] for x in d["findings"]["table_stats_drift"]] == ["table_stats_drift"]


def test_cold_table_or_small_drift_has_no_finding():
    cold = tools.table_detail(_session(hot=False), "app", "orders")
    assert cold["stats_freshness"]["rows_drift_pct"] == 98.0
    assert "table_stats_drift" not in cold["findings"]
    small = tools.table_detail(_session(n_rows=4800), "app", "orders")
    assert "table_stats_drift" not in small["findings"]


def test_mariadb_uses_innodb_table_stats():
    d = tools.table_detail(_session(MARIADB118), "app", "orders")
    assert d["stats_freshness"]["available"] is True
    assert "table_stats_drift" in d["findings"]


def test_mariadb_without_persistent_stats_table_degrades():
    missing = pymysql.err.ProgrammingError(1146, "Table 'mysql.innodb_table_stats' doesn't exist")
    s = _session(MARIADB118, extra=[(r"FROM mysql\.innodb_table_stats", missing)])
    d = tools.table_detail(s, "app", "orders")
    f = d["stats_freshness"]
    assert f["available"] is False and "innodb_table_stats" in f["reason"]
    assert "table_stats_drift" not in d["findings"]


def test_missing_privilege_degrades_not_raises():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied")
    s = _session(extra=[(r"stat_name = 'n_diff_pfx01'", denied)])
    d = tools.table_detail(s, "app", "orders")
    f = d["stats_freshness"]
    assert f["available"] is True and "denied" in f["index_stats_note"]
    assert "worst_drift_index" not in f


def test_finding_is_text_only_and_in_catalog():
    s = _session()
    d = tools.table_detail(s, "app", "orders")
    (f,) = d["findings"]["table_stats_drift"]
    assert catalog.CATALOG["table_stats_drift"]["default_severity"] == f["severity"]
    for text in (f["title"], f["detail"], f["recommendation"]):
        assert not STATE_CHANGING.search(text), text
    assert "metadata-only write" in f["recommendation"]
    assert not any(STATE_CHANGING.search(q) for q, _ in s.queries)
    assert not any("ANALYZE" in q.upper() for q, _ in s.queries)


def test_parse_stats_options():
    assert advisor.parse_stats_options(
        "row_format=DYNAMIC STATS_PERSISTENT=1 stats_sample_pages=8"
    ) == {
        "stats_persistent": "1",
        "stats_sample_pages": "8",
    }
    assert advisor.parse_stats_options(None) == {}
