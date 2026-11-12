"""table_detail partitions: per-partition sizes, range window exhaustion, fail-soft."""

from __future__ import annotations

from datetime import datetime

import pymysql

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.rules.schema import boundary_datetime

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

NOW = datetime(2026, 11, 12, 12, 0, 0)


def prow(name, pos, method, desc, expr="d", rows=10, sub=None):
    return {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": "t",
        "PARTITION_NAME": name,
        "SUBPARTITION_NAME": sub,
        "PARTITION_METHOD": method,
        "PARTITION_EXPRESSION": expr,
        "PARTITION_ORDINAL_POSITION": pos,
        "PARTITION_DESCRIPTION": desc,
        "TABLE_ROWS": rows,
        "DATA_LENGTH": 16384 * pos,
        "INDEX_LENGTH": 8192,
    }


def _detail(info, rows):
    s = FakeSession(
        info, [(r"information_schema\.PARTITIONS", rows), (r"SELECT NOW\(\)", [{"n": NOW}])]
    )
    return tools._partitions_detail(s, "app", "t")


def test_range_in_the_past_is_flagged():
    rows = [
        prow("p2024", 1, "RANGE COLUMNS", "'2025-01-01'"),
        prow("p2025", 2, "RANGE COLUMNS", "'2026-01-01'"),
    ]
    d = _detail(MYSQL84, rows)
    gap = d["next_range_boundary_gap"]
    assert gap["exhausted"] is True and gap["boundary_kind"] == "date"
    assert gap["days_until_boundary"] < 0 and gap["highest_partition"] == "p2025"
    item = [i for i in d["findings"] if i["issue"] == "range_window_exhausted"]
    assert item and item[0]["severity"] == "warning"
    assert [p["name"] for p in d["partition_list"]] == ["p2024", "p2025"]
    assert d["partition_list"][0]["data_bytes"] == 16384


def test_range_with_future_partition_and_maxvalue():
    rows = [
        prow("p1", 1, "RANGE", "740000", expr="TO_DAYS(d)"),  # year 2025
        prow("p2", 2, "RANGE", "741500", expr="TO_DAYS(d)"),  # 2029
        prow("pmax", 3, "RANGE", "MAXVALUE", expr="TO_DAYS(d)"),
    ]
    gap = _detail(MARIADB118, rows)["next_range_boundary_gap"]
    assert gap["exhausted"] is False and gap["has_maxvalue_partition"] is True
    past = [
        prow("p1", 1, "RANGE", "700000", expr="TO_DAYS(d)"),
        prow("pmax", 2, "RANGE", "MAXVALUE"),
    ]
    d = _detail(MYSQL57, past)
    item = [i for i in d["findings"] if i["issue"] == "range_window_exhausted"]
    assert item and item[0]["severity"] == "info"


def test_integer_range_has_no_verdict():
    d = _detail(MYSQL84, [prow("p1", 1, "RANGE", "1000", expr="id")])
    gap = d["next_range_boundary_gap"]
    assert gap["boundary_kind"] == "integer" and gap["exhausted"] is None
    assert not [i for i in d["findings"] if i["issue"] == "range_window_exhausted"]


def test_hash_has_list_but_no_range_gap():
    rows = [prow(f"p{i}", i + 1, "HASH", None, expr="id") for i in range(4)]
    d = _detail(MYSQL84, rows)
    assert d["partitioned"] is True and len(d["partition_list"]) == 4
    assert "next_range_boundary_gap" not in d


def test_non_partitioned_is_unchanged():
    assert _detail(MYSQL84, []) == {"partitioned": False}


def test_subpartitions_are_summed_and_list_is_capped():
    rows = [prow("p1", 1, "RANGE", "10", sub=f"s{i}") for i in range(3)]
    assert advisor.partition_list(rows)["partition_list"][0]["subpartitions"] == 3
    many = [prow(f"p{i}", i, "HASH", None) for i in range(1, 11)]
    out = advisor.partition_list(many, limit=4)
    assert len(out["partition_list"]) == 4 and out["partition_list_truncated"] is True


def test_boundary_parsing():
    assert boundary_datetime("YEAR(d)", "2025")[0] == datetime(2025, 1, 1)
    assert boundary_datetime("UNIX_TIMESTAMP(d)", "86400")[0] == datetime(1970, 1, 2)
    assert boundary_datetime("d", "'x'")[1] == "unknown"


def test_partitions_unreadable_fails_soft_in_table_detail():
    from mcp_mysql_ops.collectors.schema import _guarded

    def boom():
        raise pymysql.err.OperationalError(1142, "denied")

    assert _guarded("partitions", boom)["available"] is False
