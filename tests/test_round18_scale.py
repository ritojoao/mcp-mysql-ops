"""Scale guards: scan caps, truncation notes, MYSQL_SCHEMA_SCAN_LIMIT and statement timeouts."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import ConfigError, Settings

from .fakes import MYSQL84, FakeSession

COUNT = (r"COUNT\(\*\) FROM information_schema\.TABLES", [{"n": 90000}])
TIMEOUT_3024 = pymysql.err.OperationalError(3024, "Query execution was interrupted")
TIMEOUT_1969 = pymysql.err.OperationalError(1969, "Query execution was interrupted")


def table(i):
    return {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": f"t{i}",
        "ENGINE": "InnoDB",
        "TABLE_COLLATION": "utf8mb4_0900_ai_ci",
        "TABLE_ROWS": 10,
        "DATA_LENGTH": 1000,
        "INDEX_LENGTH": 0,
        "DATA_FREE": 0,
    }


def review_session(tables, extra=()):
    return FakeSession(
        MYSQL84,
        [
            *extra,
            COUNT,
            ("NOT EXISTS", []),
            ("COLUMN_STATISTICS|mysql.column_stats", []),
            ("information_schema.STATISTICS", []),
            ("information_schema.COLUMNS", []),
            ("information_schema.PARTITIONS", []),
            (r"information_schema\.(VIEWS|ROUTINES|TRIGGERS|EVENTS)", []),
            (r"FROM mysql\.user", []),
            ("TABLE_COLLATION", tables),
            ("KEY_COLUMN_USAGE", []),
            ("INNODB_TABLESPACES", []),
            ("innodb_table_stats", []),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": "innodb_stats_persistent", "Value": "ON"}],
            ),
            (r"SELECT NOW|CURRENT_TIMESTAMP|UTC_TIMESTAMP", [{"n": None}]),
        ],
    )


def test_schema_review_reports_truncation_with_cap_and_real_count():
    s = review_session([table(i) for i in range(1000)])
    s.schema_scan_limit = 1000  # smallest allowed cap
    out = tools.schema_review(s)
    assert out["truncated"] is True
    note = next(n for n in out["truncation"] if n["collector"] == "tables")
    assert note["cap"] == 1000 and note["tables_in_catalog"] == 90000
    assert s.sql_seen(r"LIMIT 1000\b")
    assert len(s.sql_seen(r"COUNT\(\*\) FROM information_schema\.TABLES")) == 1  # cached


def test_schema_review_below_cap_is_not_truncated_and_never_counts():
    s = review_session([table(i) for i in range(3)])
    out = tools.schema_review(s)
    assert out["truncated"] is False and out["truncation"] == []
    assert not s.sql_seen(r"COUNT\(\*\) FROM information_schema\.TABLES")


@pytest.mark.parametrize("err", [TIMEOUT_3024, TIMEOUT_1969])
def test_schema_review_degrades_on_statement_timeout(err):
    s = review_session([table(1)], extra=[("information_schema.STATISTICS", err)])
    out = tools.schema_review(s)
    reasons = [
        c["reason"] for c in out["skipped_checks"] if c["check"] == "schema_review.statistics"
    ]
    assert reasons and str(err.args[0]) in reasons[0] and "MYSQL_QUERY_TIMEOUT" in reasons[0]
    assert out["truncated"] is True
    assert any(n.get("timed_out") for n in out["truncation"])
    assert out["tables_checked"] == 1  # the rest of the review still ran


def test_table_sizes_truncation_and_timeout():
    rows = [
        {
            "table_schema": "app",
            "table_name": f"t{i}",
            "engine": "InnoDB",
            "row_format": "Dynamic",
            "rows_estimate": 1,
            "data_bytes": 10,
            "index_bytes": 0,
            "free_bytes": 0,
            "total_bytes": 10,
            "update_time": None,
        }
        for i in range(2)
    ]
    s = FakeSession(MYSQL84, [COUNT, ("ORDER BY total_bytes", rows)])
    out = tools.table_sizes(s, limit=2)
    assert out["truncated"] is True and out["truncation"]["tables_in_catalog"] == 90000
    s = FakeSession(MYSQL84, [("ORDER BY total_bytes", TIMEOUT_3024)])
    out = tools.table_sizes(s)
    assert out["available"] is False and "3024" in out["reason"]


def test_index_sizes_truncation():
    rows = [
        {"table_schema": "a", "table_name": "t", "index_name": "i", "pages": 1, "size_bytes": 1}
    ]
    s = FakeSession(MYSQL84, [COUNT, ("innodb_index_stats", rows)])
    out = tools.index_sizes(s, limit=1)
    assert out["truncated"] is True and out["truncation"]["cap"] == 1
    s = FakeSession(MYSQL84, [("innodb_index_stats", TIMEOUT_1969)])
    assert tools.index_sizes(s)["available"] is False


def fk_row(i):
    return {
        "child_schema": "app",
        "child_table": f"c{i}",
        "child_column": "pid",
        "constraint_name": "fk",
        "parent_schema": "app",
        "parent_table": "p",
        "parent_column": "id",
        "child_data_type": "int",
        "child_column_type": "int",
        "child_length": None,
        "child_collation": None,
        "parent_data_type": "bigint",
        "parent_column_type": "bigint",
        "parent_length": None,
        "parent_collation": None,
    }


def test_truncation_note_reaches_health_check():
    s = FakeSession(
        MYSQL84,
        [COUNT, ("KEY_COLUMN_USAGE", [fk_row(i) for i in range(5)])],
    )
    s.schema_scan_limit = 2  # columns cap = 5 rows
    report = tools.health_check(s, sections=["schema_columns"])
    ids = [f["id"] for f in report["findings"]]
    assert "schema_scan_truncated" in ids and "fk_type_mismatch" in ids
    finding = next(f for f in report["findings"] if f["id"] == "schema_scan_truncated")
    assert "90000" in finding["detail"] and "MYSQL_SCHEMA_SCAN_LIMIT" in finding["recommendation"]


def test_health_check_schema_columns_timeout_is_skipped_not_fatal():
    s = FakeSession(MYSQL84, [("KEY_COLUMN_USAGE", TIMEOUT_3024)])
    report = tools.health_check(s, sections=["schema_columns"])
    assert any("3024" in c["reason"] for c in report["skipped_checks"])


@pytest.mark.parametrize(
    ("raw", "expected"), [(None, 20000), ("1000", 1000), ("1000000", 1_000_000), (" 50000 ", 50000)]
)
def test_scan_limit_setting_valid(raw, expected):
    env = {} if raw is None else {"MYSQL_SCHEMA_SCAN_LIMIT": raw}
    assert Settings.from_env(env).schema_scan_limit == expected


@pytest.mark.parametrize("raw", ["999", "1000001", "abc", "-5", "1.5"])
def test_scan_limit_setting_invalid(raw):
    with pytest.raises(ConfigError, match="MYSQL_SCHEMA_SCAN_LIMIT"):
        Settings.from_env({"MYSQL_SCHEMA_SCAN_LIMIT": raw})


def test_caps_scale_with_the_setting():
    from mcp_mysql_ops.collectors._common import scan_cap

    s = FakeSession(MYSQL84, [])
    s.schema_scan_limit = 40000
    assert (scan_cap(s, "tables"), scan_cap(s, "columns"), scan_cap(s, "statistics")) == (
        40000,
        100000,
        200000,
    )
