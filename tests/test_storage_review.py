"""schema_review storage sections: tablespace fragmentation and stale InnoDB statistics."""

from __future__ import annotations

from datetime import datetime, timedelta

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.rules.schema_partitions import stats_by_table

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3
NOW = datetime(2026, 11, 12, 12, 0, 0)
DENIED = pymysql.err.OperationalError(1142, "SELECT command denied to user")


def table(name, free=0, data=GIB, index=0, rows=1000, engine="InnoDB", schema="app"):
    return {
        "TABLE_SCHEMA": schema,
        "TABLE_NAME": name,
        "ENGINE": engine,
        "TABLE_COLLATION": "utf8mb4_0900_ai_ci",
        "TABLE_ROWS": rows,
        "DATA_LENGTH": data,
        "INDEX_LENGTH": index,
        "DATA_FREE": free,
    }


def stat(name, days_old, n_rows, schema="app"):
    return {
        "database_name": schema,
        "table_name": name,
        "last_update": NOW - timedelta(days=days_old),
        "n_rows": n_rows,
    }


def variables(args_sql):
    def answer(sql, args):
        values = {"innodb_stats_persistent": "ON", "innodb_file_per_table": "ON"}
        return [{"Variable_name": n, "Value": values[n]} for n in args if n in values]

    return answer


def session(info, tables, spaces, stats, vars_answer=None):
    return FakeSession(
        info,
        [
            ("NOT EXISTS", []),
            ("COLUMN_STATISTICS|mysql.column_stats", []),
            ("information_schema.STATISTICS", []),
            ("information_schema.COLUMNS", []),
            ("information_schema.PARTITIONS", []),
            (r"information_schema\.(VIEWS|ROUTINES|TRIGGERS|EVENTS)", []),
            (r"FROM mysql\.user", []),
            ("TABLE_COLLATION", tables),
            ("INNODB_(SYS_)?TABLESPACES", spaces),
            ("mysql.innodb_table_stats", stats),
            ("SHOW GLOBAL VARIABLES", vars_answer or variables(None)),
            ("SELECT NOW", [{"NOW()": NOW}]),
        ],
    )


# --- pure functions ----------------------------------------------------------------------


def test_constants_are_the_documented_values():
    assert advisor.FRAGMENTATION_MIN_FREE_BYTES == GIB
    assert advisor.FRAGMENTATION_MIN_FREE_PCT == 25.0
    assert advisor.STALE_STATS_AGE_DAYS == 30
    assert advisor.STALE_STATS_ROWS_DIFF_PCT == 50.0
    assert set(advisor.storage_thresholds()) == {
        "fragmentation_min_free_bytes",
        "fragmentation_min_free_pct",
        "stale_stats_age_days",
        "stale_stats_rows_diff_pct",
        "partition_count_warning",
        "partition_skew_pct",
        "partition_skew_min_partitions",
        "partition_skew_min_rows",
    }


def test_fragmentation_needs_both_size_and_percentage():
    big_but_low_pct = table("a", free=GIB, data=10 * GIB)  # 9%
    high_pct_but_small = table("b", free=GIB // 2, data=GIB // 4)  # 66% but < 1 GiB
    hit = table("c", free=2 * GIB, data=4 * GIB, index=GIB)  # 28.6%
    items = advisor.fragmentation_items(
        [big_but_low_pct, high_pct_but_small, hit], {"app/a", "app/b", "app/c"}
    )
    assert [i["table_name"] for i in items] == ["c"]
    assert items[0]["reclaimable_bytes"] == 2 * GIB and items[0]["free_pct"] == 28.6
    assert "operator" in items[0]["note"]


def test_fragmentation_skips_shared_tablespace_and_other_engines():
    t = table("shared", free=5 * GIB, data=GIB)
    myisam = table("m", free=5 * GIB, data=GIB, engine="MyISAM")
    assert advisor.fragmentation_items([t, myisam], set()) == []
    assert len(advisor.fragmentation_items([t, myisam], None)) == 1  # assume file-per-table


def test_stale_stats_requires_age_and_row_difference():
    tables = [
        table(n, rows=r) for n, r in [("old_far", 1000), ("old_near", 1000), ("new_far", 1000)]
    ]
    stats = [stat("old_far", 40, 100), stat("old_near", 40, 900), stat("new_far", 2, 100)]
    items = advisor.stale_stats_items(tables, stats, True, NOW)
    assert [i["table_name"] for i in items] == ["old_far"]
    assert items[0]["reason"] == "stale_statistics" and items[0]["age_days"] == 40


def test_stale_stats_missing_only_flagged_when_persistent_on():
    tables = [table("t")]
    assert advisor.stale_stats_items(tables, [], True, NOW)[0]["reason"] == (
        "missing_from_innodb_table_stats"
    )
    assert advisor.stale_stats_items(tables, [], False, NOW) == []


@pytest.mark.parametrize("marker", ["#p#", "#P#"])
def test_partitioned_table_is_matched_through_its_partition_rows(marker):
    tables = [table("part_r", rows=1000), table("part_gone", rows=1000)]
    stats = [
        stat(f"part_r{marker}p0", 2, 500),
        stat(f"part_r{marker}p1", 2, 500),
        stat(f"part_r{marker}p1{marker.replace('p', 'sp').replace('P', 'SP')}s0", 2, 0),
    ]
    items = advisor.stale_stats_items(tables, stats, True, NOW)
    assert [(i["table_name"], i["reason"]) for i in items] == [
        ("part_gone", "missing_from_innodb_table_stats")
    ]


def test_partitioned_table_stale_uses_oldest_partition_and_summed_rows():
    tables = [table("part_r", rows=1000)]
    stats = [stat("part_r#p#p0", 60, 50), stat("part_r#p#p1", 2, 50)]
    (item,) = advisor.stale_stats_items(tables, stats, True, NOW)
    assert item["reason"] == "stale_statistics"
    assert (item["age_days"], item["stats_n_rows"]) == (60, 100)


def test_table_named_like_a_partition_keeps_its_own_row():
    tables = [table("a", rows=1000), table("a#p#b", rows=1000), table("x#P#y", rows=1000)]
    stats = [stat("a", 2, 1000), stat("a#p#b", 2, 1000), stat("x#P#y", 2, 1000)]
    assert advisor.stale_stats_items(tables, stats, True, NOW) == []


def test_table_named_like_a_partition_does_not_feed_its_prefix_table():
    stats = [stat("a", 60, 1000), stat("a#p#b", 2, 7)]
    by = stats_by_table(stats, {("app", "a"), ("app", "a#p#b")})
    assert by[("app", "a")]["n_rows"] == 1000 and by[("app", "a#p#b")]["n_rows"] == 7


def test_partitioned_table_whose_name_contains_a_marker():
    tables = [table("t", rows=1000), table("t#p#x", rows=1000)]
    stats = [stat("t", 2, 1000), stat("t#p#x#p#p0", 2, 500), stat("t#p#x#p#p1", 2, 500)]
    assert advisor.stale_stats_items(tables, stats, True, NOW) == []
    only_t = [table("t", rows=1000), table("t#p#x", rows=1000)]
    (item,) = advisor.stale_stats_items(only_t, [stat("t#p#x#p#p0", 2, 5)], True, NOW)
    assert item["table_name"] == "t" and item["reason"] == "missing_from_innodb_table_stats"


def test_similar_table_names_do_not_share_statistics():
    tables = [table("t", rows=1000), table("t2", rows=1000)]
    stats = [stat("t2", 2, 1000)]
    (item,) = advisor.stale_stats_items(tables, stats, True, NOW)
    assert item["table_name"] == "t"


# --- schema_review with a fake session ---------------------------------------------------


@pytest.mark.parametrize(
    "info,catalog", [(MYSQL84, "INNODB_TABLESPACES"), (MARIADB118, "INNODB_SYS_TABLESPACES")]
)
def test_schema_review_reports_fragmentation_and_stale_stats(info, catalog):
    tables = [
        table("frag", free=3 * GIB, data=2 * GIB),
        table("stale", rows=5000),
        table("fresh", rows=10),
    ]
    s = session(
        info,
        tables,
        [{"NAME": "app/frag"}, {"NAME": "app/stale"}],
        [stat("frag", 1, 10), stat("stale", 90, 50), stat("fresh", 1, 10)],
    )
    r = tools.schema_review(s)
    frag = r["tablespace_fragmentation"]
    assert frag["available"] is True
    assert [i["table_name"] for i in frag["items"]] == ["frag"]
    assert frag["items"][0]["reclaimable_bytes"] == 3 * GIB
    stale = r["stale_statistics"]
    assert stale["available"] is True
    assert [i["table_name"] for i in stale["items"]] == ["stale"]
    assert s.sql_seen(catalog)


def test_schema_review_stats_table_denied_points_to_access_check():
    s = session(MYSQL84, [table("t")], [], DENIED)
    r = tools.schema_review(s)
    assert r["stale_statistics"]["available"] is False
    assert "access_check" in r["stale_statistics"]["reason"]
    assert r["tablespace_fragmentation"]["available"] is True  # unaffected


def test_schema_review_tablespace_catalog_denied_falls_back_to_variable():
    s = session(MARIADB118, [table("frag", free=3 * GIB, data=GIB)], DENIED, [])
    r = tools.schema_review(s)
    frag = r["tablespace_fragmentation"]
    assert "assumed file-per-table" in frag["note"]
    assert [i["table_name"] for i in frag["items"]] == ["frag"]


def test_schema_review_tablespace_catalog_denied_and_file_per_table_off():
    def off(sql, args):
        return [{"Variable_name": n, "Value": "OFF"} for n in args]

    s = session(MYSQL57, [table("frag", free=3 * GIB, data=GIB)], DENIED, [], off)
    r = tools.schema_review(s)
    frag = r["tablespace_fragmentation"]
    assert frag["items"] == [] and "not assessed" in frag["note"]
    assert s.sql_seen("INNODB_SYS_TABLESPACES")  # 5.7 uses the legacy catalog name


def test_schema_review_skips_tablespace_catalog_when_nothing_is_free():
    s = session(MYSQL84, [table("t", free=0)], [], [])
    tools.schema_review(s)
    assert not s.sql_seen("TABLESPACES")


def test_schema_review_storage_queries_are_read_only():
    s = session(MYSQL84, [table("t", free=2 * GIB)], [{"NAME": "app/t"}], [])
    tools.schema_review(s, schema="app")
    assert all(
        q.lstrip().upper().startswith(("SELECT", "SHOW", "SET SESSION")) for q, _ in s.queries
    )
