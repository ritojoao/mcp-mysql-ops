"""unused_indexes never offer the only index behind a foreign key for removal:
the engine refuses to drop it (error 1553), so the advice could not be followed."""

from __future__ import annotations

from mcp_mysql_ops import advisor, tools

from .fakes import MYSQL84, FakeSession


def _stat(table, index, seq, column, non_unique=1, sub_part=None, index_type="BTREE"):
    return {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": table,
        "INDEX_NAME": index,
        "NON_UNIQUE": non_unique,
        "SEQ_IN_INDEX": seq,
        "COLUMN_NAME": column,
        "SUB_PART": sub_part,
        "INDEX_TYPE": index_type,
    }


def _fk(table, constraint, pos, column):
    return {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": table,
        "CONSTRAINT_NAME": constraint,
        "ORDINAL_POSITION": pos,
        "COLUMN_NAME": column,
    }


def _usage(*names):
    return [
        {"table_schema": "app", "table_name": "child", "index_name": n, "writes_since_start": 3}
        for n in names
    ]


def _session(usage, stats, fks):
    return FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            ("table_io_waits_summary_by_index_usage", usage),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("information_schema.STATISTICS", stats),
            ("KEY_COLUMN_USAGE", fks),
        ],
    )


def test_unused_indexes_skips_the_only_index_serving_a_foreign_key():
    stats = [_stat("child", "pid", 1, "pid"), _stat("child", "note", 1, "note")]
    res = tools.unused_indexes(
        _session(_usage("pid", "note"), stats, [_fk("child", "fk_pid", 1, "pid")])
    )
    assert [i["index_name"] for i in res["indexes"]] == ["note"]
    assert res["foreign_key_indexes_skipped"] == 1


def test_unused_indexes_keeps_an_index_when_another_one_also_serves_the_key():
    stats = [
        _stat("child", "pid", 1, "pid"),
        _stat("child", "pid_dup", 1, "pid"),
    ]
    res = tools.unused_indexes(
        _session(_usage("pid", "pid_dup"), stats, [_fk("child", "fk_pid", 1, "pid")])
    )
    assert [i["index_name"] for i in res["indexes"]] == ["pid", "pid_dup"]
    assert "foreign_key_indexes_skipped" not in res


def test_unused_indexes_composite_key_needs_its_leading_columns_in_order():
    fks = [_fk("child", "fk_ab", 1, "a"), _fk("child", "fk_ab", 2, "b")]
    stats = [
        _stat("child", "ab_c", 1, "a"),
        _stat("child", "ab_c", 2, "b"),
        _stat("child", "ab_c", 3, "c"),
        _stat("child", "ba", 1, "b"),
        _stat("child", "ba", 2, "a"),
    ]
    res = tools.unused_indexes(_session(_usage("ab_c", "ba"), stats, fks))
    assert [i["index_name"] for i in res["indexes"]] == ["ba"]


def test_unused_indexes_limit_applies_after_foreign_key_indexes_are_dropped():
    stats = [_stat("child", "pid", 1, "pid"), _stat("child", "note", 1, "note")]
    res = tools.unused_indexes(
        _session(_usage("pid", "note"), stats, [_fk("child", "fk_pid", 1, "pid")]), limit=1
    )
    assert [i["index_name"] for i in res["indexes"]] == ["note"]


def test_fk_backing_indexes_ignores_prefix_length_and_fulltext_and_other_tables():
    fks = [_fk("child", "fk_pid", 1, "pid")]
    assert advisor.fk_backing_indexes([_stat("child", "p", 1, "pid", sub_part=10)], fks) == set()
    assert (
        advisor.fk_backing_indexes([_stat("child", "p", 1, "pid", index_type="FULLTEXT")], fks)
        == set()
    )
    assert advisor.fk_backing_indexes([_stat("other", "p", 1, "pid")], fks) == set()
    assert advisor.fk_backing_indexes([_stat("child", "p", 1, "pid")], fks) == {
        ("app", "child", "p")
    }


def _many(n_tables, per_table=2):
    usage, stats = [], []
    for t in range(n_tables):
        for k in range(per_table):
            name = f"i{k}"
            usage.append(
                {
                    "table_schema": "app",
                    "table_name": f"t{t:04d}",
                    "index_name": name,
                    "writes_since_start": 1,
                }
            )
            stats.append(_stat(f"t{t:04d}", name, 1, f"c{k}"))
    return usage, stats


def test_unused_indexes_reads_statistics_100_tables_at_a_time():
    usage, stats = _many(250)
    s = _session(usage, stats, [])
    res = tools.unused_indexes(s, limit=1000)
    assert len(res["indexes"]) == 500
    reads = s.sql_seen("information_schema.STATISTICS")
    assert len(reads) == 3  # 100 + 100 + 50 tables
    assert [q.count("%s") for q in reads] == [101, 101, 51]  # schema + table names, no more


def test_unused_indexes_stops_reading_statistics_once_the_row_cap_is_kept():
    usage, stats = _many(700)  # 1400 candidates, the cap is 1000 rows
    s = _session(usage, stats, [])
    res = tools.unused_indexes(s, limit=1000)
    assert len(res["indexes"]) == 1000
    assert len(s.sql_seen("information_schema.STATISTICS")) == 5  # 500 tables hold 1000 rows
