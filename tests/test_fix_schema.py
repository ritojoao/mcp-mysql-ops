"""schema fixes: index direction and visibility, capped scans, FK indexes, fresh statistics,
cross-version schema_diff, partitioned-table fragmentation and truncation notes."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.schema import read_schema_snapshot
from mcp_mysql_ops.rules.schema import diff_schema_snapshots

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession
from .test_round6 import HEAD, td_session
from .test_round18_scale import COUNT, review_session, table


def stat(index, seq, column, table_name="t", unique=False, desc=False, hidden=False):
    return {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": table_name,
        "INDEX_NAME": index,
        "NON_UNIQUE": 0 if unique else 1,
        "SEQ_IN_INDEX": seq,
        "COLUMN_NAME": column,
        "SUB_PART": None,
        "INDEX_TYPE": "BTREE",
        "NULLABLE": "",
        "COLLATION": "D" if desc else "A",
        "IS_HIDDEN": "YES" if hidden else "NO",
    }


def pairs(rows):
    return [(i["index_name"], i["redundant_with"]) for i in advisor.find_redundant_indexes(rows)]


# --- direction and visibility -----------------------------------------------


@pytest.mark.parametrize("extra", [[], [stat("desc_ab", 3, "c")]])
def test_descending_column_is_not_a_duplicate_or_prefix(extra):
    rows = [
        stat("asc_ab", 1, "a"),
        stat("asc_ab", 2, "b"),
        stat("desc_ab", 1, "a"),
        stat("desc_ab", 2, "b", desc=True),
        *extra,
    ]
    assert pairs(rows) == []


def test_descending_columns_are_labelled_and_still_match_each_other():
    rows = [stat("x", 1, "a", desc=True), stat("y", 1, "a", desc=True)]
    [item] = advisor.find_redundant_indexes(rows)
    assert item["columns"] == ["a DESC"] and item["redundant_with_columns"] == ["a DESC"]


def test_hidden_duplicate_is_never_the_one_kept():
    rows = [stat("a_hidden", 1, "a", hidden=True), stat("b_live", 1, "a")]
    assert pairs(rows) == [("a_hidden", "b_live")]


def test_hidden_longer_index_does_not_cover():
    rows = [stat("ix_a", 1, "a"), stat("ix_ab", 1, "a", hidden=True)]
    rows.append(stat("ix_ab", 2, "b", hidden=True))
    assert pairs(rows) == []


def test_hidden_unique_is_not_replaced_by_a_plain_index():
    rows = [stat("uq", 1, "a", unique=True, hidden=True), stat("plain", 1, "a")]
    assert pairs(rows) == []
    assert pairs([stat("x", 1, "a", hidden=True), stat("y", 1, "a", hidden=True)]) == []


@pytest.mark.parametrize(
    ("info", "expected"),
    [(MYSQL84, "IS_VISIBLE"), (MARIADB118, r"\.IGNORED"), (MYSQL57, "'NO' AS is_hidden")],
)
def test_snapshot_reads_visibility_and_direction_by_version(info, expected):
    row = {"s": "app", "n": "t", "idx": "i", "non_unique": 1, "seq": 1, "col": "a"}
    s = FakeSession(
        info,
        [
            ("FROM information_schema.TABLES t WHERE", []),
            ("FROM information_schema.COLUMNS c", []),
            (
                "FROM information_schema.STATISTICS x",
                [{**row, "sub_part": 4, "type": "BTREE", "key_order": "D", "is_hidden": "YES"}],
            ),
        ],
    )
    snap = read_schema_snapshot(s)
    assert snap["indexes"][0]["columns"] == ["a(4) DESC"] and snap["indexes"][0]["hidden"] is True
    assert s.sql_seen(expected) and s.sql_seen("x.COLLATION")


def test_diff_reports_a_visibility_difference():
    idx = {"table": "app.t", "index": "i", "unique": False, "type": "BTREE", "columns": ["a"]}
    snap = {"tables": [{"table": "app.t"}]}
    out = diff_schema_snapshots(
        {**snap, "indexes": [idx]}, {**snap, "indexes": [{**idx, "hidden": True}]}
    )
    assert out["identical"] is False
    assert out["index_differences"][0]["b"]["visible"] is False


def test_table_detail_shows_direction_visibility_and_no_wrong_redundancy():
    rows = [
        {
            "index_name": name,
            "non_unique": 1,
            "seq": 1,
            "column_name": "a",
            "sub_part": None,
            "index_type": "BTREE",
            "cardinality": 1,
            "key_order": "D" if name == "c_desc" else "A",
            "is_hidden": "YES" if name == "a_hidden" else "NO",
        }
        for name in ("a_hidden", "b_live", "c_desc")
    ]
    d = tools.table_detail(
        td_session(extra=[("information_schema.STATISTICS", rows)]), "app", "orders"
    )
    by = {i["name"]: i for i in d["indexes"]["indexes"]}
    assert by["a_hidden"]["visible"] is False and by["c_desc"]["columns"] == ["a DESC"]
    assert [(i["index_name"], i["redundant_with"]) for i in d["findings"]["redundant_indexes"]] == [
        ("a_hidden", "b_live")
    ]


# --- capped scans -----------------------------------------------------------


def test_capped_statistics_scan_drops_the_partial_index():
    # cap is 5: the sixth row (i2.z) is cut, which would make i2 a left prefix of i1
    rows = [
        stat("PRIMARY", 1, "q", unique=True),
        stat("PRIMARY", 2, "w", unique=True),
        stat("i1", 1, "x"),
        stat("i1", 2, "y"),
        stat("i2", 1, "x"),
    ]
    s = review_session([table(1)], extra=[("information_schema.STATISTICS", rows)])
    s.schema_scan_limit = 1
    section = tools.schema_review(s)["redundant_indexes"]
    assert section["items"] == [] and section["incomplete"] is True and section["note"]


def test_timed_out_statistics_scan_marks_redundancy_incomplete():
    err = pymysql.err.OperationalError(3024, "Query execution was interrupted")
    s = review_session([table(1)], extra=[("information_schema.STATISTICS", err)])
    assert tools.schema_review(s)["redundant_indexes"]["incomplete"] is True


def test_capped_partition_scan_does_not_judge_the_cut_table():
    def part(name, position, bound):
        return {
            "TABLE_SCHEMA": "app",
            "TABLE_NAME": "p",
            "PARTITION_NAME": name,
            "SUBPARTITION_NAME": None,
            "PARTITION_METHOD": "RANGE",
            "PARTITION_ORDINAL_POSITION": position,
            "PARTITION_DESCRIPTION": bound,
            "TABLE_ROWS": 0,
        }

    rows = [part("p1", 1, "10"), part("p2", 2, "20")]  # pmax was cut by the cap of 2
    s = review_session([table(1)], extra=[("information_schema.PARTITIONS", rows)])
    s.schema_scan_limit = 1
    out = tools.schema_review(s)
    assert out["partitions"]["items"] == [] and out["truncated"] is True


# --- foreign keys and fresh statistics in table_detail -----------------------


def _fk_session(fk_answer):
    stats = [
        {
            "TABLE_SCHEMA": "app",
            "TABLE_NAME": "orders",
            "INDEX_NAME": "idx_a",
            "NON_UNIQUE": 1,
            "SEQ_IN_INDEX": 1,
            "COLUMN_NAME": "a",
            "SUB_PART": None,
            "INDEX_TYPE": "BTREE",
        }
    ]
    detail = [
        {
            "index_name": "idx_a",
            "non_unique": 1,
            "seq": 1,
            "column_name": "a",
            "sub_part": None,
            "index_type": "BTREE",
            "cardinality": 1,
        }
    ]
    return td_session(
        extra=[
            (r"KEY_COLUMN_USAGE\s+WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN", fk_answer),
            ("SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME", stats),
            ("information_schema.STATISTICS", detail),
        ]
    )


def test_table_detail_keeps_the_only_foreign_key_index():
    fk = {
        "TABLE_SCHEMA": "app",
        "TABLE_NAME": "orders",
        "CONSTRAINT_NAME": "fk_a",
        "ORDINAL_POSITION": 1,
        "COLUMN_NAME": "a",
    }
    [idx] = tools.table_detail(_fk_session([fk]), "app", "orders")["indexes"]["indexes"]
    assert idx["unused_candidate"] is False and idx["serves_foreign_key"] is True
    assert "safer_step" not in idx


def test_table_detail_withholds_advice_when_foreign_keys_are_unreadable():
    err = pymysql.err.OperationalError(3024, "Query execution was interrupted")
    indexes = tools.table_detail(_fk_session(err), "app", "orders")["indexes"]
    [idx] = indexes["indexes"]
    assert idx["unused_candidate"] is False and "safer_step" not in idx
    assert any("withheld" in n for n in indexes["notes"])


@pytest.mark.parametrize(
    ("info", "issued"), [(MYSQL84, True), (MYSQL57, False), (MARIADB118, False)]
)
def test_table_detail_reads_fresh_statistics_on_mysql8_only(info, issued):
    s = td_session(info, head=(HEAD,))
    tools.table_detail(s, "app", "orders")
    assert any("information_schema_stats_expiry = 0" in q for q in s.set_statements) is issued


# --- truncation notes -------------------------------------------------------


@pytest.mark.parametrize(
    ("tool", "pattern", "row"),
    [
        (tools.table_sizes, "information_schema.TABLES", {"total_bytes": 1, "free_bytes": 0}),
        (tools.index_sizes, "innodb_index_stats", {"size_bytes": 1}),
    ],
)
def test_top_n_note_points_at_limit_not_at_the_scan_cap(tool, pattern, row):
    s = FakeSession(MYSQL84, [COUNT, (pattern, [dict(row), dict(row)])])
    out = tool(s, limit=2)
    advice = out["truncation"]["advice"]
    assert out["truncation"]["cap"] == 2
    assert "larger limit" in advice and "MYSQL_SCHEMA_SCAN_LIMIT" not in advice


@pytest.mark.parametrize(("limit", "cut"), [(1, True), (2, False)])
def test_unused_indexes_says_when_limit_cut_the_list(limit, cut):
    usage = [
        {"table_schema": "app", "table_name": "t", "index_name": n, "writes_since_start": 0}
        for n in ("a", "b")
    ]
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            ("table_io_waits_summary_by_index_usage", usage),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            (
                "information_schema.STATISTICS",
                [{"TABLE_NAME": "t", "INDEX_NAME": n} for n in ("a", "b")],
            ),
        ],
    )
    out = tools.unused_indexes(s, limit=limit)
    assert out["count"] == 2 and out["truncated"] is cut and ("truncation" in out) is cut


# --- schema_diff across versions --------------------------------------------


def snap(flavor, version, *columns):
    return {
        "flavor": flavor,
        "version": version,
        "tables": [{"table": "app.t"}],
        "columns": [
            {"table": "app.t", "column": f"c{i}", "nullable": "YES", "default": d, "type": t}
            | ({"collation": c} if c else {})
            for i, (t, d, c) in enumerate(columns)
        ],
    }


OLD = [
    ("int(11)", None, None),
    ("bigint(20) unsigned", "0", None),
    ("varchar(9)", "abc", "utf8_general_ci"),
    ("datetime", "CURRENT_TIMESTAMP", None),
    ("tinyint(1)", "1", None),
    ("varchar(9)", "NULL", None),
    ("tinyint(3) unsigned", None, None),
]
NEW = [
    ("int", None, None),
    ("bigint unsigned", "0", None),
    ("varchar(9)", "abc", "utf8mb3_general_ci"),
    ("datetime", "CURRENT_TIMESTAMP", None),
    ("tinyint(1)", "1", None),
    ("varchar(9)", "NULL", None),
    ("tinyint unsigned", None, None),
]
MARIA = [
    ("int(11)", "NULL", None),
    ("bigint(20) unsigned", "0", None),
    ("varchar(9)", "'abc'", "utf8mb3_general_ci"),
    ("datetime", "current_timestamp()", None),
    ("tinyint(1)", "1", None),
    ("varchar(9)", "'NULL'", None),
    ("tinyint(3) unsigned", "NULL", None),
]


@pytest.mark.parametrize(
    ("a", "b"),
    [
        (snap("mysql", (5, 7, 44), *OLD), snap("mysql", (8, 4, 0), *NEW)),
        (snap("mariadb", (11, 4, 2), *MARIA), snap("mysql", (8, 4, 0), *NEW)),
    ],
)
def test_same_schema_on_different_servers_is_identical(a, b):
    assert diff_schema_snapshots(a, b)["column_differences"] == []


def test_real_differences_survive_the_normalisation():
    a = snap(
        "mysql",
        (8, 4, 0),
        ("tinyint(1)", None, None),
        ("int(5) unsigned zerofill", None, None),
        ("varchar(9)", "NULL", None),
        ("varchar(9)", "'x'", None),
    )
    b = snap(
        "mariadb",
        (11, 4, 2),
        ("tinyint(4)", None, None),
        ("int(8) unsigned zerofill", None, None),
        ("varchar(9)", "NULL", None),
        ("varchar(9)", "'x'", None),
    )
    out = diff_schema_snapshots(a, b, redact_defaults=False)
    assert [sorted(c["differences"]) for c in out["column_differences"]] == [
        ["type"],
        ["type"],
        ["default"],
        ["default"],
    ]


# --- fragmentation of partitioned tables ------------------------------------


@pytest.mark.parametrize(
    "spaces",
    [
        {"d/p#p#p0", "d/p#p#p1"},
        {"d/p#P#p0"},
        {"d/p#P#p0#SP#s0"},
        {"d/p#p#p0#sp#s0"},
    ],
)
def test_partitioned_table_fragmentation_is_reported(spaces):
    row = {
        "TABLE_SCHEMA": "d",
        "TABLE_NAME": "p",
        "ENGINE": "InnoDB",
        "DATA_LENGTH": 1 << 30,
        "INDEX_LENGTH": 0,
        "DATA_FREE": 10 << 30,
    }
    assert [i["table_name"] for i in advisor.fragmentation_items([row], spaces)] == ["p"]
    # a real table whose name holds the marker owns its own file, not the shorter table's
    other = {**row, "TABLE_NAME": "p#p#x"}
    found = advisor.fragmentation_items([row, other], {"d/p#p#x"})
    assert [i["table_name"] for i in found] == ["p#p#x"]
