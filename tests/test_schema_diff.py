"""schema_diff: pure diff, snapshot reader and two-target orchestration with FakeSession."""

from __future__ import annotations

from contextlib import contextmanager

import pymysql

from mcp_mysql_ops import server
from mcp_mysql_ops.collectors import fleet
from mcp_mysql_ops.db import Settings
from mcp_mysql_ops.rules.schema import diff_schema_snapshots
from tests.fakes import MYSQL84, FakeSession

DOWN = "Cannot connect to MySQL server"


def _tbl(name="orders"):
    return {"s": "app", "n": name, "engine": "InnoDB", "collation": "utf8mb4_0900_ai_ci"}


def _col(table, col, type_="int", nullable="NO", dflt=None, collation=None):
    return {
        "s": "app",
        "n": table,
        "col": col,
        "type": type_,
        "nullable": nullable,
        "dflt": dflt,
        "charset": None,
        "collation": collation,
    }


def _idx(table, name, col, seq=1, non_unique=1, sub_part=None):
    return {
        "s": "app",
        "n": table,
        "idx": name,
        "non_unique": non_unique,
        "seq": seq,
        "col": col,
        "sub_part": sub_part,
        "type": "BTREE",
    }


def _session(tables, columns, indexes):
    return FakeSession(
        MYSQL84,
        [
            ("FROM information_schema.TABLES t WHERE", tables),
            ("FROM information_schema.COLUMNS c", columns),
            ("FROM information_schema.STATISTICS x", indexes),
        ],
    )


BASE_COLS = [
    _col("orders", "id"),
    _col("orders", "note", "varchar(40)", "YES", "secret-default"),
]
BASE_IDX = [_idx("orders", "PRIMARY", "id", non_unique=0), _idx("orders", "k_note", "note")]


def _opener(sessions):
    @contextmanager
    def opener(st):
        item = sessions[st.host]
        if isinstance(item, BaseException):
            raise item
        yield item

    return opener


def _diff(sessions, schema=None, **kw):
    st = Settings(host="h-a", targets={"b": Settings(host="h-b"), "c": Settings(host="h-c")}, **kw)
    return fleet.schema_diff(
        st, "default", "b", schema, opener=_opener(sessions), mapper=server.map_error,
        budget_seconds=20,
    )  # fmt: skip


def test_identical():
    mk = lambda: _session([_tbl()], BASE_COLS, BASE_IDX)  # noqa: E731
    out = _diff({"h-a": mk(), "h-b": mk()})
    assert out["identical"] is True and out["errors"] == []
    assert out["tables_compared"] == 1 and out["truncated"] is False
    assert out["counts"] == {
        "tables_only_in_a": 0,
        "tables_only_in_b": 0,
        "column_differences": 0,
        "index_differences": 0,
    }


def test_extra_table_on_one_side():
    a = _session([_tbl(), _tbl("audit")], BASE_COLS, BASE_IDX)
    b = _session([_tbl()], BASE_COLS, BASE_IDX)
    out = _diff({"h-a": a, "h-b": b})
    assert out["identical"] is False
    assert out["tables_only_in_a"] == ["app.audit"] and out["tables_only_in_b"] == []


def test_column_type_drift_and_redacted_defaults():
    cols_b = [_col("orders", "id", "bigint"), _col("orders", "note", "varchar(40)", "YES", "y")]
    a = _session([_tbl()], BASE_COLS, BASE_IDX)
    b = _session([_tbl()], cols_b, BASE_IDX)
    out = _diff({"h-a": a, "h-b": b})
    by = {d["column"]: d for d in out["column_differences"]}
    assert by["id"]["differences"]["type"] == ["int", "bigint"]
    assert by["note"]["differences"]["default"] == ["<redacted>", "<redacted>"]
    assert "secret-default" not in str(out)


def test_defaults_shown_when_redaction_off():
    cols_b = [_col("orders", "id"), _col("orders", "note", "varchar(40)", "YES", "y")]
    a = _session([_tbl()], BASE_COLS, BASE_IDX)
    b = _session([_tbl()], cols_b, BASE_IDX)
    a.redact_sql = b.redact_sql = False
    out = _diff({"h-a": a, "h-b": b}, redact_sql=False)
    assert out["column_differences"][0]["differences"]["default"] == ["secret-default", "y"]


def test_index_drift():
    idx_b = [
        _idx("orders", "PRIMARY", "id", non_unique=0),
        _idx("orders", "k_note", "note", sub_part=10),
        _idx("orders", "k_extra", "id"),
    ]
    a = _session([_tbl()], BASE_COLS, BASE_IDX)
    b = _session([_tbl()], BASE_COLS, idx_b)
    out = _diff({"h-a": a, "h-b": b})
    by = {d["index"]: d for d in out["index_differences"]}
    assert by["k_note"]["kind"] == "different"
    assert by["k_note"]["b"]["columns"] == ["note(10)"]
    assert by["k_extra"]["kind"] == "only_in_b"


def test_one_target_unreachable_gives_partial_output():
    a = _session([_tbl()], BASE_COLS, BASE_IDX)
    out = _diff({"h-a": a, "h-b": pymysql.err.OperationalError(2003, DOWN)})
    assert out["identical"] is None
    assert out["errors"][0]["target"] == "b"
    assert out["targets"]["a"]["status"] == "ok" and out["targets"]["b"]["status"] == "unreachable"
    assert any(s["check"] == "schema_diff.b" for s in out["skipped_checks"])


def test_statement_timeout_is_an_error_entry():
    a = _session([_tbl()], BASE_COLS, BASE_IDX)
    b = _session([_tbl()], pymysql.err.OperationalError(3024, "max_execution_time"), BASE_IDX)
    out = _diff({"h-a": a, "h-b": b})
    assert out["errors"] and "timeout" in out["errors"][0]["error"].lower()


def test_unknown_target_raises():
    st = Settings(host="h-a")
    try:
        fleet.schema_diff(st, "default", "nope", opener=_opener({}))
    except ValueError as exc:
        assert "nope" in str(exc)
    else:
        raise AssertionError("expected ValueError")


def test_diff_pure_caps_lists():
    ta = [{"table": f"app.t{i}"} for i in range(250)]
    out = diff_schema_snapshots({"tables": ta}, {"tables": []})
    assert len(out["tables_only_in_a"]) == 200 and out["tables_only_in_a_not_shown"] == 50
    assert out["counts"]["tables_only_in_a"] == 250


def test_mariadb_null_default_equals_sql_null():
    col_a = {"table": "app.t", "column": "c", "type": "int", "nullable": "YES", "default": None}
    col_b = dict(col_a, default="NULL")
    snap = {"tables": [{"table": "app.t"}], "indexes": []}
    out = diff_schema_snapshots({**snap, "columns": [col_a]}, {**snap, "columns": [col_b]})
    assert out["identical"] is True
