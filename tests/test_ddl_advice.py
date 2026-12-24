"""ddl_advice: version/flavor matrix, risks and the read-only guarantee."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import ddl
from tests.fakes import PROFILES, profile_session

OPS = ddl.OPERATIONS
MY57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MY8021 = ServerInfo("mysql", (8, 0, 21), "8.0.21")
MY8029 = ServerInfo("mysql", (8, 0, 29), "8.0.29")
MY84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MARIA106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")
MARIA118 = ServerInfo("mariadb", (11, 8, 2), "11.8.2-MariaDB")


def head(engine="InnoDB", row_format="Dynamic", size=50 * ddl.MB):
    return {
        "table_schema": "app",
        "table_name": "orders",
        "table_type": "BASE TABLE",
        "engine": engine,
        "row_format": row_format,
        "collation": "utf8mb4_general_ci",
        "table_rows": 1000,
        "data_length": size,
        "index_length": 0,
        "data_free": 0,
        "auto_increment": None,
        "create_time": None,
        "update_time": None,
    }


def session(
    info, base_id="mysql-8.0.36", binlog_format="ROW", long_tx=0, fulltext=False, **head_kw
):
    base = next(p for p in PROFILES if p.id == base_id)
    profile = replace(base, info=info, variables={**base.variables, "binlog_format": binlog_format})
    s = profile_session(profile)
    s.responses.insert(
        0,
        (
            re.compile(
                r"FROM information_schema\.TABLES\s+WHERE TABLE_SCHEMA = %s AND TABLE_NAME", re.S
            ),
            lambda sql, args: [head(**head_kw)],
        ),
    )
    if fulltext:
        s.responses.insert(
            0,
            (
                re.compile(r"FROM information_schema\.STATISTICS", re.S),
                lambda sql, args: [
                    {
                        "index_name": "PRIMARY",
                        "non_unique": 0,
                        "seq": 1,
                        "column_name": "id",
                        "sub_part": None,
                        "index_type": "BTREE",
                        "cardinality": 1000,
                    },
                    {
                        "index_name": "ft_body",
                        "non_unique": 1,
                        "seq": 1,
                        "column_name": "body",
                        "sub_part": None,
                        "index_type": "FULLTEXT",
                        "cardinality": None,
                    },
                ],
            ),
        )
    if long_tx:
        s.responses.insert(
            0,
            (
                re.compile(r"FROM information_schema\.INNODB_TRX t", re.S),
                lambda sql, args: [
                    {"trx_id": str(i), "pid": i, "age_seconds": 900, "query": None}
                    for i in range(long_tx)
                ],
            ),
        )
    return s


def advise(info, op, **kw):
    return tools.ddl_advice(session(info, **kw), "app", "orders", op)


def pair(report):
    return report["algorithm"], report["lock"], report["rebuild"]


def test_add_column_matrix():
    assert pair(advise(MY57, "add_column")) == ("INPLACE", "NONE", True)
    r = advise(MY8021, "add_column")
    assert pair(r) == ("INSTANT", "DEFAULT", False)
    assert "last column" in r["summary"]
    r = advise(MY8029, "add_column")
    assert pair(r) == ("INSTANT", "DEFAULT", False) and "any position" in r["summary"]
    assert pair(advise(MY84, "add_column")) == ("INSTANT", "DEFAULT", False)
    assert pair(advise(MARIA106, "add_column")) == ("INSTANT", "NONE", False)
    assert "any position" in advise(MARIA118, "add_column")["summary"]


def test_not_null_default_is_instant_where_add_column_is():
    r = advise(MY84, "add_column_not_null_default")
    assert pair(r) == ("INSTANT", "DEFAULT", False)
    assert "constant DEFAULT" in r["caveats"][0]
    assert pair(advise(MY57, "add_column_not_null_default")) == ("INPLACE", "NONE", True)


def test_drop_column_instant_from_8029_and_mariadb_104():
    assert pair(advise(MY57, "drop_column")) == ("INPLACE", "NONE", True)
    assert pair(advise(MY8021, "drop_column")) == ("INPLACE", "NONE", True)
    assert pair(advise(MY8029, "drop_column"))[0] == "INSTANT"
    assert pair(advise(MARIA118, "drop_column"))[0] == "INSTANT"


def test_rename_column_versions():
    assert pair(advise(MY57, "rename_column")) == ("INPLACE", "NONE", False)
    assert pair(advise(MY84, "rename_column"))[0] == "INSTANT"
    assert pair(advise(MARIA118, "rename_column"))[0] == "INSTANT"


@pytest.mark.parametrize("info", [MY57, MY84, MARIA118])
def test_flavor_independent_operations(info):
    assert pair(advise(info, "change_column_type")) == ("COPY", "SHARED", True)
    assert pair(advise(info, "change_charset")) == ("COPY", "SHARED", True)
    assert pair(advise(info, "add_index")) == ("INPLACE", "NONE", False)
    assert pair(advise(info, "drop_index")) == ("INPLACE", "NONE", False)
    assert pair(advise(info, "add_fk")) == ("INPLACE", "NONE", False)
    assert pair(advise(info, "optimize")) == ("INPLACE", "NONE", True)


def test_compressed_and_non_innodb_downgrade_instant():
    r = advise(MY84, "add_column", row_format="Compressed")
    assert pair(r) == ("INPLACE", "NONE", True) and "COMPRESSED" in r["summary"]
    r = advise(MY84, "add_column", engine="MyISAM")
    assert pair(r) == ("COPY", "SHARED", True) and "MyISAM" in r["summary"]


@pytest.mark.parametrize(
    "info, expected",
    [(MY57, "COPY"), (MY84, "COPY"), (MARIA106, "INPLACE"), (MARIA118, "INPLACE")],
)
@pytest.mark.parametrize(
    "op", ["add_column", "add_column_not_null_default", "drop_column", "optimize"]
)
def test_fulltext_index_blocks_instant_and_lock_none(info, expected, op):
    r = advise(info, op, fulltext=True)
    assert pair(r) == (expected, "SHARED", True)
    assert "FULLTEXT" in r["summary"]
    assert r["risks"]["rebuild"]["level"] != "none"


def test_fulltext_index_leaves_other_operations_alone():
    for op in ("rename_column", "add_index", "drop_index", "change_column_type"):
        assert pair(advise(MY84, op, fulltext=True)) == pair(advise(MY84, op))


def test_fulltext_index_does_not_override_a_non_innodb_engine():
    r = advise(MY84, "add_column", fulltext=True, engine="MyISAM")
    assert pair(r) == ("COPY", "SHARED", True) and "MyISAM" in r["summary"]


def test_risk_levels_follow_size_binlog_and_long_transactions():
    big = advise(MY57, "add_column", size=5 * ddl.GB, binlog_format="STATEMENT", long_tx=2)
    assert big["risks"]["rebuild"]["level"] == "high"
    assert big["risks"]["replica_lag"]["level"] == "high"
    assert big["risks"]["replica_lag"]["binlog_format"] == "STATEMENT"
    assert big["risks"]["metadata_lock_queue"]["level"] == "high"
    assert big["risks"]["metadata_lock_queue"]["long_transactions"] == 2
    instant = advise(MY84, "add_column", size=5 * ddl.GB)
    assert instant["risks"]["rebuild"]["level"] == "none"
    assert instant["risks"]["replica_lag"]["level"] == "low"
    assert instant["risks"]["metadata_lock_queue"]["level"] == "low"
    small = advise(MY57, "add_column", size=10 * ddl.MB)
    assert small["risks"]["rebuild"]["level"] == "low"


def test_advice_text_is_not_ddl_and_mentions_the_replica_check():
    r = advise(MARIA118, "add_index", base_id="mariadb-10.6.18")
    assert r["ddl_emitted"] is False
    text = " ".join(r["advice"])
    assert "ALGORITHM=INPLACE, LOCK=NONE on a replica" in text
    assert not re.search(r"\bALTER\s+TABLE\s+\S+\s+(ADD|DROP|MODIFY|CHANGE)\b", text, re.I)
    assert r["server"]["flavor"] == "mariadb"


def test_unknown_table_and_bad_operation():
    s = session(MY84)
    s.responses.insert(
        0,
        (
            re.compile(
                r"FROM information_schema\.TABLES\s+WHERE TABLE_SCHEMA = %s AND TABLE_NAME", re.S
            ),
            [],
        ),
    )
    assert tools.ddl_advice(s, "app", "nope", "add_index") == {
        "found": False,
        "schema": "app",
        "table": "nope",
        "operation": "add_index",
    }
    with pytest.raises(ValueError, match="operation must be one of"):
        tools.ddl_advice(session(MY84), "app", "orders", "truncate")
    with pytest.raises(ValueError, match="non-empty"):
        tools.ddl_advice(session(MY84), "", "orders", "add_index")


@pytest.mark.parametrize("op", OPS)
def test_every_operation_answers_and_stays_read_only(op):
    s = session(MY84)
    r = tools.ddl_advice(s, "app", "orders", op)
    assert r["found"] and r["algorithm"] in ("INSTANT", "INPLACE", "COPY")
    for sql, _ in s.queries:
        assert re.match(r"\s*(SELECT|SHOW|EXPLAIN|WITH)\b", sql, re.I), sql


def test_no_new_statement_kinds():
    """The collector adds no SQL of its own: it calls table_detail, long_transactions and
    Session.variables only."""
    import ast
    from pathlib import Path

    src = Path(ddl.__file__).resolve().parents[1] / "collectors" / "ddl_advice.py"
    tree = ast.parse(src.read_text(encoding="utf-8"))
    sql_words = re.compile(r"\b(SELECT|SHOW|ALTER|CREATE|DROP|INSERT|UPDATE|DELETE)\b\s+\w")
    strings = [
        n.value
        for n in ast.walk(tree)
        if isinstance(n, ast.Constant) and isinstance(n.value, str) and not n.value.startswith(" ")
    ]
    code_strings = [
        v for v in strings if sql_words.search(v) and "\n" not in v.strip() and len(v) > 25
    ]
    assert code_strings == [] or all("Advice for one ALTER" in v for v in code_strings)
    calls = {
        n.func.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    }
    assert {"table_detail", "long_transactions"} <= calls
    assert "execute" not in src.read_text(encoding="utf-8")
