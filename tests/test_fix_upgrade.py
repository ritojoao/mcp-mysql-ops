"""upgrade_check fixes: 5.7 defaults, affected columns, MAXDB and the reserved-word lists."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.compat import ServerInfo

from .fakes import MYSQL57, FakeSession
from .test_upgrade import ids, make

STOCK_57 = {
    "default_authentication_plugin": "mysql_native_password",
    "master_info_repository": "FILE",
    "relay_log_info_repository": "FILE",
    "transaction_write_set_extraction": "OFF",
}


@pytest.mark.parametrize("target", ["8.4", "9.0"])
def test_stock_57_defaults_are_not_reported_as_removed(target):
    res = tools.upgrade_check(make(MYSQL57, variables=STOCK_57), target=target)
    assert "upgrade_removed_variables" not in ids(res)
    assert any(c["check"] == "variables_in_config_files" for c in res["skipped_checks"])


def test_non_default_repositories_are_reported_on_57():
    variables = {
        **STOCK_57,
        "master_info_repository": "TABLE",
        "relay_log_info_repository": "TABLE",
    }
    res = tools.upgrade_check(make(MYSQL57, variables=variables), target="8.4")
    evidence = ids(res)["upgrade_removed_variables"]["evidence"]
    assert [e["variable"] for e in evidence] == [
        "master_info_repository",
        "relay_log_info_repository",
    ]


def _counts(schema, matched):
    return {
        "schema_name": schema,
        "zerofill_n": matched,
        "float_md_n": 0,
        "display_width_n": matched,
        "matched_n": matched,
    }


def _column_session(columns, counts=None):
    counts = counts or [_counts("app", len(columns))]
    return FakeSession(
        MYSQL57,
        [
            ("SHOW GLOBAL VARIABLES", []),
            ("AS column_name", columns),
            ("zerofill_n", counts),
            ("FROM mysql.user|FROM information_schema", []),
        ],
    )


def _column(i):
    return {
        "schema_name": "app",
        "table_name": "t",
        "column_name": f"c{i}",
        "column_type": "int(5) unsigned zerofill",
        "zerofill_n": 1,
        "float_md_n": 0,
        "display_width_n": 1,
    }


def test_column_types_finding_names_the_columns():
    res = tools.upgrade_check(_column_session([_column(0)]))
    (row,) = ids(res)["upgrade_deprecated_column_types"]["evidence"]
    assert "matched_n" not in row
    assert row["zerofill_n"] == 1 and row["columns_truncated"] is False
    assert row["columns"] == [
        {
            "table_name": "t",
            "column_name": "c0",
            "column_type": "int(5) unsigned zerofill",
            "attributes": ["zerofill", "display_width"],
        }
    ]


def test_column_list_is_capped_and_marked():
    columns = [_column(i) for i in range(50)]
    res = tools.upgrade_check(_column_session(columns, [_counts("app", 51)]))
    (row,) = ids(res)["upgrade_deprecated_column_types"]["evidence"]
    assert len(row["columns"]) == 50 and row["columns_truncated"] is True


def test_only_schemas_with_unlisted_columns_are_marked_truncated():
    counts = [_counts("app", 1), _counts("zoo", 3)]
    res = tools.upgrade_check(_column_session([_column(0)], counts))
    app, zoo = ids(res)["upgrade_deprecated_column_types"]["evidence"]
    assert app["columns_truncated"] is False
    assert zoo["columns"] == [] and zoo["columns_truncated"] is True


def test_schema_list_cap_is_marked():
    counts = [_counts(f"s{i}", 1) for i in range(51)]
    res = tools.upgrade_check(_column_session([], counts))
    finding = ids(res)["upgrade_deprecated_column_types"]
    assert len(finding["evidence"]) == 50
    assert finding["title"].endswith("only 50 schemas are listed")


@pytest.mark.parametrize("patch,reported", [(30, True), (31, False), (36, False)])
def test_intersect_is_checked_on_80_servers_older_than_8031(patch, reported):
    session = make(ServerInfo("mysql", (8, 0, patch), f"8.0.{patch}"))
    tools.upgrade_check(session, target="8.4")
    args = [a for sql, a in session.queries if "UPPER(TABLE_NAME)" in sql]
    assert ("INTERSECT" in args[0]) is reported


def test_maxdb_is_a_removed_sql_mode():
    res = tools.upgrade_check(make(MYSQL57, variables={"sql_mode": "MAXDB"}))
    assert ids(res)["upgrade_removed_sql_mode"]["evidence"] == ["MAXDB"]


def test_reserved_word_lists_match_the_servers():
    first = advisor.UPGRADE_RESERVED_WORDS[("5.7", "8.0")]
    assert "INTERSECT" in first
    assert not {"ARRAY", "MEMBER"} & set(first)
    assert advisor.UPGRADE_RESERVED_WORDS[("8.0", "8.4")] == ("QUALIFY", "TABLESAMPLE")
