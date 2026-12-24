"""upgrade_check fixes: 5.7 defaults, affected columns, MAXDB and the reserved-word lists."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools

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


def _column_session(columns):
    counts = [{"schema_name": "app", "zerofill_n": 1, "float_md_n": 0, "display_width_n": 1}]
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
    res = tools.upgrade_check(_column_session([_column(i) for i in range(51)]))
    (row,) = ids(res)["upgrade_deprecated_column_types"]["evidence"]
    assert len(row["columns"]) == 50 and row["columns_truncated"] is True


def test_maxdb_is_a_removed_sql_mode():
    res = tools.upgrade_check(make(MYSQL57, variables={"sql_mode": "MAXDB"}))
    assert ids(res)["upgrade_removed_sql_mode"]["evidence"] == ["MAXDB"]


def test_reserved_word_lists_match_the_servers():
    first = advisor.UPGRADE_RESERVED_WORDS[("5.7", "8.0")]
    assert "INTERSECT" in first
    assert not {"ARRAY", "MEMBER"} & set(first)
    assert advisor.UPGRADE_RESERVED_WORDS[("8.0", "8.4")] == ("QUALIFY", "TABLESAMPLE")
