"""upgrade_check: each rule fires and stays quiet, target validation, MariaDB."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.compat import ServerInfo

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

MYSQL80 = ServerInfo("mysql", (8, 0, 36), "8.0.36")


def make(
    info,
    *,
    variables=None,
    sources=None,
    native=(),
    utf8=(),
    utf8_tables=(),
    types=(),
    words_cols=(),
    words_tabs=(),
    parts=(),
):
    data = variables or {}

    def var_rows(sql, args):
        return [{"Variable_name": n, "Value": data[n]} for n in args if n in data]

    responses = [
        ("SHOW GLOBAL VARIABLES", var_rows),
        ("FROM mysql.user", list(native)),
        ("FROM information_schema.COLUMNS WHERE CHARACTER_SET_NAME", list(utf8)),
        ("TABLE_COLLATION REGEXP", list(utf8_tables)),
        ("zerofill_n", list(types)),
        ("UPPER\\(COLUMN_NAME\\)", list(words_cols)),
        ("UPPER\\(TABLE_NAME\\)", list(words_tabs)),
        ("LOCATE\\('partitioned'", list(parts)),
    ]
    if sources is None:
        responses.append(
            ("variables_info", pymysql.err.ProgrammingError(1146, "no variables_info"))
        )
    else:
        responses.append(
            ("variables_info", [{"VARIABLE_NAME": n, "VARIABLE_SOURCE": "GLOBAL"} for n in sources])
        )
    return FakeSession(info, responses)


def ids(res):
    return {f["id"]: f for f in res["findings"]}


# --- target selection ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "version,expected",
    [
        ((5, 7, 44), "8.0"),
        ((8, 0, 36), "8.4"),
        ((8, 2, 0), "8.4"),
        ((8, 4, 0), "9.0"),
    ],
)
def test_default_target_is_next_version(version, expected):
    assert advisor.upgrade_path(version, None)[-1][1] == expected


def test_path_is_cumulative_and_validated():
    assert advisor.upgrade_path((5, 7, 44), "8.4") == [("5.7", "8.0"), ("8.0", "8.4")]
    for bad in ("7.0", "8.1", "latest"):
        with pytest.raises(ValueError, match="unknown target"):
            advisor.upgrade_path((5, 7, 44), bad)
    with pytest.raises(ValueError, match="not newer"):
        advisor.upgrade_path((8, 4, 0), "8.0")
    with pytest.raises(ValueError, match="no later"):
        advisor.upgrade_path((9, 0, 0), None)
    with pytest.raises(ValueError, match="5.7 and later"):
        advisor.upgrade_current((5, 6, 40))


def test_invalid_target_raises_from_the_tool():
    with pytest.raises(ValueError, match="unknown target"):
        tools.upgrade_check(make(MYSQL57), "nope")
    with pytest.raises(ValueError, match="unknown target"):
        tools.upgrade_check(make(MARIADB118), "nope")
    with pytest.raises(ValueError, match="not newer"):
        tools.upgrade_check(make(MYSQL84), "8.0")


def test_mariadb_reports_unsupported_target_without_queries():
    s = make(MARIADB118)
    res = tools.upgrade_check(s, "8.0")
    assert res["unsupported_target"] is True and res["findings"] == []
    assert res["skipped_checks"] and not s.queries


# --- variables ---------------------------------------------------------------------------


def test_removed_variable_at_non_default_fires_on_57():
    s = make(MYSQL57, variables={"query_cache_type": "ON", "innodb_large_prefix": "ON"})
    res = tools.upgrade_check(s)
    f = ids(res)["upgrade_removed_variables"]
    assert f["severity"] == "critical"
    assert [e["variable"] for e in f["evidence"]] == ["query_cache_type"]
    assert res["target"] == "8.0" and res["path"] == ["5.7->8.0"]


def test_removed_variable_at_default_is_quiet():
    res = tools.upgrade_check(make(MYSQL57, variables={"query_cache_type": "OFF"}))
    assert "upgrade_removed_variables" not in ids(res)


def test_variables_info_decides_when_available_on_80():
    s = make(
        MYSQL80, variables={"master_info_repository": "TABLE"}, sources=["master_info_repository"]
    )
    res = tools.upgrade_check(s)
    assert ids(res)["upgrade_removed_variables"]["evidence"][0]["variable"] == (
        "master_info_repository"
    )
    s = make(MYSQL80, variables={"master_info_repository": "TABLE"}, sources=[])
    assert "upgrade_removed_variables" not in ids(tools.upgrade_check(s))


def test_deprecated_variable_is_info_and_source_only_needs_variables_info():
    s = make(MYSQL57, variables={"expire_logs_days": "7"})
    assert ids(tools.upgrade_check(s))["upgrade_deprecated_variables"]["severity"] == "info"
    s = make(
        MYSQL80, variables={"innodb_log_file_size": "50331648"}, sources=["innodb_log_file_size"]
    )
    assert "upgrade_deprecated_variables" in ids(tools.upgrade_check(s))
    s = make(MYSQL80, variables={"innodb_log_file_size": "50331648"})  # no variables_info
    res = tools.upgrade_check(s)
    assert "upgrade_deprecated_variables" not in ids(res)
    assert any(c["check"] == "variables_info" for c in res["skipped_checks"])


def test_removed_sql_mode_fires_and_clean_mode_does_not():
    s = make(MYSQL57, variables={"sql_mode": "STRICT_TRANS_TABLES,NO_AUTO_CREATE_USER"})
    f = ids(tools.upgrade_check(s))["upgrade_removed_sql_mode"]
    assert f["evidence"] == ["NO_AUTO_CREATE_USER"]
    s = make(MYSQL57, variables={"sql_mode": "STRICT_TRANS_TABLES"})
    assert "upgrade_removed_sql_mode" not in ids(tools.upgrade_check(s))


# --- accounts ----------------------------------------------------------------------------

NATIVE = [{"User": "app", "Host": "%"}]


def test_native_password_severity_depends_on_target():
    assert "upgrade_native_password" not in ids(tools.upgrade_check(make(MYSQL57, native=NATIVE)))
    f = ids(tools.upgrade_check(make(MYSQL80, native=NATIVE)))["upgrade_native_password"]
    assert f["severity"] == "warning" and f["evidence"] == ["'app'@'%'"]
    f = ids(tools.upgrade_check(make(MYSQL84, native=NATIVE)))["upgrade_native_password"]
    assert f["severity"] == "critical"
    assert "upgrade_native_password" not in ids(tools.upgrade_check(make(MYSQL80)))


def test_native_password_title_counts_exact_below_the_row_cap():
    rows = [{"User": f"u{i}", "Host": "%"} for i in range(3)]
    f = ids(tools.upgrade_check(make(MYSQL80, native=rows)))["upgrade_native_password"]
    assert f["title"].startswith("3 account(s) use mysql_native_password")


def test_native_password_title_says_at_least_when_capped():
    rows = [{"User": f"u{i}", "Host": "%"} for i in range(200)]
    f = ids(tools.upgrade_check(make(MYSQL80, native=rows)))["upgrade_native_password"]
    assert f["title"].startswith("at least 200 account(s) use mysql_native_password")


def test_partition_title_says_at_least_when_capped():
    rows = [{"schema_name": "d", "table_name": f"t{i}", "engine": "MyISAM"} for i in range(200)]
    f = ids(tools.upgrade_check(make(MYSQL57, parts=rows)))["upgrade_non_innodb_partitions"]
    assert f["title"].startswith("at least 200 partitioned table(s)")


# --- schema ------------------------------------------------------------------------------


def test_utf8mb3_fires_and_is_quiet_when_absent():
    cols = [{"schema_name": "app", "tables_n": 2, "columns_n": 5}]
    f = ids(tools.upgrade_check(make(MYSQL57, utf8=cols)))["upgrade_utf8mb3"]
    assert f["severity"] == "info" and f["evidence"]["columns_by_schema"] == cols
    tabs = [{"schema_name": "app", "tables_n": 1}]
    assert "upgrade_utf8mb3" in ids(tools.upgrade_check(make(MYSQL57, utf8_tables=tabs)))
    assert "upgrade_utf8mb3" not in ids(tools.upgrade_check(make(MYSQL57)))


def test_deprecated_column_types_fire_and_stay_quiet():
    rows = [{"schema_name": "app", "zerofill_n": 1, "float_md_n": 2, "display_width_n": 30}]
    assert "upgrade_deprecated_column_types" in ids(tools.upgrade_check(make(MYSQL57, types=rows)))
    assert "upgrade_deprecated_column_types" not in ids(tools.upgrade_check(make(MYSQL57)))


def test_reserved_word_clash_fires_on_80_not_on_clean_schema():
    cols = [{"schema_name": "app", "table_name": "t", "name": "rank"}]
    tabs = [{"schema_name": "app", "name": "groups"}]
    f = ids(tools.upgrade_check(make(MYSQL57, words_cols=cols, words_tabs=tabs)))
    assert f["upgrade_reserved_words"]["severity"] == "warning"
    assert "upgrade_reserved_words" not in ids(tools.upgrade_check(make(MYSQL57)))


def test_reserved_word_lists_by_step():
    s = make(MYSQL80, words_cols=[{"schema_name": "a", "table_name": "t", "name": "qualify"}])
    assert "upgrade_reserved_words" in ids(tools.upgrade_check(s))
    queries = " ".join(q for q, _ in s.queries)
    assert "UPPER(COLUMN_NAME)" in queries
    _, args = next((q, a) for q, a in s.queries if "UPPER(COLUMN_NAME)" in q)
    assert "QUALIFY" in args and "RANK" not in args  # 8.0 -> 8.4 words only
    assert not advisor.UPGRADE_RESERVED_WORDS[("8.4", "9.0")]


def test_non_innodb_partitions_only_on_57_path():
    parts = [{"schema_name": "app", "table_name": "p", "engine": "MyISAM"}]
    f = ids(tools.upgrade_check(make(MYSQL57, parts=parts)))["upgrade_non_innodb_partitions"]
    assert f["severity"] == "critical"
    assert "upgrade_non_innodb_partitions" not in ids(tools.upgrade_check(make(MYSQL57)))
    s = make(MYSQL80, parts=parts)
    assert "upgrade_non_innodb_partitions" not in ids(tools.upgrade_check(s))
    assert not [q for q, _ in s.queries if "partitioned" in q]


def test_old_temporal_is_reported_as_skipped_on_57_only():
    res = tools.upgrade_check(make(MYSQL57))
    assert any(c["check"] == "old_temporal_columns" for c in res["skipped_checks"])
    res = tools.upgrade_check(make(MYSQL80))
    assert not any(c["check"] == "old_temporal_columns" for c in res["skipped_checks"])


# --- robustness --------------------------------------------------------------------------


def test_denied_check_is_skipped_not_fatal_and_findings_are_ranked():
    s = FakeSession(
        MYSQL57,
        [
            (
                "SHOW GLOBAL VARIABLES",
                lambda q, a: [{"Variable_name": "sql_mode", "Value": "ORACLE"}],
            ),
            ("FROM mysql.user", pymysql.err.OperationalError(1142, "SELECT denied")),
            ("FROM information_schema", []),
        ],
    )
    res = tools.upgrade_check(s)
    assert any(c["check"] == "native_password_accounts" for c in res["skipped_checks"]) is False
    assert res["findings"][0]["severity"] == "critical"
    s2 = make(MYSQL80, native=NATIVE)
    s2.responses = [r for r in s2.responses]  # sanity: unchanged fake still works
    assert tools.upgrade_check(s2)["counts_by_severity"]["warning"] == 1
    # a denied check on 8.0 -> 8.4 lands in skipped_checks
    s3 = FakeSession(
        MYSQL80,
        [
            ("SHOW GLOBAL VARIABLES", []),
            ("variables_info", []),
            ("FROM mysql.user", pymysql.err.OperationalError(1142, "SELECT denied")),
            ("FROM information_schema", []),
        ],
    )
    res = tools.upgrade_check(s3)
    assert any(c["check"] == "native_password_accounts" for c in res["skipped_checks"])


def test_every_rule_is_read_only_selects():
    s = make(MYSQL57, variables={"sql_mode": "ORACLE"})
    tools.upgrade_check(s)
    for q, _ in s.queries:
        assert q.lstrip().upper().startswith(("SELECT", "SHOW")), q


def test_no_variable_rules_on_the_step_sends_no_empty_in_list():
    # 8.4 -> 9.0 carries no variable rules; ``IN ()`` is a syntax error on MySQL 8+.
    s = make(MYSQL84, sources=[])
    res = tools.upgrade_check(s)
    assert not [q for q, _ in s.queries if "variables_info" in q]
    assert not [x for x in res["skipped_checks"] if x["check"] == "variables_info"]
