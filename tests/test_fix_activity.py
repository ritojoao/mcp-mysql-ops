"""Fixes for sessions, DDL progress, client activity and variables."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors.activity import ddl_target, is_ddl_statement

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

PS_ON = ("@@performance_schema", [{"v": "1"}])


def _summary_session(groups):
    def rows(sql, args):
        if args is not None:
            sql % tuple(args)  # pymysql formats the statement like this when args are bound
        return groups

    return FakeSession(
        MYSQL84,
        [
            PS_ON,
            (r"GROUP BY USER", rows),
            ("SHOW GLOBAL STATUS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )


def test_connection_summary_limit_bounds_groups_and_flags_the_cut():
    groups = [{"user": f"u{i}", "sessions": 1} for i in range(3)]
    s = _summary_session(groups)
    res = tools.connection_summary(s, limit=2)
    assert len(res["by_user_host_db_command"]) == 2
    assert res["truncated"] is True
    [(sql, args)] = [q for q in s.queries if "GROUP BY USER" in q[0]]
    assert "LIMIT %s" in sql and args == [3]


def test_connection_summary_without_limit_is_unchanged():
    s = _summary_session([{"user": "a", "sessions": 1}])
    res = tools.connection_summary(s)
    assert "truncated" not in res
    [(sql, args)] = [q for q in s.queries if "GROUP BY USER" in q[0]]
    assert "LIMIT" not in sql and args is None


@pytest.mark.parametrize(
    "sql",
    [
        "CREATE OR REPLACE INDEX i ON shop.orders(a)",
        "CREATE ONLINE INDEX i ON shop.orders(a)",
        "CREATE OR REPLACE OFFLINE UNIQUE INDEX i ON shop.orders(a)",
    ],
)
def test_mariadb_create_index_variants_are_ddl(sql):
    assert is_ddl_statement(sql)
    assert ddl_target(sql) == ("shop", "orders")


def test_alter_table_if_exists_names_the_table():
    assert ddl_target("ALTER TABLE IF EXISTS shop.orders ADD c int") == ("shop", "orders")
    assert ddl_target("ALTER ONLINE TABLE IF EXISTS `orders` ADD c int") == (None, "orders")


@pytest.mark.parametrize("info", [MARIADB118, MYSQL57], ids=["mariadb", "mysql57"])
def test_ddl_progress_counts_waiters_when_the_mdl_instrument_is_off(info):
    def session(pid, sql, state):
        return {"pid": pid, "user": "u", "time": 5, "state": state, "info": sql}

    s = FakeSession(
        info,
        [
            PS_ON,
            (r"setup_instruments\s+WHERE NAME = 'wait/lock/metadata", [{"ENABLED": "NO"}]),
            (r"performance_schema\.metadata_locks", []),
            (r"events_stages_current|setup_instruments|setup_consumers", []),
            (
                r"PROCESSLIST",
                [
                    session(1, "ALTER TABLE shop.orders ADD c int", "altering table"),
                    session(2, "SELECT * FROM shop.orders", "Waiting for table metadata lock"),
                ],
            ),
        ],
    )
    res = tools.ddl_progress(s)
    assert res["ddl"][0]["blocked_pids"] == [2]
    assert any(
        c["check"] == "ddl_progress.metadata_locks" and "disabled" in c["reason"]
        for c in res["skipped_checks"]
    )


def _client_session(accounts, sba):
    return FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("SHOW GLOBAL VARIABLES", []),
            ("SHOW GLOBAL STATUS", []),
            (r"performance_schema\.accounts", accounts),
            (r"performance_schema\.host_cache", []),
            (r"performance_schema\.status_by_account", sba),
        ],
    )


def test_host_cache_includes_hosts_with_only_authentication_errors():
    s = _client_session([], [])
    tools.client_activity(s)
    [sql] = s.sql_seen(r"performance_schema\.host_cache")
    assert "OR COUNT_AUTHENTICATION_ERRORS > 0" in sql
    assert "ORDER BY SUM_CONNECT_ERRORS DESC, COUNT_AUTHENTICATION_ERRORS DESC" in sql


def test_status_by_account_follows_the_listed_accounts():
    counters = [{"user": u, "host": "h", "name": "Questions", "value": "1"} for u in ("aaa", "zzz")]

    def sba(sql, args):
        wanted = set(zip(args[:-1:2], args[1:-1:2], strict=True))
        return [r for r in counters if (r["user"], r["host"]) in wanted][: args[-1]]

    accounts = [
        {"user": "zzz", "host": "h", "current_connections": 2, "total_connections": 2},
        {"user": "aaa", "host": "h", "current_connections": 0, "total_connections": 1},
    ]
    res = tools.client_activity(_client_session(accounts, sba), limit=1)
    assert [a["user"] for a in res["status_by_account"]] == ["zzz"]
    res = tools.client_activity(_client_session(accounts, sba), limit=2)
    assert [a["user"] for a in res["status_by_account"]] == ["zzz", "aaa"]


def test_status_by_account_is_not_queried_without_accounts():
    s = _client_session([], [])
    assert tools.client_activity(s)["status_by_account"] == []
    assert s.sql_seen(r"status_by_account") == []


def test_variables_flags_a_cut_result():
    rows = [{"Variable_name": f"v{i:04}", "Value": "1"} for i in range(2100)]
    s = FakeSession(MYSQL84, [("SHOW GLOBAL VARIABLES", rows)])
    res = tools.variables(s, "%")
    assert len(res["variables"]) == 2000
    assert res["truncated"] is True and res["total"] == 2100
    assert len(tools.variables(s, "%", limit=200)["variables"]) == 200


def test_variables_returns_more_than_200_matches_by_default():
    rows = [{"Variable_name": f"v{i:03}", "Value": "1"} for i in range(700)]
    res = tools.variables(FakeSession(MYSQL84, [("SHOW GLOBAL VARIABLES", rows)]), "%")
    assert len(res["variables"]) == 700 and "truncated" not in res
