from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

SYNTAX = pymysql.err.ProgrammingError(1064, "You have an error in your SQL syntax")
DENIED = pymysql.err.OperationalError(1227, "Access denied; you need the REPLICATION SLAVE privilege")

REPLICA_ROW = {
    "Replica_IO_Running": "Yes",
    "Replica_SQL_Running": "Yes",
    "Seconds_Behind_Source": 0,
    "Source_Host": "h",
}


def test_first_supported_falls_back_on_syntax_error():
    s = FakeSession(
        MYSQL84,
        [("SHOW REPLICA STATUS", SYNTAX), ("SHOW SLAVE STATUS", [{"Slave_IO_Running": "Yes"}])],
    )
    used, rows = s.first_supported(["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"])
    assert used == "SHOW SLAVE STATUS"
    assert rows == [{"Slave_IO_Running": "Yes"}]
    assert [q for q, _ in s.queries] == ["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"]


def test_first_supported_does_not_swallow_other_errors():
    boom = pymysql.err.OperationalError(1045, "denied")
    s = FakeSession(MYSQL84, [("SHOW REPLICA STATUS", boom)])
    with pytest.raises(pymysql.err.OperationalError):
        s.first_supported(["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"])
    assert len(s.queries) == 1


def test_replication_status_marks_connected_replicas_unavailable_on_1227():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW REPLICA STATUS", [REPLICA_ROW]),
            ("SHOW BINARY LOG STATUS", [{"File": "bin.000001", "Position": 4}]),
            ("SHOW REPLICAS", DENIED),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "server_id", "Value": "1"}]),
        ],
    )
    res = tools.replication_status(s)
    assert res["connected_replicas"]["available"] is False
    assert "REPLICATION SLAVE" in res["connected_replicas"]["reason"]
    assert res["replica"]["is_replica"] is True
    assert "errors" not in res


def test_replication_status_uses_slave_syntax_on_old_server():
    s = FakeSession(
        MYSQL57,
        [
            ("SHOW SLAVE STATUS", []),
            ("SHOW MASTER STATUS", []),
            ("SHOW SLAVE HOSTS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    res = tools.replication_status(s)
    assert res["replica"]["statement"] == "SHOW SLAVE STATUS"
    assert not s.sql_seen(r"SHOW REPLICA")


def test_replication_status_unexpected_error_goes_to_errors():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW REPLICA STATUS", pymysql.err.OperationalError(2013, "lost connection")),
            ("SHOW BINARY LOG STATUS", []),
            ("SHOW REPLICAS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    res = tools.replication_status(s)
    assert "replica" in res["errors"]


def lock_responses(extra=()):
    return [
        *extra,
        ("@@performance_schema", [{"v": 1}]),
        ("performance_schema.metadata_locks", []),
        ("performance_schema.setup_instruments", [{"ENABLED": "YES"}]),
    ]


def test_lock_waits_uses_performance_schema_on_mysql8():
    s = FakeSession(MYSQL84, lock_responses([("data_lock_waits", [])]))
    res = tools.lock_waits(s)
    assert res["row_lock_source"] == "performance_schema"
    assert s.sql_seen("data_lock_waits")
    assert not s.sql_seen("INNODB_LOCK_WAITS")


@pytest.mark.parametrize("info", [MYSQL57, MARIADB118], ids=["mysql57", "mariadb"])
def test_lock_waits_uses_information_schema_on_old_mysql_and_mariadb(info):
    s = FakeSession(info, lock_responses([("INNODB_LOCK_WAITS", [])]))
    res = tools.lock_waits(s)
    assert res["row_lock_source"] == "information_schema"
    assert not s.sql_seen("data_lock_waits")


def test_lock_waits_view_error_becomes_unavailable_section():
    s = FakeSession(
        MYSQL84,
        lock_responses([("data_lock_waits", pymysql.err.OperationalError(1142, "SELECT denied"))]),
    )
    res = tools.lock_waits(s)
    assert res["row_lock_waits"]["available"] is False
    assert res["metadata_lock_waits"] == []


def test_top_queries_unavailable_when_performance_schema_off():
    s = FakeSession(MARIADB118, [("@@performance_schema", [{"v": 0}])])
    res = tools.top_queries(s)
    assert res["available"] is False
    assert "performance_schema" in res["reason"]
    assert len(s.queries) == 1


def test_unused_indexes_unavailable_when_performance_schema_off():
    s = FakeSession(MARIADB118, [("@@performance_schema", [{"v": "0"}])])
    res = tools.unused_indexes(s)
    assert res["available"] is False
    assert len(s.queries) == 1


def test_explain_digest_unavailable_when_performance_schema_off():
    s = FakeSession(MARIADB118, [("@@performance_schema", [{"v": 0}])])
    res = tools.explain_digest(s, "0" * 64)
    assert res["available"] is False
    assert not s.sql_seen("EXPLAIN")


@pytest.mark.parametrize("digest", ["", "xyz", "0" * 31, "0" * 65, "A" * 64, "0" * 64 + ";"])
def test_explain_digest_rejects_bad_digest_before_any_sql(digest):
    s = FakeSession(MYSQL84, [])
    with pytest.raises(ValueError):
        tools.explain_digest(s, digest)
    assert s.queries == []


def test_unused_indexes_joins_statistics_for_non_unique_only():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            ("table_io_waits_summary_by_index_usage", []),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
        ],
    )
    tools.unused_indexes(s)
    sql = s.sql_seen("table_io_waits_summary_by_index_usage")[0]
    assert "information_schema.STATISTICS" in sql
    assert "NON_UNIQUE = 1" in sql


def test_users_never_selects_password_columns():
    names = (
        "Host", "User", "plugin", "authentication_string", "Password", "account_locked",
        "password_expired", "Super_priv", "User_attributes",
    )
    s = FakeSession(
        MYSQL84,
        [
            ("information_schema.COLUMNS", [{"c": c} for c in names]),
            ("FROM mysql.user", [{"User": "app", "Host": "%", "plugin": "x", "empty_password": 0}]),
        ],
    )
    res = tools.users(s)
    assert res["accounts"][0]["User"] == "app"
    sql = s.sql_seen("FROM mysql.user")[0]
    select_list = sql.split(" AS empty_password")[0]
    select_list = select_list.rsplit(", (", 1)[0]  # drop the derived empty_password expression
    for secret in ("authentication_string", "Password", "User_attributes"):
        assert f"`{secret.lower()}`" not in select_list.lower(), select_list
    assert "`User`" in select_list and "`plugin`" in select_list


def test_processlist_filters_are_bound_not_interpolated():
    s = FakeSession(MYSQL84, [("information_schema.PROCESSLIST", [])])
    tools.processlist(s, user="app'; DROP TABLE x", db="opsdb", command="Query")
    sql, args = s.queries[0]
    assert "USER = %s" in sql and "DB = %s" in sql and "COMMAND = %s" in sql
    assert "DROP" not in sql
    assert args == [0, "app'; DROP TABLE x", "opsdb", "Query", 50]
    assert "NOT IN ('Sleep'" not in sql  # an explicit command wins over the sleeping filter


def test_processlist_default_hides_sleeping_and_has_no_filters():
    s = FakeSession(MYSQL84, [("information_schema.PROCESSLIST", [])])
    tools.processlist(s)
    sql, args = s.queries[0]
    assert "NOT IN ('Sleep'" in sql
    assert "USER = %s" not in sql
    assert args == [0, 50]


STATUS_UPTIME = [{"Variable_name": "Uptime", "Value": "100"}]


def test_server_status_reads_deadlocks_from_innodb_metrics_on_mysql():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS$", STATUS_UPTIME),
            ("SHOW GLOBAL VARIABLES", []),
            ("INNODB_METRICS", [{"COUNT": 7}]),
        ],
    )
    assert tools.server_status(s)["innodb"]["deadlocks"] == 7


def test_server_status_ignores_innodb_metrics_errors():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS$", STATUS_UPTIME),
            ("SHOW GLOBAL VARIABLES", []),
            ("INNODB_METRICS", pymysql.err.OperationalError(1146, "no table")),
        ],
    )
    assert tools.server_status(s)["innodb"]["deadlocks"] is None


def test_server_status_uses_mariadb_counter_without_metrics_query():
    s = FakeSession(
        MARIADB118,
        [
            (
                "SHOW GLOBAL STATUS$",
                [*STATUS_UPTIME, {"Variable_name": "Innodb_deadlocks", "Value": "3"}],
            ),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    assert tools.server_status(s)["innodb"]["deadlocks"] == 3
    assert not s.sql_seen("INNODB_METRICS")
