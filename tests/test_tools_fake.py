from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

SYNTAX = pymysql.err.ProgrammingError(1064, "You have an error in your SQL syntax")
DENIED = pymysql.err.OperationalError(
    1227, "Access denied; you need the REPLICATION SLAVE privilege"
)

REPLICA_ROW = {
    "Replica_IO_Running": "Yes",
    "Replica_SQL_Running": "Yes",
    "Seconds_Behind_Source": 0,
    "Source_Host": "h",
}


APPLIER_EMPTY = [
    ("replication_connection_status", []),
    ("replication_applier_status_by_coordinator", []),
    ("replication_applier_status_by_worker", []),
]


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
            ("SHOW BINARY LOGS", []),
            ("SHOW BINARY LOG STATUS", [{"File": "bin.000001", "Position": 4}]),
            ("SHOW REPLICAS", DENIED),
            *APPLIER_EMPTY,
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
            ("SHOW BINARY LOGS", []),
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
            ("SHOW BINARY LOGS", []),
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


def test_unused_indexes_checks_non_unique_without_joining_statistics():
    s = FakeSession(
        MYSQL84,
        [
            ("@@performance_schema", [{"v": 1}]),
            (
                "table_io_waits_summary_by_index_usage",
                [
                    {"table_schema": "app", "table_name": "t", "index_name": "i_a"},
                    {"table_schema": "app", "table_name": "t", "index_name": "uq_b"},
                ],
            ),
            ("information_schema.STATISTICS", [{"TABLE_NAME": "t", "INDEX_NAME": "i_a"}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
        ],
    )
    res = tools.unused_indexes(s)
    # MariaDB cannot push join keys into information_schema.STATISTICS: the join was 16 s on 4000
    # tables, so the catalog is read separately, with constants, for the candidate tables only
    perf_sql = s.sql_seen("table_io_waits_summary_by_index_usage")[0]
    assert "information_schema" not in perf_sql
    stat_sql = s.sql_seen("information_schema.STATISTICS")[0]
    assert "TABLE_SCHEMA = %s AND TABLE_NAME IN (%s)" in stat_sql
    assert "NON_UNIQUE = 1" in stat_sql
    assert [i["index_name"] for i in res["indexes"]] == ["i_a"]


def test_users_never_selects_password_columns():
    names = (
        "Host",
        "User",
        "plugin",
        "authentication_string",
        "Password",
        "account_locked",
        "password_expired",
        "Super_priv",
        "User_attributes",
    )
    s = FakeSession(
        MYSQL84,
        [
            ("information_schema.COLUMNS", [{"c": c} for c in names]),
            ("FROM mysql.user", [{"User": "app", "Host": "%", "plugin": "x", "empty_password": 0}]),
            (r"mysql\.(role_edges|default_roles)", []),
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
    s = FakeSession(MYSQL84, [("@@performance_schema", [{"v": 1}]), ("processlist", [])])
    tools.processlist(s, user="app'; DROP TABLE x", db="opsdb", command="Query")
    sql, args = s.queries[-1]
    assert "USER = %s" in sql and "DB = %s" in sql and "COMMAND = %s" in sql
    assert "DROP" not in sql
    assert args == [0, "app'; DROP TABLE x", "opsdb", "Query", 50]
    assert "NOT IN ('Sleep'" not in sql  # an explicit command wins over the sleeping filter


def test_processlist_default_hides_sleeping_and_has_no_filters():
    s = FakeSession(MYSQL84, [("@@performance_schema", [{"v": 1}]), ("processlist", [])])
    tools.processlist(s)
    sql, args = s.queries[-1]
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


def mariadb_conn_row(name, lag, io="Yes", sql="Yes"):
    return {
        "Connection_name": name,
        "Slave_IO_Running": io,
        "Slave_SQL_Running": sql,
        "Seconds_Behind_Master": lag,
        "Master_Host": f"{name or 'default'}.example",
        "Last_IO_Errno": 0,
        "Last_SQL_Errno": 0,
    }


def test_mariadb_replication_status_lists_every_named_connection():
    s = FakeSession(
        MARIADB118,
        [
            (
                "SHOW ALL REPLICAS STATUS",
                [mariadb_conn_row("", 0), mariadb_conn_row("shard2", 900)],
            ),
            ("SHOW BINARY LOGS", []),
            ("SHOW BINLOG STATUS", []),
            ("SHOW REPLICA HOSTS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    res = tools.replication_status(s)
    assert res["replica"]["statement"] == "SHOW ALL REPLICAS STATUS"
    assert [c["channel"] for c in res["replica"]["channels"]] == ["", "shard2"]
    assert [c["Connection_name"] for c in res["replica"]["channels"]] == ["", "shard2"]
    assert not s.sql_seen("performance_schema")  # MariaDB has no applier tables
    assert "appliers" not in res

    health = advisor.evaluate_health({"replication": res})
    lag = [f for f in health["findings"] if f["id"] == "replication_lag"]
    assert len(lag) == 1 and "shard2" in lag[0]["title"] and lag[0]["severity"] == "critical"


def test_mariadb_all_replicas_status_falls_back_to_slaves_syntax():
    s = FakeSession(
        MARIADB118,
        [
            ("SHOW ALL REPLICAS STATUS", SYNTAX),
            ("SHOW ALL SLAVES STATUS", [mariadb_conn_row("", 0)]),
            ("SHOW BINARY LOGS", []),
            ("SHOW BINLOG STATUS", []),
            ("SHOW REPLICA HOSTS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    assert tools.replication_status(s)["replica"]["statement"] == "SHOW ALL SLAVES STATUS"


WORKER_OK = {
    "channel": "",
    "worker_id": 1,
    "service_state": "ON",
    "last_error_number": 0,
    "last_error_message": "",
    "last_error_timestamp": None,
    "last_applied_transaction": "uuid:5",
    "applying_transaction": "",
    "lag_seconds": "0.250000",
}


def applier_session(workers, queued=""):
    return FakeSession(
        MYSQL84,
        [
            ("SHOW REPLICA STATUS", [REPLICA_ROW]),
            ("SHOW BINARY LOGS", []),
            ("SHOW BINARY LOG STATUS", []),
            ("SHOW REPLICAS", []),
            (
                "replication_connection_status",
                [
                    {
                        "channel": "",
                        "service_state": "ON",
                        "last_error_number": 0,
                        "last_error_message": "",
                        "received_gtid_set": "uuid:1-9",
                        "queued_gtid_set": queued,
                    }
                ],
            ),
            (
                "replication_applier_status_by_coordinator",
                [
                    {
                        "channel": "",
                        "service_state": "ON",
                        "last_error_number": 0,
                        "last_error_message": "",
                    }
                ],
            ),
            ("replication_applier_status_by_worker", workers),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )


def test_replication_status_reports_appliers_on_mysql8():
    res = tools.replication_status(applier_session([WORKER_OK]))
    ch = res["appliers"]["channels"][0]
    assert res["appliers"]["available"] is True
    assert ch["workers"][0]["lag_seconds"] == 0.25 and ch["lag_seconds"] == 0.25
    assert ch["has_worker_error"] is False
    assert ch["connection"]["received_gtid_set"] == "uuid:1-9"


def test_worker_error_row_becomes_critical_finding():
    bad = {
        **WORKER_OK,
        "worker_id": 2,
        "last_error_number": 1062,
        "last_error_message": "Duplicate entry '1' for key 'PRIMARY'",
        "last_error_timestamp": "2026-11-12 10:00:00",
        "applying_transaction": "uuid:6",
    }
    res = tools.replication_status(applier_session([WORKER_OK, bad]))
    assert res["appliers"]["channels"][0]["has_worker_error"] is True
    findings = advisor.evaluate_health({"replication": res})["findings"]
    errs = [f for f in findings if f["id"] == "replication_worker_error"]
    assert len(errs) == 1 and errs[0]["severity"] == "critical"
    assert "worker 2" in errs[0]["title"] and "1062" in errs[0]["detail"]


def test_applier_lag_warning_names_channel_only_when_behind():
    slow = {**WORKER_OK, "channel": "", "lag_seconds": "120.5", "applying_transaction": "uuid:7"}
    res = tools.replication_status(applier_session([slow], queued="uuid:7-9"))
    findings = advisor.evaluate_health({"replication": res})["findings"]
    lag = [f for f in findings if f["id"] == "replication_applier_lag"]
    assert (
        len(lag) == 1 and lag[0]["severity"] == "warning" and "default channel" in lag[0]["title"]
    )
    idle = tools.replication_status(applier_session([{**WORKER_OK, "lag_seconds": "120.5"}]))
    assert not [
        f
        for f in advisor.evaluate_health({"replication": idle})["findings"]
        if f["id"] == "replication_applier_lag"
    ]


def test_applier_access_denied_is_recorded_as_unavailable_and_skipped():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW REPLICA STATUS", [REPLICA_ROW]),
            ("SHOW BINARY LOGS", []),
            ("SHOW BINARY LOG STATUS", []),
            ("SHOW REPLICAS", []),
            (
                "replication_connection_status",
                pymysql.err.OperationalError(1142, "SELECT command denied"),
            ),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    res = tools.replication_status(s)
    assert res["appliers"]["available"] is False
    assert "errors" not in res
    skipped = advisor.evaluate_health({"replication": res})["skipped_checks"]
    assert any(c["check"] == "replication.appliers" for c in skipped)


# --- innodb_metrics -----------------------------------------------------------------------

PROCESS_DENIED = pymysql.err.OperationalError(1227, "Access denied; you need the PROCESS privilege")


def innodb_text(lsn, checkpoint, hll=7):
    return (
        "=====\nINNODB MONITOR OUTPUT\n=====\n"
        "------------\nTRANSACTIONS\n------------\n"
        f"Trx id counter 5000\nHistory list length {hll}\n"
        "---\nLOG\n---\n"
        f"Log sequence number {lsn}\nLog flushed up to   {lsn}\n"
        f"Pages flushed up to {checkpoint}\nLast checkpoint at  {checkpoint}\n"
        "0 pending log flushes, 0 pending chkp writes\n"
        "--------------\nROW OPERATIONS\n--------------\n0 queries inside InnoDB\n"
    )


def status_rows(**kw):
    base = {
        "Innodb_buffer_pool_pages_total": 1000,
        "Innodb_buffer_pool_pages_free": 100,
        "Innodb_buffer_pool_pages_dirty": 50,
        "Innodb_buffer_pool_reads": 10,
        "Innodb_buffer_pool_read_requests": 1000,
        "Innodb_buffer_pool_wait_free": 0,
        "Innodb_row_lock_waits": 3,
        "Innodb_row_lock_time": 300,
        "Innodb_row_lock_time_avg": 100,
        "Innodb_data_pending_reads": 1,
        "Innodb_data_pending_writes": 2,
        "Innodb_data_pending_fsyncs": 3,
    }
    base.update(kw)
    return [{"Variable_name": k, "Value": str(v)} for k, v in base.items()]


def var_rows(**kw):
    base = {
        "innodb_buffer_pool_size": 134217728,
        "innodb_max_dirty_pages_pct": 90,
        "innodb_log_file_size": 1000,
        "innodb_log_files_in_group": 1,
    }
    base.update(kw)
    return [{"Variable_name": k, "Value": str(v)} for k, v in base.items()]


def innodb_session(info=MYSQL84, text=None, variables=None, status=None, metrics=None):
    return FakeSession(
        info,
        [
            ("SHOW GLOBAL STATUS", status or status_rows()),
            ("SHOW GLOBAL VARIABLES", variables or var_rows()),
            ("SHOW ENGINE INNODB STATUS", [{"Status": text}] if isinstance(text, str) else text),
            (
                "INNODB_METRICS",
                metrics
                if metrics is not None
                else [{"NAME": "purge_del_mark_records", "SUBSYSTEM": "purge", "cnt": 4}],
            ),
        ],
    )


def innodb_findings_of(res):
    return [f for f in advisor.evaluate_health({"innodb": res})["findings"]]


def test_innodb_metrics_structured_fields():
    res = tools.innodb_metrics(innodb_session(text=innodb_text(2000, 1900)))
    bp = res["buffer_pool"]
    assert bp["pages_total"] == 1000 and bp["pages_dirty"] == 50 and bp["dirty_pct"] == 5.0
    assert bp["hit_ratio_pct"] == 99.0 and bp["wait_free"] == 0 and bp["size_bytes"] == 134217728
    assert res["row_locks"] == {"waits": 3, "time_ms": 300, "time_avg_ms": 100, "current_waits": 0}
    assert res["pending_io"] == {"reads": 1, "writes": 2, "fsyncs": 3}
    assert res["purge"]["history_list_length"] == 7
    assert res["redo"]["checkpoint_age_bytes"] == 100
    assert res["redo"]["capacity_bytes"] == 1000
    assert res["redo"]["checkpoint_age_pct"] == 10.0
    assert res["innodb_metrics"]["counters"] == {"purge_del_mark_records": 4}


def test_innodb_metrics_reads_only_enabled_metric_rows():
    s = innodb_session(text=innodb_text(2000, 1900))
    tools.innodb_metrics(s)
    assert "STATUS = 'enabled'" in s.sql_seen("INNODB_METRICS")[0]
    m = innodb_session(MARIADB118, innodb_text(2000, 1900))
    tools.innodb_metrics(m)
    assert "ENABLED = 1" in m.sql_seen("INNODB_METRICS")[0]


@pytest.mark.parametrize(
    "checkpoint, severity",
    [
        (1300, None),  # age 700 = 70%
        (1250, None),  # 75% exactly is not above the threshold
        (1249, "warning"),  # 75.1%
        (1100, "warning"),  # 90% exactly
        (1099, "critical"),  # 90.1%
        (1000, "critical"),  # 100%
    ],
)
def test_checkpoint_age_thresholds(checkpoint, severity):
    # lsn 2000 and a 1000 byte redo capacity
    res = tools.innodb_metrics(innodb_session(text=innodb_text(2000, checkpoint)))
    found = [f for f in innodb_findings_of(res) if f["id"] == "innodb_checkpoint_age"]
    assert (found[0]["severity"] if found else None) == severity


def test_redo_capacity_prefers_innodb_redo_log_capacity():
    s = innodb_session(
        text=innodb_text(2000, 1900), variables=var_rows(innodb_redo_log_capacity=4000)
    )
    assert tools.innodb_metrics(s)["redo"]["capacity_bytes"] == 4000


def test_redo_capacity_multiplies_files_in_group_and_mariadb_single_file():
    s = innodb_session(
        text=innodb_text(2000, 1900), variables=var_rows(innodb_log_files_in_group=2)
    )
    assert tools.innodb_metrics(s)["redo"]["capacity_bytes"] == 2000
    rows = [r for r in var_rows() if r["Variable_name"] != "innodb_log_files_in_group"]
    s = innodb_session(MARIADB118, innodb_text(2000, 1900), rows)
    assert tools.innodb_metrics(s)["redo"]["capacity_bytes"] == 1000


def test_dirty_pages_over_max_is_warning():
    over = innodb_session(
        text=innodb_text(2000, 1990),
        status=status_rows(Innodb_buffer_pool_pages_dirty=600),
        variables=var_rows(innodb_max_dirty_pages_pct=50),
    )
    f = [
        f
        for f in innodb_findings_of(tools.innodb_metrics(over))
        if f["id"] == "innodb_dirty_pages_over_max"
    ]
    assert f and f[0]["severity"] == "warning"
    under = innodb_session(
        text=innodb_text(2000, 1990),
        status=status_rows(Innodb_buffer_pool_pages_dirty=400),
        variables=var_rows(innodb_max_dirty_pages_pct=50),
    )
    assert not [
        f
        for f in innodb_findings_of(tools.innodb_metrics(under))
        if f["id"] == "innodb_dirty_pages_over_max"
    ]


def test_innodb_metrics_without_process_privilege_is_unavailable_and_skipped():
    res = tools.innodb_metrics(innodb_session(text=PROCESS_DENIED))
    assert res["redo"]["available"] is False and res["purge"]["available"] is False
    assert res["buffer_pool"]["pages_total"] == 1000  # status-based part still works
    health = advisor.evaluate_health({"innodb": res})
    assert any(c["check"] == "innodb.engine_status" for c in health["skipped_checks"])
    assert not [f for f in health["findings"] if f["id"] == "innodb_checkpoint_age"]


def test_innodb_metrics_table_missing_is_not_an_error():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS", status_rows()),
            ("SHOW GLOBAL VARIABLES", var_rows()),
            ("SHOW ENGINE INNODB STATUS", [{"Status": innodb_text(2000, 1900)}]),
            ("INNODB_METRICS", pymysql.err.ProgrammingError(1146, "no table")),
        ],
    )
    res = tools.innodb_metrics(s)
    assert res["innodb_metrics"]["available"] is False and "errors" not in res


def test_health_check_files_innodb_area_under_skipped_checks_when_process_denied():
    s = FakeSession(
        MYSQL84,
        [
            ("SHOW ENGINE INNODB STATUS", PROCESS_DENIED),
            ("SHOW GLOBAL STATUS", status_rows(Uptime=100)),
            ("SHOW GLOBAL VARIABLES", var_rows()),
            ("INNODB_METRICS", []),
            (".", PROCESS_DENIED),  # everything else is denied too; each check is isolated
        ],
    )
    report = tools.health_check(s)
    assert any(c["check"] == "innodb.engine_status" for c in report["skipped_checks"])


# --- io_hotspots --------------------------------------------------------------------------

TABLE_ROWS = [
    {
        "table_schema": "app",
        "table_name": "orders",
        "count_fetch": 10,
        "count_insert": 5,
        "count_update": 1,
        "count_delete": 0,
        "sum_timer_read": 3 * 10**9,
        "sum_timer_write": 2 * 10**9,
        "sum_timer_wait": 5 * 10**9,
    },
    {
        "table_schema": "app",
        "table_name": "items",
        "count_fetch": 1,
        "count_insert": 0,
        "count_update": 0,
        "count_delete": 0,
        "sum_timer_read": 10**9,
        "sum_timer_write": 0,
        "sum_timer_wait": 10**9,
    },
]
FILE_ROW = {
    "count_read": 2,
    "count_write": 3,
    "bytes_read": 4096,
    "bytes_written": 8192,
    "sum_timer_read": 10**9,
    "sum_timer_write": 2 * 10**9,
    "sum_timer_wait": 3 * 10**9,
}


def io_responses(extra=()):
    return [
        *extra,
        ("@@performance_schema", [{"v": 1}]),
        ("table_io_waits_summary_by_table", TABLE_ROWS),
        (
            "file_summary_by_event_name",
            [{"event_name": "wait/io/file/innodb/innodb_data_file", **FILE_ROW}],
        ),
        (
            "file_summary_by_instance",
            [{"file_name": "/var/lib/mysql/ibdata1", "event_name": "x", **FILE_ROW}],
        ),
        (
            "events_waits_summary_global_by_event_name",
            [
                {
                    "event_name": "wait/io/table/sql/handler",
                    "count_star": 4,
                    "sum_timer_wait": 8 * 10**9,
                    "max_timer_wait": 5 * 10**9,
                }
            ],
        ),
        ("setup_instruments", [{"total": 300, "enabled": 300}]),
        ("setup_consumers", []),
    ]


def test_io_hotspots_unavailable_when_performance_schema_off():
    s = FakeSession(MARIADB118, [("@@performance_schema", [{"v": 0}])])
    res = tools.io_hotspots(s)
    assert res["available"] is False and "performance_schema" in res["reason"]
    assert len(s.queries) == 1


def test_io_hotspots_converts_picoseconds_and_keeps_latency_order():
    s = FakeSession(MYSQL84, io_responses())
    res = tools.io_hotspots(s, schema="app", limit=5)
    rows = res["table_io"]["rows"]
    assert [r["table_name"] for r in rows] == ["orders", "items"]
    assert rows[0]["total_latency_ms"] == 5.0 and rows[0]["read_latency_ms"] == 3.0
    assert rows[0]["rows_inserted"] == 5
    sql, args = s.queries[1]
    assert "ORDER BY SUM_TIMER_WAIT DESC" in sql
    assert "OBJECT_SCHEMA = %s" in sql and "app" in args and "app" not in sql
    assert args[-1] == 5
    assert set(tools.SYSTEM_SCHEMAS) <= set(args)
    f = res["file_io"]["by_event"]["rows"][0]
    assert f["bytes_read"] == 4096 and f["total_latency_ms"] == 3.0
    assert res["file_io"]["by_instance"]["rows"][0]["file_name"].endswith("ibdata1")
    w = res["waits"]["rows"][0]
    assert (
        w["total_latency_ms"] == 8.0 and w["avg_latency_ms"] == 2.0 and w["max_latency_ms"] == 5.0
    )
    assert "idle" in s.sql_seen("events_waits_summary_global_by_event_name")[0]
    assert res["diagnostics"]["hints"] == []


@pytest.mark.parametrize("limit, expected", [(0, 1), (-5, 1), (20, 20), (10**6, 200)])
def test_io_hotspots_clamps_limit(limit, expected):
    s = FakeSession(MYSQL84, io_responses())
    res = tools.io_hotspots(s, limit=limit)
    assert res["limit"] == expected
    assert s.queries[1][1][-1] == expected


def test_io_hotspots_missing_table_only_affects_its_section():
    s = FakeSession(
        MARIADB118,
        io_responses(
            [("file_summary_by_instance", pymysql.err.ProgrammingError(1146, "no such table"))]
        ),
    )
    res = tools.io_hotspots(s)
    assert res["file_io"]["by_instance"]["available"] is False
    assert res["file_io"]["by_event"]["available"] is True
    assert res["table_io"]["available"] is True and res["waits"]["available"] is True


def test_io_hotspots_missing_column_and_denied_become_unavailable():
    s = FakeSession(
        MARIADB118,
        io_responses(
            [
                (
                    "table_io_waits_summary_by_table",
                    pymysql.err.OperationalError(1054, "Unknown column"),
                ),
                (
                    "events_waits_summary_global_by_event_name",
                    pymysql.err.OperationalError(1142, "denied"),
                ),
            ]
        ),
    )
    res = tools.io_hotspots(s)
    assert res["table_io"]["available"] is False and res["waits"]["available"] is False
    assert res["file_io"]["by_event"]["available"] is True


def test_io_hotspots_reports_disabled_instruments_and_consumers():
    s = FakeSession(
        MYSQL84,
        io_responses(
            [
                ("setup_instruments", [{"total": 300, "enabled": 0}]),
                ("setup_consumers", [{"name": "global_instrumentation"}]),
                ("events_waits_summary_global_by_event_name", []),
            ]
        ),
    )
    res = tools.io_hotspots(s)
    d = res["diagnostics"]
    assert d["wait_instruments"] == {"total": 300, "enabled": 0}
    assert d["consumers_disabled"] == ["global_instrumentation"]
    assert res["waits"]["rows"] == []
    assert len(d["hints"]) == 2


# --- processlist source ---------------------------------------------------------------------


def ps_state(on):
    return ("@@performance_schema", [{"v": 1 if on else 0}])


@pytest.mark.parametrize(
    "info, ps_on, expected",
    [
        (MYSQL84, True, "performance_schema.processlist"),
        (MYSQL84, False, "information_schema.PROCESSLIST"),
        (MARIADB118, True, "information_schema.PROCESSLIST"),
        (MYSQL57, True, "information_schema.PROCESSLIST"),
    ],
)
def test_processlist_from_clause_follows_version_and_performance_schema(info, ps_on, expected):
    s = FakeSession(info, [ps_state(ps_on), ("PROCESSLIST|processlist", [])])
    tools.processlist(s)
    sql = s.queries[-1][0]
    assert f"FROM {expected}" in sql
    # same output columns on both sources
    for col in ("AS id", "AS user", "AS host", "AS db", "AS command", "AS time_seconds"):
        assert col in sql


def test_connection_summary_and_long_transactions_use_processlist_source():
    s = FakeSession(
        MYSQL84,
        [
            ps_state(True),
            ("INNODB_TRX", []),
            ("FROM performance_schema.processlist", []),
            ("SHOW GLOBAL STATUS", []),
            ("SHOW GLOBAL VARIABLES", []),
            ("SHOW ENGINE INNODB STATUS", [{"Status": ""}]),
            ("innodb_metrics|INNODB_METRICS", []),
        ],
    )
    tools.connection_summary(s)
    tools.long_transactions(s)
    assert s.sql_seen("FROM performance_schema.processlist")
    assert s.sql_seen("JOIN performance_schema.processlist p")
    assert not s.sql_seen("information_schema.PROCESSLIST")


def test_connection_summary_strips_only_the_last_port_for_ipv6_hosts():
    s = FakeSession(
        MYSQL84,
        [
            ps_state(True),
            ("FROM performance_schema.processlist", []),
            ("SHOW GLOBAL STATUS", []),
            ("SHOW GLOBAL VARIABLES", []),
        ],
    )
    tools.connection_summary(s)
    sql = next(q for q, _ in s.queries if "client_host" in q)
    expr = (
        "IF(HOST LIKE '%:%', "
        "LEFT(HOST, CHAR_LENGTH(HOST) - CHAR_LENGTH(SUBSTRING_INDEX(HOST, ':', -1)) - 1), HOST)"
    )
    assert f"{expr} AS client_host" in sql
    assert f"GROUP BY USER, {expr}, DB, COMMAND" in sql
    assert "SUBSTRING_INDEX(HOST, ':', 1)" not in sql
