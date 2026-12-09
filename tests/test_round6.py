"""Round 6: blocking tree, session_detail, replication config rules, table_detail, partitions."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

# --- build_blocking_tree -------------------------------------------------------------------


def wait(waiter, blocker, secs=10, bq="UPDATE t SET x=1", table="t"):
    return {
        "waiting_pid": waiter,
        "blocking_pid": blocker,
        "wait_seconds": secs,
        "blocking_query": bq,
        "object_schema": "db",
        "object_name": table,
    }


def test_chain_has_single_root_with_transitive_waiters():
    tree = advisor.build_blocking_tree([wait(2, 1, 30), wait(3, 2, 20)], {})
    assert [r["pid"] for r in tree["roots"]] == [1]
    root = tree["roots"][0]
    assert root["direct_waiters"] == 1 and root["waiter_count"] == 2
    assert root["max_wait_seconds"] == 30
    assert root["tables"] == ["db.t"]
    assert tree["cycles"] == [] and tree["waiting_sessions"] == 2


def test_two_roots_sorted_by_waiters():
    rows = [wait(2, 1), wait(4, 3), wait(5, 3), wait(6, 3)]
    tree = advisor.build_blocking_tree(rows, {})
    assert [(r["pid"], r["waiter_count"]) for r in tree["roots"]] == [(3, 3), (1, 1)]


def test_idle_root_needs_null_query_and_sleep():
    rows = [wait(2, 1, bq=None)]
    sess = {
        1: {
            "user": "app",
            "host": "h1",
            "command": "Sleep",
            "time": 90,
            "trx_started": "2026-01-01",
            "trx_age_seconds": 95,
        }
    }
    root = advisor.build_blocking_tree(rows, sess)["roots"][0]
    assert root["idle_in_trx"] is True and root["idle_seconds"] == 90
    assert root["user_host"] == "app@h1" and root["trx_age_seconds"] == 95
    sess[1]["command"] = "Query"
    assert advisor.build_blocking_tree(rows, sess)["roots"][0]["idle_in_trx"] is False
    # NULL query but unknown session: cannot claim idle
    assert advisor.build_blocking_tree(rows, {})["roots"][0]["idle_in_trx"] is False
    # running a statement: not idle even if Sleep is stale
    sess[1]["command"] = "Sleep"
    assert advisor.build_blocking_tree([wait(2, 1)], sess)["roots"][0]["idle_in_trx"] is False


def test_cycle_detected_without_roots_or_hang():
    tree = advisor.build_blocking_tree([wait(1, 2), wait(2, 3), wait(3, 1)], {})
    assert tree["roots"] == []
    assert len(tree["cycles"]) == 1 and sorted(tree["cycles"][0]) == [1, 2, 3]


def test_rows_with_missing_pids_ignored():
    assert advisor.build_blocking_tree([wait(None, 1), wait(2, None)], {})["roots"] == []


def lock_input(tree):
    return {"row_lock_waits": [wait(2, 1)], "blocking_tree": tree, "metadata_lock_waits": []}


def test_idle_blocker_is_critical_finding_in_health_check():
    rows = [wait(2, 1, 40, bq=None), wait(3, 1, 20, bq=None)]
    sess = {1: {"user": "app", "host": "h", "command": "Sleep", "time": 50}}
    out = advisor.evaluate_health(
        {
            "lock_waits": {
                "row_lock_waits": rows,
                "blocking_tree": advisor.build_blocking_tree(rows, sess),
                "metadata_lock_waits": [],
            }
        }
    )
    f = next(f for f in out["findings"] if f["id"] == "idle_transaction_blocking")
    assert f["severity"] == "critical" and "pid 1" in f["title"] and "2 session" in f["title"]
    assert out["overall"] == "critical"


def test_fanout_warning_at_five_not_four():
    def tree(n):
        return advisor.build_blocking_tree([wait(10 + i, 1) for i in range(n)], {})

    for n, expect in ((4, False), (5, True)):
        ids = [f["id"] for f in advisor._lock_findings(lock_input(tree(n)), [])]
        assert ("blocking_root_fanout" in ids) is expect


def test_lock_waits_tool_adds_blocking_tree_with_session_details():
    rows = [wait(2, 1, bq=None)]
    s = FakeSession(
        MYSQL84,
        [
            ("data_lock_waits", rows),
            (
                "FROM performance_schema.processlist",
                [{"pid": 1, "user": "app", "host": "h", "command": "Sleep", "time": 12}],
            ),
            (
                "INNODB_TRX WHERE",
                [{"pid": 1, "trx_started": "2026-01-01 00:00:00", "trx_age_seconds": 14}],
            ),
            ("@@performance_schema", [{"v": 1}]),
            ("performance_schema.metadata_locks", []),
            ("performance_schema.setup_instruments", [{"ENABLED": "YES"}]),
        ],
    )
    res = tools.lock_waits(s)
    root = res["blocking_tree"]["roots"][0]
    assert root["idle_in_trx"] and root["idle_seconds"] == 12 and root["trx_age_seconds"] == 14
    q = s.sql_seen("FROM performance_schema.processlist")[0]
    assert "%s" in q and "1" not in q.split("WHERE")[1]


# --- session_detail --------------------------------------------------------------------------

import pymysql  # noqa: E402

DENIED = pymysql.err.OperationalError(1142, "SELECT command denied")
MISSING = pymysql.err.ProgrammingError(1146, "Table doesn't exist")

STMT = {
    "event_name": "statement/sql/update",
    "current_schema": "db",
    "query": "UPDATE t SET x=1",
    "timer_wait": 5_000_000_000,
    "rows_examined": 7,
    "rows_sent": 0,
    "rows_affected": 1,
    "no_index_used": 1,
    "no_good_index_used": 0,
    "tmp_tables": 0,
    "tmp_disk_tables": 0,
    "errors": 0,
}


def sd_responses(*, locks, perf=1, thread=True, consumers="YES", extra=()):
    return [
        *extra,
        ("performance_schema.data_locks|information_schema.INNODB_LOCKS", locks),
        (
            "FROM (performance_schema.processlist|information_schema.PROCESSLIST)",
            [
                {
                    "pid": 9,
                    "user": "app",
                    "host": "h",
                    "db": "db",
                    "command": "Sleep",
                    "time": 3,
                    "state": "",
                    "query": None,
                }
            ],
        ),
        (
            "FROM information_schema.INNODB_TRX WHERE",
            [
                {
                    "trx_id": "77",
                    "state": "RUNNING",
                    "started": "2026-01-01 00:00:00",
                    "age_seconds": 3,
                    "rows_locked": 2,
                    "rows_modified": 1,
                    "tables_locked": 1,
                    "isolation_level": "REPEATABLE READ",
                    "waiting_for_lock": None,
                }
            ],
        ),
        ("@@performance_schema", [{"v": perf}]),
        ("performance_schema.threads", [{"thread_id": 55}] if thread else []),
        ("setup_consumers", [{"ENABLED": consumers}]),
        ("events_statements_current", [STMT]),
        ("events_statements_history", [STMT, STMT]),
        ("events_waits_current", []),
        (
            "performance_schema.metadata_locks",
            [
                {
                    "object_type": "TABLE",
                    "object_schema": "db",
                    "object_name": "t",
                    "lock_type": "SHARED_WRITE",
                    "lock_duration": "TRANSACTION",
                    "lock_status": "GRANTED",
                }
            ],
        ),
        ("memory_summary_by_thread", [{"event_name": "memory/sql/x", "bytes": 2048}]),
        (
            "session_connect_attrs",
            [
                {"name": "program_name", "value": "myapp"},
                {"name": "_client_name", "value": "libmysql"},
            ],
        ),
    ]


def test_session_detail_mysql84_full():
    locks = [
        {
            "object_schema": "db",
            "object_name": "t",
            "index_name": "PRIMARY",
            "lock_type": "RECORD",
            "lock_mode": "X",
            "lock_status": "GRANTED",
            "count": 2,
        }
    ]
    s = FakeSession(MYSQL84, sd_responses(locks=locks))
    d = tools.session_detail(s, 9)
    assert d["found"] is True and d["thread_id"] == 55
    assert d["transaction"]["open"] is True and d["transaction"]["rows_locked"] == 2
    assert d["locks_held"]["locks"][0]["lock_mode"] == "X"
    assert (
        d["statement_current"]["timer_ms"] == 5.0 and d["statement_current"]["no_index_used"] == 1
    )
    assert len(d["statements_history"]) == 2
    assert d["wait_current"] is None
    assert d["metadata_locks"]["granted"] and d["metadata_locks"]["pending"] == []
    assert d["memory"]["top_events"][0]["size"] == "2.0 KiB"
    assert d["connect_attrs"]["program_name"] == "myapp"
    # pid only ever travels as a bind parameter
    for sql, _args in s.queries:
        assert "9" not in sql.replace("%s", "") or "INTERVAL" in sql or "LIMIT" in sql
        assert not sql.lstrip().upper().startswith(("KILL", "SET", "UPDATE", "DELETE"))
    assert any(args and 9 in args for _, args in s.queries)
    assert s.sql_seen("performance_schema.data_locks") and not s.sql_seen("INNODB_LOCKS")


@pytest.mark.parametrize("info", [MYSQL57, MARIADB118], ids=["mysql57", "mariadb"])
def test_session_detail_old_servers_use_innodb_locks(info):
    locks = [
        {
            "object_name": "`db`.`t`",
            "index_name": "PRIMARY",
            "lock_type": "RECORD",
            "lock_mode": "X",
            "count": 1,
        }
    ]
    s = FakeSession(info, sd_responses(locks=locks))
    d = tools.session_detail(s, 9)
    assert not s.sql_seen("performance_schema.data_locks")
    assert s.sql_seen("INNODB_LOCKS") and d["locks_held"]["locks"] == locks
    assert "wait" in d["locks_held"]["note"]
    assert s.sql_seen("information_schema.PROCESSLIST")


def test_session_detail_locks_view_missing_is_unavailable_section():
    s = FakeSession(MARIADB118, sd_responses(locks=MISSING))
    d = tools.session_detail(s, 9)
    assert d["locks_held"]["available"] is False
    assert d["transaction"]["open"] is True  # other sections still answer


def test_session_detail_consumers_disabled_and_perf_schema_off():
    s = FakeSession(MYSQL84, sd_responses(locks=[], consumers="NO"))
    d = tools.session_detail(s, 9)
    for key in ("statement_current", "statements_history", "wait_current"):
        assert d[key]["available"] is False and "disabled" in d[key]["reason"]
    s = FakeSession(MYSQL84, sd_responses(locks=[], perf=0))
    d = tools.session_detail(s, 9)
    for key in ("thread_id", "statement_current", "memory", "metadata_locks", "connect_attrs"):
        assert d[key]["reason"] == "performance_schema is OFF"
    assert not s.sql_seen("performance_schema.threads")


def test_session_detail_no_instrumented_thread():
    s = FakeSession(MYSQL84, sd_responses(locks=[], thread=False))
    d = tools.session_detail(s, 9)
    assert d["thread_id"] is None and d["statement_current"]["available"] is False


def test_session_detail_pid_not_found_and_validation():
    s = FakeSession(MYSQL84, [("@@performance_schema", [{"v": 1}]), ("processlist", [])])
    assert tools.session_detail(s, 4242) == {"found": False, "pid": 4242}
    assert s.queries[-1][1] == [4242]
    for bad in (0, -1, "1; KILL 1", None, 1.5, True):
        with pytest.raises(ValueError):
            tools.session_detail(s, bad)  # type: ignore[arg-type]


# --- replication config rules ----------------------------------------------------------------

REPLICA = {"replica": True, "source": False}
SOURCE = {"replica": False, "source": True}
STANDALONE = {"replica": False, "source": False}
RW = {
    "read_only": "OFF",
    "super_read_only": "OFF",
    "relay_log_recovery": "OFF",
    "log_bin": "ON",
    "binlog_format": "MIXED",
    "binlog_row_image": "FULL",
    "gtid_mode": "OFF",
    "log_replica_updates": "OFF",
    "log_slave_updates": "OFF",
    "replica_parallel_workers": "4",
    "replica_preserve_commit_order": "OFF",
    "slave_parallel_workers": "4",
    "slave_preserve_commit_order": "OFF",
}
HEAVY = {
    "Uptime": "100",
    "Com_insert": "20000",
    "Com_update": "0",
    "Com_delete": "0",
    "Com_replace": "0",
}


def repl_ids(info, variables, role, status=None):
    findings, _ = advisor.run_config_rules(variables, status or {}, info, None, role)
    return {f["id"] for f in findings if f["area"] == "replication"}


def _vars(info, **over):
    v = dict(RW)
    if info.flavor == "mariadb":
        for k in (
            "super_read_only",
            "log_replica_updates",
            "replica_parallel_workers",
            "replica_preserve_commit_order",
            "gtid_mode",
        ):
            v.pop(k)
    else:
        v.pop("slave_parallel_workers"), v.pop("slave_preserve_commit_order")
        if info.at_least(8, 0, 26):
            v.pop("log_slave_updates")
        else:
            v.pop("log_replica_updates")
            v["slave_parallel_workers"] = "4"
            v["slave_preserve_commit_order"] = "OFF"
    v.update(over)
    return v


INFOS = [MYSQL84, MYSQL57, MARIADB118]
IDS = ["mysql84", "mysql57", "mariadb"]


@pytest.mark.parametrize("info", INFOS, ids=IDS)
def test_replica_rules_fire_on_bad_replica(info):
    got = repl_ids(info, _vars(info), REPLICA)
    expect = {
        "replica_not_read_only",
        "replica_relay_log_recovery_off",
        "binlog_format_not_row",
        "replica_log_updates_off",
    }
    if info.flavor != "mariadb":
        expect |= {"gtid_mode_not_on", "replica_parallel_without_commit_order"}
    assert got == expect


@pytest.mark.parametrize("info", INFOS, ids=IDS)
def test_standalone_has_no_replication_findings(info):
    assert repl_ids(info, _vars(info), STANDALONE, HEAVY) == set()


@pytest.mark.parametrize("info", INFOS, ids=IDS)
def test_unknown_role_skips_rules(info):
    assert repl_ids(info, _vars(info), None, HEAVY) == set()
    findings, checked = advisor.run_config_rules(_vars(info), HEAVY, info, None, None)
    assert "replica_not_read_only" not in checked


@pytest.mark.parametrize("info", INFOS, ids=IDS)
def test_good_replica_is_clean(info):
    good = _vars(
        info,
        read_only="ON",
        super_read_only="ON",
        relay_log_recovery="ON",
        binlog_format="ROW",
        gtid_mode="ON",
        log_replica_updates="ON",
        log_slave_updates="ON",
        replica_preserve_commit_order="ON",
        slave_preserve_commit_order="ON",
    )
    if info.flavor == "mariadb":
        good.pop("super_read_only", None)
    assert repl_ids(info, good, REPLICA) == set()


def test_super_read_only_off_alone_warns_on_mysql_only():
    base = {"read_only": "ON", "super_read_only": "OFF"}
    assert "replica_not_read_only" in repl_ids(MYSQL84, base, REPLICA)
    assert "replica_not_read_only" not in repl_ids(MARIADB118, {"read_only": "ON"}, REPLICA)


@pytest.mark.parametrize(
    "workers,order,fires",
    [("1", "OFF", False), ("0", "OFF", False), ("2", "OFF", True), ("2", "ON", False)],
)
def test_parallel_workers_edges(workers, order, fires):
    v = {"replica_parallel_workers": workers, "replica_preserve_commit_order": order}
    assert ("replica_parallel_without_commit_order" in repl_ids(MYSQL84, v, REPLICA)) is fires
    # MariaDB has no such variable pair rule
    assert "replica_parallel_without_commit_order" not in repl_ids(MARIADB118, v, REPLICA)


def test_binlog_format_needs_log_bin_and_role():
    v = {"log_bin": "OFF", "binlog_format": "STATEMENT"}
    assert repl_ids(MYSQL84, v, REPLICA) == set()
    v["log_bin"] = "ON"
    assert repl_ids(MYSQL84, v, SOURCE) == {"binlog_format_not_row"}
    assert repl_ids(MYSQL84, v, STANDALONE) == set()


@pytest.mark.parametrize("info", INFOS, ids=IDS)
def test_row_image_full_only_on_write_heavy_source(info):
    v = {"log_bin": "ON", "binlog_row_image": "FULL"}
    assert repl_ids(info, v, SOURCE, HEAVY) == {"binlog_row_image_full"}
    light = dict(HEAVY, Com_insert="100")
    assert repl_ids(info, v, SOURCE, light) == set()
    assert repl_ids(info, v, SOURCE, {}) == set()  # no counters: skipped
    assert repl_ids(info, v, REPLICA, HEAVY) == set()
    assert repl_ids(info, dict(v, binlog_row_image="MINIMAL"), SOURCE, HEAVY) == set()


def test_role_from_replication():
    rep = {"replica": {"is_replica": True}, "connected_replicas": {"replicas": []}}
    assert advisor.role_from_replication(rep, {"log_bin": "ON"}) == {
        "replica": True,
        "source": False,
    }
    rep = {"replica": {"is_replica": False}, "connected_replicas": {"replicas": [{"a": 1}]}}
    assert advisor.role_from_replication(rep, {"log_bin": "ON"})["source"] is True
    assert advisor.role_from_replication(rep, {"log_bin": "OFF"})["source"] is False
    assert advisor.role_from_replication({"replica": {"available": False}}, {}) == {
        "replica": None,
        "source": None,
    }


def _role_session(info, replica_rows, hosts_rows, log_bin="ON"):
    return FakeSession(
        info,
        [
            ("SHOW (REPLICA|SLAVE|ALL REPLICAS|ALL SLAVES) STATUS", replica_rows),
            ("SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", hosts_rows),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "log_bin", "Value": log_bin}]),
        ],
    )


def test_detect_role_replica_source_and_error():
    v = {"log_bin": "ON"}
    role, sk = tools.detect_role(_role_session(MYSQL84, [{"x": 1}], []), v)
    assert role == {"replica": True, "source": False} and sk == []
    role, _ = tools.detect_role(_role_session(MARIADB118, [], [{"Host": "r"}]), v)
    assert role == {"replica": False, "source": True}
    role, _ = tools.detect_role(_role_session(MYSQL84, [], [{"Host": "r"}]), {"log_bin": "OFF"})
    assert role == {"replica": False, "source": False}
    s = _role_session(MYSQL84, DENIED, DENIED)
    role, sk = tools.detect_role(s, v)
    assert role == {"replica": None, "source": None} and len(sk) == 2


# --- partitions section ----------------------------------------------------------------------


def prow(table, name, pos, desc, method="RANGE", rows=10, schema="app"):
    return {
        "TABLE_SCHEMA": schema,
        "TABLE_NAME": table,
        "PARTITION_NAME": name,
        "SUBPARTITION_NAME": None,
        "PARTITION_METHOD": method,
        "PARTITION_ORDINAL_POSITION": pos,
        "PARTITION_DESCRIPTION": desc,
        "TABLE_ROWS": rows,
    }


def issues(rows):
    return [(i["table_name"], i["issue"], i["severity"]) for i in advisor.partition_items(rows)]


def test_range_without_maxvalue_warns_naming_table_and_bound():
    rows = [prow("ev", "p0", 1, "100"), prow("ev", "p1", 2, "200")]
    items = advisor.partition_items(rows)
    assert [(i["table_name"], i["issue"], i["severity"], i["last_bound"]) for i in items] == [
        ("ev", "range_without_maxvalue", "warning", "200")
    ]
    assert "1526" in items[0]["detail"]


def test_range_with_maxvalue_is_clean_and_order_comes_from_position():
    rows = [prow("ev", "pmax", 2, "MAXVALUE"), prow("ev", "p0", 1, "100")]
    assert issues(rows) == []


def test_range_columns_multi_column_maxvalue():
    ok = [
        prow("rc", "p0", 1, "'2020-01-01',10", "RANGE COLUMNS"),
        prow("rc", "pm", 2, "MAXVALUE,MAXVALUE", "RANGE COLUMNS"),
    ]
    assert issues(ok) == []
    bad = [
        prow("rc", "p0", 1, "'2020-01-01'", "RANGE COLUMNS"),
        prow("rc", "p1", 2, "'2021-01-01'", "RANGE COLUMNS"),
    ]
    assert issues(bad) == [("rc", "range_without_maxvalue", "warning")]


def test_list_info_unless_default_partition():
    rows = [prow("l", "a", 1, "1,2", "LIST"), prow("l", "b", 2, "3", "LIST")]
    assert issues(rows) == [("l", "list_without_catch_all", "info")]
    rows.append(prow("l", "pd", 3, "DEFAULT", "LIST"))
    assert issues(rows) == []


def test_hash_and_key_ignored_unless_too_many():
    assert issues([prow("h", f"p{i}", i, None, "HASH") for i in range(1, 9)]) == []
    assert issues([prow("k", f"p{i}", i, None, "KEY") for i in range(1, 5)]) == []


def test_partition_count_boundary_1024_vs_1025():
    def rows(n):
        return [prow("h", f"p{i}", i, None, "HASH", rows=0) for i in range(1, n + 1)]

    assert issues(rows(1024)) == []
    assert issues(rows(1025)) == [("h", "too_many_partitions", "warning")]


def _skew(shares, method="HASH"):
    return [prow("s", f"p{i}", i + 1, None, method, rows=r) for i, r in enumerate(shares)]


def test_skew_edges():
    assert issues(_skew([900_000, 100_000 // 3, 100_000 // 3, 100_000 // 3 + 1])) == [
        ("s", "partition_skew", "info")
    ]
    assert issues(_skew([800_000, 200_000 // 3, 200_000 // 3, 200_000 // 3])) == []  # not > 80
    assert issues(_skew([999_999 * 0 + 900_000, 30_000, 30_000, 30_000])) == []  # < 1M rows
    assert issues(_skew([1_900_000, 50_000, 50_000])) == []  # fewer than 4 partitions
    assert issues(_skew([0, 0, 0, 0])) == []


def test_skew_item_reports_share_and_partition():
    item = advisor.partition_items(_skew([2_000_000, 1, 1, 1]))[0]
    assert item["partition"] == "p0" and item["share_pct"] > 99.9


def test_subpartitions_are_summed_per_partition():
    rows = []
    for sub in range(2):
        r = prow("sp", "p0", 1, "MAXVALUE", rows=5)
        r["SUBPARTITION_NAME"] = f"s{sub}"
        rows.append(r)
    assert issues(rows) == []


def test_non_partitioned_rows_ignored():
    assert advisor.partition_items([prow("t", None, None, None, method=None)]) == []


def test_schema_review_partitions_section_and_failure():
    import re

    from .test_storage_review import session, table

    s = session(MYSQL84, [table("ev")], [], [])
    s.responses.insert(
        0, (re.compile("information_schema.PARTITIONS", re.I), [prow("ev", "p0", 1, "100")])
    )
    part = tools.schema_review(s, schema="app")["partitions"]
    assert part["available"] and part["count"] == 1
    assert part["items"][0]["issue"] == "range_without_maxvalue"
    q = s.sql_seen("information_schema.PARTITIONS")[0]
    assert q.count("information_schema.PARTITIONS") == 1 and "LIMIT" in q
    assert "TABLE_SCHEMA = %s" in q

    s = session(MYSQL84, [table("ev")], [], [])
    s.responses.insert(0, (re.compile("information_schema.PARTITIONS", re.I), DENIED))
    assert tools.schema_review(s)["partitions"]["available"] is False


# --- table_detail ----------------------------------------------------------------------------

HEAD = {
    "table_schema": "app",
    "table_name": "orders",
    "table_type": "BASE TABLE",
    "engine": "InnoDB",
    "row_format": "Dynamic",
    "collation": "utf8mb4_0900_ai_ci",
    "table_rows": 1000,
    "data_length": 800,
    "index_length": 100,
    "data_free": 100,
    "auto_increment": 150,
    "create_time": "2026-01-01 00:00:00",
    "update_time": None,
}
STAT_ROWS = [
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
        "index_name": "idx_a",
        "non_unique": 1,
        "seq": 1,
        "column_name": "a",
        "sub_part": None,
        "index_type": "BTREE",
        "cardinality": 10,
    },
    {
        "index_name": "idx_a2",
        "non_unique": 1,
        "seq": 1,
        "column_name": "a",
        "sub_part": None,
        "index_type": "BTREE",
        "cardinality": 10,
    },
    {
        "index_name": "uq_b",
        "non_unique": 0,
        "seq": 1,
        "column_name": "b",
        "sub_part": None,
        "index_type": "BTREE",
        "cardinality": 1000,
    },
]


def td_session(info=MYSQL84, head=(HEAD,), perf=1, extra=()):
    return FakeSession(
        info,
        [
            *extra,
            ("COLUMN_STATISTICS|mysql.column_stats", []),
            ("information_schema.TABLES", list(head)),
            (
                "information_schema.COLUMNS",
                [
                    {
                        "name": "id",
                        "type": "tinyint unsigned",
                        "nullable": "NO",
                        "key": "PRI",
                        "extra": "auto_increment",
                        "charset": None,
                        "collation": None,
                    }
                ],
            ),
            ("information_schema.STATISTICS", STAT_ROWS),
            (
                "mysql.innodb_index_stats",
                [
                    {"index_name": "PRIMARY", "stat_value": 10},
                    {"index_name": "idx_a", "stat_value": 2},
                ],
            ),
            ("@@performance_schema", [{"v": perf}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "innodb_page_size", "Value": "16384"}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "500"}]),
            (
                "table_io_waits_summary_by_index_usage",
                [
                    {"index_name": "PRIMARY", "reads": 0, "writes": 5},
                    {"index_name": "idx_a", "reads": 0, "writes": 5},
                    {"index_name": "idx_a2", "reads": 9, "writes": 5},
                    {"index_name": "uq_b", "reads": 0, "writes": 5},
                ],
            ),
            (
                "table_io_waits_summary_by_table",
                [
                    {
                        "operations": 10,
                        "fetches": 5,
                        "inserts": 3,
                        "updates": 1,
                        "deletes": 1,
                        "timer_wait": 1,
                    }
                ],
            ),
            (
                "table_lock_waits_summary_by_table",
                [{"operations": 2, "reads": 1, "writes": 1, "timer_read": 1, "timer_write": 1}],
            ),
            ("KEY_COLUMN_USAGE", [{"name": "fk1", "table_name": "orders"}]),
            ("information_schema.TRIGGERS", [{"c": 2}]),
            ("information_schema.PARTITIONS", []),
            ("mysql.innodb_table_stats", [{"last_update": "2026-10-01 00:00:00", "n_rows": 900}]),
            ("SELECT NOW", [{"NOW()": "2026-11-12 00:00:00"}]),
            (
                "events_statements_summary_by_digest",
                [
                    {
                        "db": "app",
                        "digest": "d1",
                        "query": "SELECT * FROM `orders`",
                        "full_text": "SELECT * FROM `orders` WHERE `id` = ?",
                        "exec_count": 4,
                        "total_wait": 2_000_000_000,
                        "rows_examined": 8,
                    },
                    {
                        "db": "app",
                        "digest": "d2",
                        "query": "x",
                        "full_text": "SELECT * FROM `orders2`",
                        "exec_count": 1,
                        "total_wait": 1,
                        "rows_examined": 1,
                    },
                    {
                        "db": "app",
                        "digest": "d3",
                        "query": "y",
                        "full_text": "select 1 from orders",
                        "exec_count": 1,
                        "total_wait": 1,
                        "rows_examined": 1,
                    },
                ],
            ),
        ],
    )


def test_table_detail_full_mysql84():
    d = tools.table_detail(td_session(), "app", "orders")
    assert d["found"] and d["engine"] == "InnoDB" and d["fragmentation_pct"] == 10.0
    col = d["columns"][0]
    assert col["auto_increment_usage_pct"] == round(150 / 255 * 100, 2)
    idx = {i["name"]: i for i in d["indexes"]["indexes"]}
    assert idx["PRIMARY"]["size_bytes"] == 10 * 16384 and idx["idx_a2"]["selectivity"] == 0.01
    # unused_candidate: non-unique and never read only; never PRIMARY or UNIQUE
    assert {n: i["unused_candidate"] for n, i in idx.items()} == {
        "PRIMARY": False,
        "idx_a": True,
        "idx_a2": False,
        "uq_b": False,
    }
    assert d["triggers"]["count"] == 2 and d["partitions"] == {"partitioned": False}
    assert d["innodb_stats"]["age_days"] == 42.0
    assert d["io"]["inserts"] == 3 and d["lock_waits"]["writes"] == 1
    # only the digest that quotes `orders` exactly matches (not `orders2`, not unquoted)
    assert [x["digest"] for x in d["top_digests"]["digests"]] == ["d1"]
    assert d["top_digests"]["digests"][0]["total_time_ms"] == 2.0
    red = d["findings"]["redundant_indexes"]
    assert red and "idx_a" in str(red)


def test_table_detail_binds_names_and_stays_read_only():
    s = td_session()
    tools.table_detail(s, "app", "orders")
    for sql, _args in s.queries:
        assert not sql.lstrip().upper().startswith(("KILL", "DROP", "ALTER", "UPDATE", "DELETE"))
        assert "orders" not in sql and "'app'" not in sql
    assert any(args and "orders" in args for _, args in s.queries)


@pytest.mark.parametrize("name", ["x`; DROP TABLE t; -- ", "a' OR '1'='1", "t\\", "../x"])
def test_table_detail_injection_shaped_names_unknown_table(name):
    s = FakeSession(MYSQL84, [("information_schema.TABLES", [])])
    assert tools.table_detail(s, name, name) == {"found": False, "schema": name, "table": name}
    assert len(s.queries) == 1
    sql, args = s.queries[0]
    assert name not in sql and args == [name, name]


def test_table_detail_validation():
    s = FakeSession(MYSQL84, [])
    for bad in ("", "  ", None, 5):
        with pytest.raises(ValueError):
            tools.table_detail(s, bad, "t")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            tools.table_detail(s, "d", bad)  # type: ignore[arg-type]
    assert s.queries == []


@pytest.mark.parametrize("info", [MYSQL57, MARIADB118], ids=["mysql57", "mariadb"])
def test_table_detail_degrades_without_mysql_stats_and_perf_schema(info):
    s = td_session(
        info,
        perf=0,
        extra=[
            ("mysql.innodb_index_stats", DENIED),
            ("mysql.innodb_table_stats", MISSING),
            ("information_schema.TRIGGERS", DENIED),
        ],
    )
    d = tools.table_detail(s, "app", "orders")
    assert d["found"]
    assert any("innodb_index_stats" in n for n in d["indexes"]["notes"])
    assert "size_bytes" not in d["indexes"]["indexes"][0]
    assert d["innodb_stats"]["available"] is False
    assert d["triggers"]["available"] is False
    for key in ("io", "lock_waits", "top_digests"):
        assert d[key]["reason"] == "performance_schema is OFF"
    assert not s.sql_seen("performance_schema.table_")


def test_stmt_row_timer_ms_is_null_when_server_did_not_time_the_statement():
    from mcp_mysql_ops.collectors.activity import _stmt_row

    assert _stmt_row({"query": "x", "timer_wait": None})["timer_ms"] is None
    assert _stmt_row({"query": "x", "timer_wait": 2_000_000_000})["timer_ms"] == 2.0
    assert _stmt_row({"query": "x", "timer_wait": 0})["timer_ms"] == 0.0
