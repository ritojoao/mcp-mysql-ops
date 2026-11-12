from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.tools import is_explainable

GIB = 1024**3
MYSQL84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MARIA = ServerInfo("mariadb", (11, 8, 2), "11.8.2-MariaDB")

GOOD = {
    "innodb_temp_data_file_path": "ibtmp1:12M:autoextend:max:5G",
    "tmp_table_size": "16777216",
    "max_heap_table_size": "16777216",
    "optimizer_switch": (
        "index_merge=on,mrr=on,mrr_cost_based=on,hash_join=on,derived_merge=on,"
        "use_invisible_indexes=off,skip_scan=on"
    ),
    "log_bin": "ON",
    "sync_binlog": "1",
    "innodb_flush_log_at_trx_commit": "1",
    "binlog_expire_logs_seconds": "604800",
    "expire_logs_days": "0",
    "slow_query_log": "ON",
    "long_query_time": "1.000000",
    "performance_schema": "ON",
    "innodb_print_all_deadlocks": "ON",
    "require_secure_transport": "ON",
    "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION",
    "innodb_buffer_pool_size": str(8 * GIB),
    "max_connections": "200",
    "wait_timeout": "600",
    "innodb_redo_log_capacity": str(2 * GIB),
    "sort_buffer_size": "262144",
    "join_buffer_size": "262144",
    "read_buffer_size": "131072",
    "read_rnd_buffer_size": "262144",
    "thread_stack": "1048576",
    "binlog_cache_size": "32768",
    "table_open_cache": "4000",
    "table_definition_cache": "2000",
    "thread_cache_size": "100",
    "open_files_limit": "65535",
    "local_infile": "OFF",
    "skip_name_resolve": "ON",
    "secure_file_priv": "/var/lib/mysql-files/",
    "innodb_file_per_table": "ON",
    "transaction_isolation": "REPEATABLE-READ",
}
GOOD_STATUS = {
    "Created_tmp_disk_tables": "0",
    "Uptime": "86400",
    "Opened_tables": "10",
    "Opened_table_definitions": "10",
    "Table_open_cache_overflows": "0",
    "Threads_created": "10",
    "Connections": "5000",
}

DATA = 100 * 1024**2


def ids(variables, info=MYSQL84, data=DATA):
    return {f["id"] for f in advisor.review_config(variables, {}, info, data)}


def checked(variables, info=MYSQL84, data=DATA):
    return advisor.run_config_rules(variables, {}, info, data)[1]


def test_good_config_has_no_findings():
    assert ids(GOOD) == set()
    findings, evaluated = advisor.run_config_rules(GOOD, GOOD_STATUS, MYSQL84, DATA)
    assert findings == []
    # these rules have no variables (or another flavor) on MySQL 8.4 and are skipped
    not_applicable = {
        "query_cache_enabled",
        "mariadb_optimizer_non_default",
        "thread_pool_size_tiny",
        "thread_pool_size_suspect",
        "max_connections_over_pool_threads",
    }
    assert len(evaluated) == len(advisor.CONFIG_RULES) - len(not_applicable)
    assert not_applicable.isdisjoint(evaluated)
    assert {"optimizer_flag_disabled", "derived_merge_off"} <= set(evaluated)


# (rule id, variable overrides that fire it, overrides that keep it quiet)
CASES = [
    ("sync_binlog_not_durable", {"sync_binlog": "0"}, {"sync_binlog": "1"}),
    ("innodb_flush_log_not_durable", {"innodb_flush_log_at_trx_commit": "2"}, {}),
    ("binlog_disabled", {"log_bin": "OFF"}, {}),
    (
        "binlog_never_purged",
        {"binlog_expire_logs_seconds": "0", "expire_logs_days": "0"},
        {"binlog_expire_logs_seconds": "0", "expire_logs_days": "7"},
    ),
    ("binlog_retention_short", {"binlog_expire_logs_seconds": "3600"}, {}),
    ("slow_query_log_off", {"slow_query_log": "OFF"}, {}),
    ("long_query_time_high", {"long_query_time": "30"}, {"long_query_time": "10"}),
    ("perf_schema_off", {"performance_schema": "OFF"}, {}),
    ("deadlocks_not_logged", {"innodb_print_all_deadlocks": "OFF"}, {}),
    ("insecure_transport_allowed", {"require_secure_transport": "OFF"}, {}),
    (
        "sql_mode_not_strict",
        {"sql_mode": "NO_ENGINE_SUBSTITUTION"},
        {"sql_mode": "STRICT_ALL_TABLES"},
    ),
    (
        "buffer_pool_small",
        {"innodb_buffer_pool_size": str(64 * 1024**2)},  # below the 100 MiB of data
        {},  # replaced in test_rule_does_not_fire: pool >= data
    ),
    ("max_connections_high", {"max_connections": "5000"}, {"max_connections": "2000"}),
    ("wait_timeout_high", {"wait_timeout": "28800"}, {"wait_timeout": "28799"}),
    ("redo_log_small", {"innodb_redo_log_capacity": str(48 * 1024**2)}, {}),
]


@pytest.mark.parametrize("rule_id,bad,_ok", CASES, ids=[c[0] for c in CASES])
def test_rule_fires(rule_id, bad, _ok):
    assert rule_id in ids({**GOOD, **bad})


@pytest.mark.parametrize("rule_id,_bad,ok", CASES, ids=[c[0] for c in CASES])
def test_rule_does_not_fire(rule_id, _bad, ok):
    variables = {**GOOD, **ok}
    data = DATA
    if rule_id == "buffer_pool_small":
        # pool smaller than the data would fire; pool at least as big as the data must not
        variables["innodb_buffer_pool_size"] = str(DATA)
    assert rule_id not in ids(variables, data=data)


def test_sync_binlog_quiet_when_binlog_off():
    v = {**GOOD, "log_bin": "OFF", "sync_binlog": "0"}
    assert "sync_binlog_not_durable" not in ids(v)


def test_buffer_pool_quiet_when_over_one_gib():
    v = {**GOOD, "innodb_buffer_pool_size": str(2 * GIB)}
    assert "buffer_pool_small" not in ids(v, data=50 * GIB)


def test_buffer_pool_skipped_without_data_size():
    v = {**GOOD, "innodb_buffer_pool_size": str(128 * 1024**2)}
    assert "buffer_pool_small" not in checked(v, data=None)


def test_perf_schema_off_is_info_on_mariadb_warning_on_mysql():
    v = {**GOOD, "performance_schema": "OFF"}
    sev = lambda info: next(  # noqa: E731
        f["severity"]
        for f in advisor.review_config(v, {}, info, DATA)
        if f["id"] == "perf_schema_off"
    )
    assert sev(MARIA) == "info"
    assert sev(MYSQL84) == "warning"


def test_mariadb_skips_mysql_only_rules():
    v = {k: val for k, val in GOOD.items() if k != "require_secure_transport"}
    v["require_secure_transport"] = "OFF"  # MariaDB has none; even if present it is ignored
    assert "insecure_transport_allowed" not in ids(v, MARIA)
    assert "insecure_transport_allowed" not in checked(v, MARIA)
    assert "insecure_transport_allowed" in checked(v, MYSQL84)


def test_missing_variable_skips_rule_instead_of_firing():
    v = {k: val for k, val in GOOD.items() if k != "slow_query_log"}
    assert "slow_query_log_off" not in ids(v)
    assert "slow_query_log_off" not in checked(v)


def test_redo_rule_uses_log_file_size_before_8_0_30():
    v = {k: val for k, val in GOOD.items() if k != "innodb_redo_log_capacity"}
    v.update(
        innodb_log_file_size=str(48 * 1024**2),
        innodb_log_files_in_group="2",
        require_secure_transport="ON",
    )
    assert "redo_log_small" in ids(v, MYSQL57)
    v["innodb_log_file_size"] = str(2 * GIB)
    assert "redo_log_small" not in ids(v, MYSQL57)


def test_findings_have_required_shape():
    for f in advisor.review_config({**GOOD, "sync_binlog": "0"}, {}, MYSQL84, DATA):
        assert set(f) == {"id", "severity", "area", "title", "detail", "recommendation"}
        assert f["severity"] in advisor.SEVERITIES


# --- health ----------------------------------------------------------------


def healthy_inputs():
    return {
        "server": {"flavor": "mysql", "version": "8.4.0", "uptime_seconds": 1000},
        "info": MYSQL84,
        "variables": dict(GOOD),
        "status": {"Uptime": "1000", "Threads_connected": "5", "Max_used_connections": "10"},
        "user_data_bytes": DATA,
        "replication": {
            "replica": {"statement": "SHOW REPLICA STATUS", "is_replica": False, "channels": []},
            "binlog": {"statement": "SHOW BINARY LOG STATUS", "status": {}},
        },
        "long_transactions": {"available": True, "transactions": [], "history_list_length": 10},
        "lock_waits": {"row_lock_waits": [], "metadata_lock_waits": []},
        "users": {"accounts": [{"User": "app", "Host": "%", "flags": []}]},
    }


def test_healthy_server_is_ok():
    rep = advisor.evaluate_health(healthy_inputs())
    assert rep["overall"] == "ok", rep["findings"]
    assert rep["skipped_checks"] == []
    assert rep["server"]["flavor"] == "mysql"


def test_broken_replica_is_critical_and_sorted_first():
    inp = healthy_inputs()
    inp["variables"]["slow_query_log"] = "OFF"
    inp["replication"]["replica"] = {
        "is_replica": True,
        "channels": [
            {
                "Channel_Name": "",
                "health": "broken",
                "Replica_IO_Running": "No",
                "Replica_SQL_Running": "Yes",
                "lag_seconds": None,
            }
        ],
    }
    rep = advisor.evaluate_health(inp)
    assert rep["overall"] == "critical"
    assert rep["findings"][0]["id"] == "replication_broken"
    assert rep["findings"][0]["severity"] == "critical"
    assert rep["counts_by_severity"]["warning"] >= 1


def test_replication_lag_thresholds():
    def sev(lag):
        inp = healthy_inputs()
        inp["replication"]["replica"] = {
            "is_replica": True,
            "channels": [{"health": "ok", "lag_seconds": lag}],
        }
        return [
            f["severity"]
            for f in advisor.evaluate_health(inp)["findings"]
            if f["id"] == "replication_lag"
        ]

    assert sev(30) == []
    assert sev(120) == ["warning"]
    assert sev(900) == ["critical"]


def test_access_denied_goes_to_skipped_checks():
    inp = healthy_inputs()
    inp["users"] = {"available": False, "reason": "mysql.user not readable"}
    inp["lock_waits"] = {
        "row_lock_waits": {"available": False, "reason": "denied"},
        "metadata_lock_waits": [],
    }
    inp["replication"] = {"replica": {"available": False, "reason": "needs REPLICATION CLIENT"}}
    rep = advisor.evaluate_health(inp)
    names = {s["check"] for s in rep["skipped_checks"]}
    assert {"users", "lock_waits.row_locks", "replication.replica"} <= names
    assert rep["overall"] == "ok"


def test_long_transaction_and_accounts_findings():
    inp = healthy_inputs()
    inp["long_transactions"] = {
        "transactions": [{"age_seconds": 7200, "pid": 9}],
        "history_list_length": 2_000_000,
    }
    inp["users"] = {
        "accounts": [
            {"User": "", "Host": "%", "flags": ["anonymous_user"]},
            {"User": "x", "Host": "%", "flags": ["empty_password"], "account_locked": "Y"},
            {"User": "y", "Host": "%", "flags": ["empty_password"]},
        ]
    }
    found = {f["id"]: f for f in advisor.evaluate_health(inp)["findings"]}
    assert found["long_transactions"]["severity"] == "critical"
    assert found["history_list_length"]["severity"] == "critical"
    assert found["account_anonymous"]["severity"] == "critical"
    assert "'y'@'%'" in found["account_empty_password"]["title"]  # locked account x ignored


def test_metadata_lock_pending_is_flagged():
    inp = healthy_inputs()
    inp["lock_waits"]["metadata_lock_waits"] = [
        {"lock_status": "PENDING", "time_seconds": 400, "object_schema": "a", "object_name": "t"},
        {"lock_status": "GRANTED", "time_seconds": 900, "object_schema": "a", "object_name": "t"},
    ]
    f = next(
        f for f in advisor.evaluate_health(inp)["findings"] if f["id"] == "metadata_lock_waits"
    )
    assert f["severity"] == "critical"


# --- schema ----------------------------------------------------------------


def stat(table, index, seq, col, unique=False, itype="BTREE", sub=None, schema="d"):
    return {
        "TABLE_SCHEMA": schema,
        "TABLE_NAME": table,
        "INDEX_NAME": index,
        "SEQ_IN_INDEX": seq,
        "COLUMN_NAME": col,
        "NON_UNIQUE": 0 if unique else 1,
        "INDEX_TYPE": itype,
        "SUB_PART": sub,
        "NULLABLE": "",
    }


def test_exact_duplicate_index_reported_once():
    rows = [stat("t", "a", 1, "c"), stat("t", "b", 1, "c")]
    out = advisor.find_redundant_indexes(rows)
    assert len(out) == 1
    assert out[0]["reason"] == "duplicate"
    assert {out[0]["index_name"], out[0]["redundant_with"]} == {"a", "b"}


def test_duplicate_keeps_the_unique_index():
    rows = [stat("t", "plain", 1, "c"), stat("t", "uq", 1, "c", unique=True)]
    out = advisor.find_redundant_indexes(rows)
    assert [o["index_name"] for o in out] == ["plain"]


def test_left_prefix_is_redundant():
    rows = [
        stat("t", "ab", 1, "a"),
        stat("t", "ab", 2, "b"),
        stat("t", "a", 1, "a"),
    ]
    out = advisor.find_redundant_indexes(rows)
    assert [(o["index_name"], o["redundant_with"], o["reason"]) for o in out] == [
        ("a", "ab", "left_prefix")
    ]


def test_unique_index_never_flagged_as_prefix():
    rows = [
        stat("t", "ab", 1, "a"),
        stat("t", "ab", 2, "b"),
        stat("t", "ua", 1, "a", unique=True),
    ]
    assert advisor.find_redundant_indexes(rows) == []


def test_non_prefix_and_different_order_not_redundant():
    rows = [
        stat("t", "ab", 1, "a"),
        stat("t", "ab", 2, "b"),
        stat("t", "b", 1, "b"),
    ]
    assert advisor.find_redundant_indexes(rows) == []


def test_primary_fulltext_and_other_tables_ignored():
    rows = [
        stat("t", "PRIMARY", 1, "id", unique=True),
        stat("t", "i_id", 1, "id"),
        stat("t", "ft1", 1, "body", itype="FULLTEXT"),
        stat("t", "ft2", 1, "body", itype="FULLTEXT"),
        stat("u", "x", 1, "id"),
    ]
    out = advisor.find_redundant_indexes(rows)
    assert [o["index_name"] for o in out] == ["i_id"] or out == []
    assert all(o["table_name"] == "t" and not o["index_name"].startswith("ft") for o in out)


def test_prefix_lengths_matter():
    rows = [stat("t", "short", 1, "c", sub=10), stat("t", "long", 1, "c", sub=50)]
    out = advisor.find_redundant_indexes(rows)
    assert [(o["index_name"], o["redundant_with"]) for o in out] == [("short", "long")]
    rows = [stat("t", "full", 1, "c"), stat("t", "pref", 1, "c", sub=10)]
    assert [o["index_name"] for o in advisor.find_redundant_indexes(rows)] == ["pref"]


def test_auto_increment_maths():
    assert advisor.auto_increment_max("int(11)") == 2147483647
    assert advisor.auto_increment_max("int(10) unsigned") == 4294967295
    assert advisor.auto_increment_max("tinyint(3) unsigned") == 255
    assert advisor.auto_increment_max("bigint(20)") == 9223372036854775807
    assert advisor.auto_increment_max("varchar(10)") is None
    assert advisor.auto_increment_usage_pct("tinyint unsigned", 255) == 100
    assert advisor.auto_increment_usage_pct("tinyint", 64) == pytest.approx(64 / 127 * 100)
    assert advisor.auto_increment_usage_pct("varchar(3)", 5) is None


def test_auto_increment_risks_threshold():
    def row(t, ctype, nxt):
        return {
            "TABLE_SCHEMA": "d",
            "TABLE_NAME": t,
            "COLUMN_NAME": "id",
            "COLUMN_TYPE": ctype,
            "AUTO_INCREMENT": nxt,
        }

    rows = [
        row("hot", "tinyint(3) unsigned", 200),
        row("cold", "int(11)", 1000),
        row("edge", "tinyint", 95),
    ]
    out = advisor.auto_increment_risks(rows)
    # 200/255 = 78% fires; 95/127 = 74.8% does not; 1000/2^31 does not
    assert [o["table_name"] for o in out] == ["hot"]
    assert out[0]["used_pct"] == 78.4


# --- is_explainable ---------------------------------------------------------


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM orders WHERE customer = 'c1'",
        "  select 1  ",
        "WITH x AS (SELECT 1) SELECT * FROM x",
        "SELECT * FROM a WHERE note = 'x;y'",
    ],
)
def test_is_explainable_accepts(sql):
    assert is_explainable(sql)[0] is True


@pytest.mark.parametrize(
    "sql",
    [
        "DELETE FROM orders",
        "UPDATE orders SET a = 1",
        "SELECT 1; DROP TABLE x",
        "SELECT * FROM t INTO OUTFILE '/tmp/x'",
        "SELECT * FROM t INTO @v",
        "SELECT * FROM t FOR UPDATE",
        "SELECT * FROM t LOCK IN SHARE MODE",
        "",
        "   ",
        "CALL p()",
        "SELECT * FROM a;",
    ],
)
def test_is_explainable_rejects(sql):
    ok, reason = is_explainable(sql)
    assert ok is False
    assert reason


def test_is_explainable_rejects_truncated_text():
    sql = "SELECT " + ", ".join(f"c{i}" for i in range(50)) + " FROM t"
    assert is_explainable(sql, len(sql) + 100)[0] is True
    ok, reason = is_explainable(sql, len(sql))
    assert ok is False and "trunc" in reason.lower()


# --- health_check time budget ---------------------------------------------------------------


class _JumpClock:
    """Each call moves time forward by ``step`` seconds."""

    def __init__(self, step: float):
        self.now = 0.0
        self.step = step

    def __call__(self) -> float:
        self.now += self.step
        return self.now


def _budget_session():
    import pymysql

    from tests.fakes import MYSQL84, FakeSession

    return FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("SHOW GLOBAL VARIABLES", [{"Variable_name": "log_bin", "Value": "OFF"}]),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )


def test_health_budget_skips_later_sections_and_keeps_earlier_findings():
    from mcp_mysql_ops import tools

    # clock ticks 1s per call: status and variables fit, the budget (5s) is spent before replication
    report = tools.health_check(_budget_session(), budget_seconds=5, clock=_JumpClock(1))
    assert report["budget_exhausted"] is True
    skipped = {c["check"]: c["reason"] for c in report["skipped_checks"]}
    assert skipped["query_review"] == "time budget exhausted"
    assert skipped["error_log"] == "time budget exhausted"
    assert "status" in report["timings"] and "variables" in report["timings"]
    assert "query_review" not in report["timings"]
    assert report["findings"], "findings from completed sections are kept"
    assert any(f["id"] == "no_binlog" or "binlog" in f["id"] for f in report["findings"])


def test_health_budget_not_hit_keeps_default_path():
    from mcp_mysql_ops import tools

    report = tools.health_check(_budget_session(), budget_seconds=20, clock=_JumpClock(0.001))
    assert report["budget_exhausted"] is False
    assert not any(c["reason"] == "time budget exhausted" for c in report["skipped_checks"])
    assert {"status", "variables", "replication", "query_review"} <= set(report["timings"])
    assert all(isinstance(t["elapsed_ms"], int) for t in report["timings"].values())


def test_health_budget_env_default(monkeypatch):
    from mcp_mysql_ops import tools

    monkeypatch.delenv("MYSQL_HEALTH_BUDGET_SECONDS", raising=False)
    assert tools.health_budget_seconds() == 20
    monkeypatch.setenv("MYSQL_HEALTH_BUDGET_SECONDS", "7.5")
    assert tools.health_budget_seconds() == 7.5
    monkeypatch.setenv("MYSQL_HEALTH_BUDGET_SECONDS", "junk")
    assert tools.health_budget_seconds() == 20
