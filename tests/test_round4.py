"""status_sample, cluster_status, access_check (grant parsing) and binlog_files."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3


def var_rows(**kw):
    return [{"Variable_name": k, "Value": str(v)} for k, v in kw.items()]


def by_id(findings):
    return {f["id"]: f for f in findings}


# --- status_sample ------------------------------------------------------------------------


def snapshot_session(before, after, info=MYSQL84):
    state = {"n": 0}

    def status(sql, args):
        state["n"] += 1
        return var_rows(**(before if state["n"] == 1 else after))

    return FakeSession(info, [("SHOW GLOBAL STATUS", status)])


def run_sample(before, after, interval=10, ticks=(0.0, 10.0), info=MYSQL84):
    s = snapshot_session(before, after, info)
    slept: list[float] = []
    clock = iter(ticks)
    out = tools.status_sample(s, interval, sleep=slept.append, clock=lambda: next(clock))
    return out, slept


def test_status_sample_computes_per_second_rates_and_gauges():
    before = {"Uptime": 100, "Questions": 1000, "Com_select": 400, "Threads_running": 1}
    after = {
        "Uptime": 110,
        "Questions": 1500,
        "Com_select": 600,
        "Threads_running": 3,
        "Threads_connected": 7,
    }
    out, slept = run_sample(before, after)
    assert slept == [10]
    assert out["rates_per_second"]["Questions"] == 50.0
    assert out["rates_per_second"]["Com_select"] == 20.0
    assert out["gauges"] == {"Threads_running": 3, "Threads_connected": 7}
    assert out["counter_resets"] == []
    assert out["server_restarted"] is False
    assert out["findings"] == []


@pytest.mark.parametrize("asked, used", [(0, 1), (-5, 1), (1, 1), (10, 10), (999, 30)])
def test_status_sample_clamps_interval(asked, used):
    out, slept = run_sample({"Uptime": 1}, {"Uptime": 2}, interval=asked, ticks=(0.0, float(used)))
    assert slept == [used]
    assert out["interval_seconds"] == used


def test_status_sample_counter_reset_is_reported_not_negative():
    before = {"Uptime": 500, "Questions": 9000, "Com_select": 100}
    after = {"Uptime": 510, "Questions": 50, "Com_select": 300}  # FLUSH STATUS style reset
    out, _ = run_sample(before, after)
    assert out["rates_per_second"]["Questions"] is None
    assert out["rates_per_second"]["Com_select"] == 20.0
    assert out["counter_resets"] == ["Questions"]
    assert all(v is None or v >= 0 for v in out["rates_per_second"].values())
    assert "sample_counter_reset" in by_id(out["findings"])


def test_status_sample_restart_nulls_every_rate():
    out, _ = run_sample(
        {"Uptime": 900, "Questions": 5000, "Com_select": 10},
        {"Uptime": 4, "Questions": 80, "Com_select": 30},
    )
    assert out["server_restarted"] is True
    assert set(out["rates_per_second"].values()) == {None}
    assert "sample_counter_reset" in by_id(out["findings"])


def test_status_sample_flags_buffer_pool_misses_and_disk_tmp_tables():
    before = {
        "Uptime": 1,
        "Innodb_buffer_pool_reads": 0,
        "Innodb_buffer_pool_read_requests": 0,
        "Created_tmp_disk_tables": 0,
    }
    after = {
        "Uptime": 11,
        "Innodb_buffer_pool_reads": 500,
        "Innodb_buffer_pool_read_requests": 10_000,
        "Created_tmp_disk_tables": 50,
        "Threads_running": 40,
    }
    out, _ = run_sample(before, after)
    assert out["buffer_pool"]["miss_ratio_pct"] == 5.0
    ids = by_id(out["findings"])
    assert {"sample_buffer_pool_misses", "sample_tmp_disk_tables", "sample_threads_running"} <= set(
        ids
    )


def test_status_sample_ignores_miss_ratio_on_an_idle_interval():
    before = {"Uptime": 1, "Innodb_buffer_pool_reads": 0, "Innodb_buffer_pool_read_requests": 0}
    after = {"Uptime": 11, "Innodb_buffer_pool_reads": 5, "Innodb_buffer_pool_read_requests": 10}
    out, _ = run_sample(before, after)
    assert "sample_buffer_pool_misses" not in by_id(out["findings"])


# --- cluster_status -----------------------------------------------------------------------


def gr_responses(members, stats=(), uuid="u1"):
    def variables(sql, args):
        return var_rows(
            group_replication_group_name="g-1", group_replication_single_primary_mode="ON"
        )

    return [
        ("replication_group_member_stats", list(stats)),
        ("replication_group_members", list(members)),
        ("GLOBAL VARIABLES", variables),
        ("@@server_uuid", [{"u": uuid}]),
        ("mysql_innodb_cluster_metadata", [{"cluster_name": "prod"}]),
    ]


def member(i, state="ONLINE", role="SECONDARY"):
    return {
        "id": f"u{i}",
        "host": f"h{i}",
        "port": 3306,
        "state": state,
        "role": role,
        "version": "8.4.0",
    }


def test_cluster_status_healthy_three_node_group_replication():
    members = [member(1, role="PRIMARY"), member(2), member(3)]
    s = FakeSession(MYSQL84, gr_responses(members))
    out = tools.cluster_status(s)
    assert out["type"] == "group_replication"
    assert out["online_members"] == out["total_members"] == 3
    assert out["local_state"] == "ONLINE"
    assert out["innodb_cluster"] == "prod"
    assert advisor.cluster_findings(out, []) == []


def test_cluster_status_recovering_member_is_a_warning():
    members = [member(1, role="PRIMARY"), member(2), member(3, state="RECOVERING")]
    out = tools.cluster_status(FakeSession(MYSQL84, gr_responses(members)))
    assert out["online_members"] == 2
    f = advisor.cluster_findings(out, [])
    assert [x["id"] for x in f] == ["cluster_member_not_online"]
    assert f[0]["severity"] == "warning" and "h3" in f[0]["detail"]


def test_cluster_status_unreachable_member_is_critical_and_queue_flagged():
    members = [member(1, role="PRIMARY"), member(2, state="UNREACHABLE"), member(3)]
    stats = [{"member_id": "u3", "transactions_in_queue": 0, "remote_applier_queue": 500}]
    out = tools.cluster_status(FakeSession(MYSQL84, gr_responses(members, stats)))
    ids = by_id(advisor.cluster_findings(out, []))
    assert ids["cluster_member_not_online"]["severity"] == "critical"
    assert "cluster_applier_queue" in ids


def test_cluster_status_two_member_group_warns_about_quorum():
    out = tools.cluster_status(
        FakeSession(MYSQL84, gr_responses([member(1, role="PRIMARY"), member(2)]))
    )
    assert "cluster_few_members" in by_id(advisor.cluster_findings(out, []))


GALERA_STATUS_ROWS = {
    "wsrep_cluster_status": "non-Primary",
    "wsrep_cluster_size": "1",
    "wsrep_ready": "OFF",
    "wsrep_connected": "ON",
    "wsrep_local_state_comment": "Initialized",
    "wsrep_flow_control_paused": "0.4",
    "wsrep_local_recv_queue_avg": "25.5",
    "wsrep_local_send_queue_avg": "0.0",
    "wsrep_cluster_conf_id": "18446744073709551615",
}


def test_cluster_status_galera_non_primary():
    s = FakeSession(
        MARIADB118,
        [
            ("GLOBAL VARIABLES", var_rows(wsrep_on="ON")),
            ("SHOW GLOBAL STATUS", var_rows(**GALERA_STATUS_ROWS)),
        ],
    )
    out = tools.cluster_status(s)
    assert out["type"] == "galera" and out["cluster_status"] == "non-Primary"
    assert out["ready"] is False and out["cluster_size"] == 1
    ids = by_id(advisor.cluster_findings(out, []))
    assert ids["cluster_not_primary"]["severity"] == "critical"
    assert {
        "cluster_not_ready",
        "cluster_few_members",
        "cluster_flow_control",
        "cluster_recv_queue",
    } <= set(ids)


def test_cluster_status_non_clustered_mysql_is_not_an_error():
    s = FakeSession(MYSQL84, [("replication_group_members", []), ("GLOBAL VARIABLES", [])])
    out = tools.cluster_status(s)
    assert out["type"] == "none"
    assert advisor.cluster_findings(out, []) == []


def test_cluster_status_group_replication_plugin_loaded_but_offline_is_none():
    offline = [{"id": "", "host": "", "port": None, "state": "OFFLINE", "role": "", "version": ""}]
    s = FakeSession(MYSQL84, [("replication_group_members", offline), ("GLOBAL VARIABLES", [])])
    assert tools.cluster_status(s)["type"] == "none"


def test_cluster_status_non_clustered_mariadb_skips_group_replication_tables():
    s = FakeSession(MARIADB118, [("GLOBAL VARIABLES", var_rows(wsrep_on="OFF"))])
    assert tools.cluster_status(s)["type"] == "none"
    assert not s.sql_seen("replication_group")


def test_cluster_status_access_denied_is_unavailable_and_skipped():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied")
    s = FakeSession(MYSQL84, [("replication_group_members", denied), ("GLOBAL VARIABLES", [])])
    out = tools.cluster_status(s)
    assert out["available"] is False
    skipped: list[dict[str, str]] = []
    assert advisor.cluster_findings(out, skipped) == []
    assert skipped and skipped[0]["check"] == "cluster"


def test_cluster_status_missing_gr_table_is_just_not_clustered():
    gone = pymysql.err.ProgrammingError(1146, "Table doesn't exist")
    s = FakeSession(MYSQL57, [("replication_group_members", gone), ("GLOBAL VARIABLES", [])])
    assert tools.cluster_status(s)["type"] == "none"


# --- grant parsing ------------------------------------------------------------------------


def parsed(*lines):
    return advisor.parse_grants(lines)["grants"]


def excess_names(grants, info=MYSQL84):
    return {e["privilege"] for e in advisor.assess_grants(grants, info)["excess"]}


MONITOR_57 = ("GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%'",)


def test_mysql57_monitor_account_has_no_excess_and_no_missing():
    a = advisor.assess_grants(parsed(*MONITOR_57), MYSQL57)
    assert a["excess"] == [] and a["missing"] == []
    assert advisor.grant_findings(a) == []


def test_mysql57_root_account_is_flagged_high_severity():
    g = parsed(
        "GRANT ALL PRIVILEGES ON *.* TO 'root'@'localhost' WITH GRANT OPTION",
        "GRANT PROXY ON ''@'' TO 'root'@'localhost' WITH GRANT OPTION",
    )
    a = advisor.assess_grants(g, MYSQL57)
    assert {"ALL PRIVILEGES", "GRANT OPTION", "PROXY"} <= excess_names(g, MYSQL57)
    f = advisor.grant_findings(a)
    assert f[0]["id"] == "access_excess_privileges" and f[0]["severity"] == "critical"


def test_mysql8_dynamic_privileges_ending_in_admin_are_excess():
    g = parsed(
        "GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`",
        "GRANT BACKUP_ADMIN, SYSTEM_VARIABLES_ADMIN, PERFORMANCE_SCHEMA ON *.* TO `m`@`%`",
    )
    assert excess_names(g) == {"BACKUP_ADMIN", "SYSTEM_VARIABLES_ADMIN"}


def test_mysql8_usage_only_grant_is_neither_excess_nor_sufficient():
    g = parsed("GRANT USAGE ON *.* TO `m`@`%`")
    a = advisor.assess_grants(g, MYSQL84)
    assert a["excess"] == []
    labels = {m["grant"] for m in a["missing"]}
    assert {"PROCESS", "REPLICATION CLIENT", "SELECT ON performance_schema.*"} <= labels
    process = next(m for m in a["missing"] if m["grant"] == "PROCESS")
    assert "processlist" in process["degrades"]


def test_mariadb_binlog_monitor_and_slave_monitor_satisfy_replication_grants():
    g = parsed("GRANT SELECT, PROCESS, BINLOG MONITOR, REPLICA MONITOR ON *.* TO `m`@`%`")
    assert advisor.assess_grants(g, MARIADB118)["missing"] == []
    g = parsed("GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`")
    miss = advisor.assess_grants(g, MARIADB118)["missing"]
    assert [m["grant"] for m in miss] == ["SLAVE MONITOR"]


def test_mariadb_roles_are_listed_and_not_mistaken_for_privileges():
    p = advisor.parse_grants(
        [
            "GRANT `monitoring` TO `m`@`%`",
            "GRANT USAGE ON *.* TO `m`@`%` IDENTIFIED BY PASSWORD '*ABCDEF'",
            "SET DEFAULT ROLE `monitoring` FOR `m`@`%`",
        ]
    )
    assert p["roles"] == ["monitoring"]
    assert len(p["grants"]) == 1 and p["grants"][0]["privileges"] == ["USAGE"]


def test_quoted_text_cannot_fake_a_grant_option_or_hide_one():
    g = parsed("GRANT SELECT ON *.* TO 'a'@'%' IDENTIFIED BY PASSWORD '* WITH GRANT OPTION'")
    assert g[0]["grant_option"] is False
    g = parsed("GRANT SELECT ON *.* TO `a`@`%` WITH GRANT OPTION")
    assert g[0]["grant_option"] is True
    assert "GRANT OPTION" in excess_names(g)


@pytest.mark.parametrize(
    "line, schema, table, scope",
    [
        ("GRANT SELECT ON `app\\_db`.* TO `u`@`%`", "app_db", None, "schema"),
        ("GRANT SELECT ON `a``b`.* TO `u`@`%`", "a`b", None, "schema"),
        ("GRANT SELECT ON `my db`.`t.1` TO `u`@`%`", "my db", "t.1", "table"),
        ("GRANT SELECT ON `x TO y`.* TO `u`@`%`", "x TO y", None, "schema"),
        ("GRANT SELECT ON performance_schema.* TO 'u'@'%'", "performance_schema", None, "schema"),
        ("GRANT EXECUTE ON FUNCTION `d`.`f` TO `u`@`%`", "d", "f", "routine"),
        ("GRANT SELECT ON *.* TO 'we TO ird'@'ho,st'", None, None, "global"),
    ],
)
def test_parse_grants_object_quoting(line, schema, table, scope):
    (g,) = parsed(line)
    assert (g["schema"], g["table"], g["scope"]) == (schema, table, scope)


def test_column_privileges_split_on_top_level_commas_only():
    (g,) = parsed("GRANT SELECT (a, b), UPDATE (c) ON `d`.`t` TO `u`@`%`")
    assert g["privileges"] == ["SELECT", "UPDATE"] and g["columns"] is True
    assert "UPDATE" in excess_names([g])


def test_select_on_schema_levels_satisfy_performance_schema_and_mysql_user():
    g = parsed(
        "GRANT PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`",
        "GRANT SELECT ON `performance_schema`.* TO `m`@`%`",
        "GRANT SELECT ON `mysql`.`user` TO `m`@`%`",
        "GRANT SELECT ON `app`.* TO `m`@`%`",
    )
    assert advisor.assess_grants(g, MYSQL84)["missing"] == []


# --- access_check -------------------------------------------------------------------------


def access_session(info, grants, **extra):
    responses = [
        ("CURRENT_USER", [{"u": "m@%"}]),
        ("SHOW GRANTS", [{"Grants for m@%": g} for g in grants]),
        ("@@performance_schema", [{"v": extra.get("ps", 1)}]),
        (
            "setup_consumers",
            extra.get("consumers", [{"NAME": n, "ENABLED": "YES"} for n in advisor.CONSUMER_NEEDS]),
        ),
        ("NAME LIKE 'memory/%'", [{"total": 100, "enabled": extra.get("mem", 100)}]),
        ("setup_instruments", [{"NAME": n, "ENABLED": "YES"} for n in advisor.INSTRUMENT_NEEDS]),
        ("@@session.transaction_read_only", [{"v": extra.get("ro", 1)}]),
        ("@@session.max_execution_time", [{"v": 30000}]),
    ]
    return FakeSession(info, responses)


def test_access_check_monitor_account_is_clean_and_safe():
    s = access_session(MYSQL84, ["GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`"])
    out = tools.access_check(s)
    assert out["excess_privileges"] == [] and out["missing_grants"] == []
    assert out["session"]["read_only_transaction"] is True
    assert out["session"]["statement_timeout"] == 30000
    assert out["findings"] == []


def test_access_check_root_account_gets_high_severity_finding():
    s = access_session(MYSQL84, ["GRANT ALL PRIVILEGES ON *.* TO `root`@`%` WITH GRANT OPTION"])
    out = tools.access_check(s)
    f = by_id(out["findings"])["access_excess_privileges"]
    assert f["severity"] == "critical"


def test_access_check_reports_instrumentation_gaps_and_writable_session():
    s = access_session(
        MYSQL84,
        ["GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`"],
        consumers=[{"NAME": "statements_digest", "ENABLED": "NO"}],
        mem=0,
        ro=0,
    )
    out = tools.access_check(s)
    ids = by_id(out["findings"])
    assert "statements_digest" in ids["instrumentation_disabled"]["detail"]
    assert "memory_usage" in ids["instrumentation_disabled"]["detail"]
    assert ids["session_not_read_only"]["severity"] == "warning"


def test_access_check_performance_schema_off_skips_instrument_queries():
    s = access_session(
        MYSQL84, ["GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO `m`@`%`"], ps=0
    )
    out = tools.access_check(s)
    assert "instrumentation_perf_schema_off" in by_id(out["findings"])
    assert not s.sql_seen("setup_consumers")


def test_access_check_show_grants_denied_is_recorded_not_raised():
    denied = pymysql.err.OperationalError(1044, "Access denied")
    s = FakeSession(
        MYSQL84,
        [
            ("CURRENT_USER", [{"u": "m@%"}]),
            ("SHOW GRANTS", denied),
            ("@@performance_schema", [{"v": 0}]),
            ("@@session.transaction_read_only", [{"v": 1}]),
            ("@@session.max_execution_time", [{"v": 0}]),
        ],
    )
    out = tools.access_check(s)
    assert out["grants"]["available"] is False


def test_access_check_mariadb_uses_tx_read_only_and_max_statement_time():
    unknown = pymysql.err.OperationalError(1193, "Unknown system variable")
    s = FakeSession(
        MARIADB118,
        [
            ("CURRENT_USER", [{"u": "m@%"}]),
            (
                "SHOW GRANTS",
                [{"g": "GRANT SELECT, PROCESS, BINLOG MONITOR, REPLICA MONITOR ON *.* TO `m`@`%`"}],
            ),
            ("@@performance_schema", [{"v": 0}]),
            ("@@session.transaction_read_only", unknown),
            ("@@session.tx_read_only", [{"v": 1}]),
            ("@@session.max_statement_time", [{"v": 30}]),
        ],
    )
    out = tools.access_check(s)
    assert out["session"]["read_only_transaction"] is True
    assert out["session"]["statement_timeout_variable"] == "max_statement_time"


def test_health_inputs_carry_access_and_cluster_findings():
    inputs = {
        "info": MYSQL84,
        "server": {},
        "access": {
            "findings": [
                advisor.make_finding(
                    "access_excess_privileges", "critical", "security", "t", "d", "r"
                )
            ]
        },
        "cluster": {"type": "none"},
        "skipped_checks": [],
    }
    out = advisor.evaluate_health(inputs)
    assert "access_excess_privileges" in by_id(out["findings"])
    assert out["overall"] == "critical"


def test_health_inputs_unavailable_access_is_listed_as_skipped():
    inputs = {
        "info": MYSQL84,
        "server": {},
        "access": {"available": False, "reason": "denied"},
        "skipped_checks": [],
    }
    out = advisor.evaluate_health(inputs)
    assert any(c["check"] == "access" for c in out["skipped_checks"])


# --- binlog_files -------------------------------------------------------------------------

LOGS = [
    {"Log_name": "bin.000001", "File_size": 1000, "Encrypted": "No"},
    {"Log_name": "bin.000002", "File_size": 5000, "Encrypted": "No"},
    {"Log_name": "bin.000003", "File_size": 200, "Encrypted": "No"},
]


def rep_session(logs, info=MYSQL84):
    return FakeSession(
        info,
        [
            ("SHOW BINARY LOGS", logs),
            ("SHOW REPLICA STATUS", []),
            ("SHOW BINARY LOG STATUS", []),
            ("SHOW REPLICAS", []),
            ("GLOBAL VARIABLES", var_rows(innodb_buffer_pool_size=128 * 1024**2)),
        ],
    )


def test_binlog_files_summarises_count_total_largest_oldest_current():
    out = tools.replication_status(rep_session(LOGS))["binlog_files"]
    assert out["count"] == 3 and out["total_bytes"] == 6200
    assert out["largest"]["name"] == "bin.000002"
    assert out["oldest"]["name"] == "bin.000001"
    assert out["current"]["name"] == "bin.000003"


def test_binlog_files_log_bin_off_is_not_an_error():
    off = pymysql.err.OperationalError(1381, "You are not using binary logging")
    rep = tools.replication_status(rep_session(off))
    assert rep["binlog_files"]["available"] is False
    assert rep["binlog_files"]["log_bin"] is False
    assert "binlog_files" not in rep.get("errors", {})
    skipped: list[dict[str, str]] = []
    assert advisor.binlog_findings(rep) == []
    out = advisor.evaluate_health(
        {"info": MYSQL84, "server": {}, "replication": rep, "skipped_checks": skipped}
    )
    assert not any("binlog_files" in c["check"] for c in out["skipped_checks"])


def test_binlog_files_access_denied_is_unavailable_and_skipped():
    denied = pymysql.err.OperationalError(
        1227, "Access denied; you need SUPER or REPLICATION CLIENT"
    )
    rep = tools.replication_status(rep_session(denied))
    assert rep["binlog_files"]["available"] is False and "log_bin" not in rep["binlog_files"]
    out = advisor.evaluate_health(
        {"info": MYSQL84, "server": {}, "replication": rep, "skipped_checks": []}
    )
    assert any(c["check"] == "replication.binlog_files" for c in out["skipped_checks"])


def test_binlog_files_unexpected_error_goes_to_errors():
    boom = pymysql.err.OperationalError(2013, "Lost connection")
    rep = tools.replication_status(rep_session(boom))
    assert "binlog_files" in rep["errors"]


def test_binlog_large_usage_raises_disk_finding():
    logs = [{"Log_name": f"bin.{i:06d}", "File_size": GIB} for i in range(60)]
    rep = tools.replication_status(rep_session(logs))
    f = by_id(advisor.binlog_findings(rep))
    assert "binlog_disk_usage" in f and "60 binlog file" in f["binlog_disk_usage"]["detail"]


def test_binlog_small_logs_do_not_trip_the_buffer_pool_rule():
    # 3 files, 6 KB, buffer pool 128 MiB: far below the floor
    rep = tools.replication_status(rep_session(LOGS))
    assert advisor.binlog_findings(rep) == []


def test_binlog_many_files_raises_count_finding():
    logs = [{"Log_name": f"bin.{i:06d}", "File_size": 10} for i in range(1500)]
    rep = tools.replication_status(rep_session(logs))
    assert "binlog_file_count" in by_id(advisor.binlog_findings(rep))


def test_binlog_retention_shorter_than_replica_lag_is_flagged():
    rep = {
        "binlog_files": {"available": True, "count": 3, "total_bytes": 10},
        "variables": {"binlog_expire_logs_seconds": "600"},
        "connected_replicas": {"replicas": [{"server_id": 2}]},
        "replica": {"channels": [{"lag_seconds": 900}]},
    }
    assert "binlog_retention_vs_lag" in by_id(advisor.binlog_findings(rep))
    rep["variables"] = {"binlog_expire_logs_seconds": str(7 * 86400)}
    assert advisor.binlog_findings(rep) == []
    rep["variables"] = {"binlog_expire_logs_seconds": "0", "expire_logs_days": "0"}
    assert advisor.binlog_findings(rep) == []  # 0 means never purged
