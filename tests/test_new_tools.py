"""error_log, memory_usage, query_review: fake-session and pure-rule tests."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.compat import parse_version

from .fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3
DENIED_TABLE = pymysql.err.OperationalError(1142, "SELECT command denied")
PS_ON = ("@@performance_schema", [{"v": 1}])
PS_OFF = ("@@performance_schema", [{"v": 0}])


def var_rows(**kw):
    return [{"Variable_name": k, "Value": str(v)} for k, v in kw.items()]


# --- compat ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("8.4.3", True),
        ("8.0.22", True),
        ("8.0.21", False),
        ("5.7.44", False),
        ("11.8.2-MariaDB", False),
    ],
)
def test_has_error_log_table(raw, expected):
    assert parse_version(raw).has_error_log_table is expected


# --- error_log ---------------------------------------------------------------------------

LOG_ROWS = [
    {
        "logged": "2026-11-12T10:00:00",
        "prio": "Error",
        "error_code": "MY-010001",
        "subsystem": "Server",
        "message": "a",
    },
    {
        "logged": "2026-11-12T09:59:00",
        "prio": "Warning",
        "error_code": "MY-010002",
        "subsystem": "InnoDB",
        "message": "b",
    },
    {
        "logged": "2026-11-12T09:58:00",
        "prio": "Error",
        "error_code": "MY-010001",
        "subsystem": "Server",
        "message": "c",
    },
]


def test_error_log_mysql84_query_is_parameterised_and_counts():
    s = FakeSession(MYSQL84, [("performance_schema.error_log", LOG_ROWS)])
    res = tools.error_log(
        s, since_minutes=999999, min_priority="warning", subsystem="Server", limit=9999
    )
    sql, args = s.queries[0]
    assert "FROM performance_schema.error_log" in sql and "ORDER BY LOGGED DESC" in sql
    assert "PRIO IN (%s,%s,%s)" in sql and "SUBSYSTEM = %s" in sql
    assert "Server" not in sql  # values are bound
    assert args == [10080, "System", "Error", "Warning", "Server", 500]
    assert res["available"] is True and res["count"] == 3
    assert res["counts_by_prio"] == {"Error": 2, "Warning": 1}
    assert res["top_error_codes"][0] == {"error_code": "MY-010001", "count": 2}
    assert len(res["entries"]) == 3


def test_error_log_clamps_low_and_all_priorities():
    s = FakeSession(MYSQL84, [("error_log", [])])
    tools.error_log(s, since_minutes=0, min_priority="Note", limit=0)
    assert s.queries[0][1] == [1, "System", "Error", "Warning", "Note", 1]


def test_error_log_rejects_bad_priority_before_sql():
    s = FakeSession(MYSQL84, [])
    with pytest.raises(ValueError, match="min_priority"):
        tools.error_log(s, min_priority="Debug' OR 1=1")
    assert s.queries == []


@pytest.mark.parametrize("info", [MARIADB118, MYSQL57])
def test_error_log_unavailable_without_sql_error_log(info):
    s = FakeSession(info, [])
    res = tools.error_log(s)
    assert res["available"] is False and "error log" in res["reason"]
    assert s.queries == []


def test_error_log_missing_privilege_is_unavailable():
    s = FakeSession(MYSQL84, [("error_log", DENIED_TABLE)])
    assert tools.error_log(s)["available"] is False


ERROR_ENTRY = {"prio": "Error", "error_code": "MY-010001"}


def health_inputs(error_log):
    return {"error_log": error_log, "skipped_checks": []}


def test_health_warns_on_recent_errors_and_names_codes():
    report = advisor.evaluate_health(
        health_inputs({"available": True, "entries": [ERROR_ENTRY, ERROR_ENTRY]})
    )
    (f,) = report["findings"]
    assert f["id"] == "error_log_errors" and f["severity"] == "warning"
    assert "MY-010001 x2" in f["detail"]


def test_health_critical_for_corruption_code():
    entries = [ERROR_ENTRY, {"prio": "Error", "error_code": "MY-012574"}]
    report = advisor.evaluate_health(health_inputs({"available": True, "entries": entries}))
    assert report["overall"] == "critical"
    crit = [f for f in report["findings"] if f["severity"] == "critical"]
    assert "MY-012574" in crit[0]["detail"]


def test_health_ignores_warning_priority_entries():
    entries = [{"prio": "Warning", "error_code": "MY-1"}]
    report = advisor.evaluate_health(health_inputs({"available": True, "entries": entries}))
    assert report["findings"] == []


def test_health_lists_error_log_in_skipped_when_unavailable():
    report = advisor.evaluate_health(health_inputs({"available": False, "reason": "nope"}))
    assert {"check": "error_log", "reason": "nope"} in report["skipped_checks"]


def test_health_check_end_to_end_error_log_finding():
    s = FakeSession(
        MYSQL84,
        [
            ("performance_schema.error_log", [{**LOG_ROWS[0]}]),
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("SHOW GLOBAL VARIABLES", []),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )
    report = tools.health_check(s)
    assert any(f["id"] == "error_log_errors" for f in report["findings"])


def test_health_check_on_mariadb_skips_error_log():
    s = FakeSession(
        MARIADB118,
        [
            ("SHOW GLOBAL STATUS", [{"Variable_name": "Uptime", "Value": "100"}]),
            ("SHOW GLOBAL VARIABLES", []),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )
    report = tools.health_check(s)
    assert any(c["check"] == "error_log" for c in report["skipped_checks"])


# --- memory_usage ------------------------------------------------------------------------

MEM_VARS = var_rows(
    innodb_buffer_pool_size=GIB,
    key_buffer_size=16 * 1024**2,
    innodb_log_buffer_size=16 * 1024**2,
    max_connections=100,
    sort_buffer_size=262144,
    join_buffer_size=262144,
    read_buffer_size=131072,
    read_rnd_buffer_size=262144,
    thread_stack=1048576,
    binlog_cache_size=32768,
    tmp_table_size=16 * 1024**2,
)


def test_memory_estimate_maths():
    est = advisor.memory_estimate({r["Variable_name"]: r["Value"] for r in MEM_VARS})
    per_conn = 262144 + 262144 + 131072 + 262144 + 1048576 + 32768
    assert est["per_connection_bytes"] == per_conn
    assert est["per_connection_total_bytes"] == 100 * per_conn
    expected = GIB + 2 * 16 * 1024**2 + 100 * per_conn + 16 * 1024**2
    assert est["total_upper_bound_bytes"] == expected
    assert "max_connections *" in est["formula"] and "upper bound" in est["kind"]
    assert est["missing_variables"] == []


def test_memory_estimate_none_without_variables():
    assert advisor.memory_estimate({}) is None
    partial = advisor.memory_estimate({"innodb_buffer_pool_size": "1000"})
    assert partial["total_upper_bound_bytes"] == 1000
    assert "max_connections" in partial["missing_variables"]


def test_memory_usage_mysql_sections_and_estimate():
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("SHOW GLOBAL VARIABLES", MEM_VARS),
            (
                "SUM\\(CURRENT_NUMBER_OF_BYTES_USED\\), 0\\) AS current_bytes",
                [{"current_bytes": 2048}],
            ),
            (
                "memory_summary_global_by_event_name\\s+WHERE",
                [
                    {
                        "event_name": "memory/innodb/buf_buf_pool",
                        "current_bytes": 1048576,
                        "high_water_bytes": 2097152,
                    }
                ],
            ),
            (
                "memory_summary_by_thread_by_event_name",
                [
                    {
                        "processlist_id": 7,
                        "user": "app",
                        "host": "h",
                        "thread_name": "thread/sql/one_connection",
                        "current_bytes": 4096,
                    }
                ],
            ),
            ("memory_summary_by_user_by_event_name", [{"user": "app", "current_bytes": 4096}]),
        ],
    )
    res = tools.memory_usage(s, limit=5)
    assert res["available"] is True
    assert res["total"]["current_bytes"] == 2048 and res["total"]["fmt_current_bytes"] == "2.0 KiB"
    ev = res["top_events"]["rows"][0]
    assert ev["fmt_high_water_bytes"] == "2.0 MiB" and ev["fmt_current_bytes"] == "1.0 MiB"
    assert res["by_thread"]["rows"][0]["processlist_id"] == 7
    assert res["by_user"]["rows"][0]["user"] == "app"
    assert res["estimate"]["total_upper_bound_bytes"] > GIB
    assert res["estimate"]["fmt_total_upper_bound"]


def test_memory_usage_sections_degrade_independently():
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            ("SHOW GLOBAL VARIABLES", MEM_VARS),
            ("memory_summary_by_thread_by_event_name", DENIED_TABLE),
            ("memory_summary_by_user_by_event_name", pymysql.err.ProgrammingError(1146, "no")),
            ("memory_summary_global_by_event_name", [{"current_bytes": 1}]),
        ],
    )
    res = tools.memory_usage(s)
    assert res["available"] is True
    assert res["by_thread"]["available"] is False and res["by_user"]["available"] is False
    assert res["total"]["available"] is True and res["top_events"]["available"] is True


def test_memory_usage_performance_schema_off_keeps_estimate():
    s = FakeSession(MARIADB118, [PS_OFF, ("SHOW GLOBAL VARIABLES", MEM_VARS)])
    res = tools.memory_usage(s)
    assert res["available"] is False and "performance_schema is OFF" in res["reason"]
    assert res["estimate"]["total_upper_bound_bytes"] > 0
    assert not s.sql_seen("memory_summary")


def test_memory_usage_old_mariadb_unavailable():
    old = parse_version("10.4.34-MariaDB")
    s = FakeSession(old, [("SHOW GLOBAL VARIABLES", MEM_VARS)])
    res = tools.memory_usage(s)
    assert res["available"] is False and "10.5" in res["reason"]
    assert not s.sql_seen("memory_summary")


def config_vars(**kw):
    base = {
        "innodb_buffer_pool_size": str(GIB),
        "max_connections": "100",
        "sort_buffer_size": "262144",
        "join_buffer_size": "262144",
        "read_buffer_size": "131072",
        "read_rnd_buffer_size": "262144",
        "thread_stack": "1048576",
        "binlog_cache_size": "32768",
    }
    base.update({k: str(v) for k, v in kw.items()})
    return base


def memory_rule_fires(variables):
    findings = advisor.review_config(variables, {}, MYSQL84, None)
    return [f for f in findings if f["id"] == "per_connection_memory_high"]


def test_per_connection_rule_quiet_below_twice_pool():
    # 100 x ~2 MiB = ~200 MiB vs 1 GiB pool
    assert memory_rule_fires(config_vars()) == []


def test_per_connection_rule_fires_above_twice_pool():
    (f,) = memory_rule_fires(config_vars(max_connections=2000))
    assert f["severity"] == "info" and "upper bound" in f["detail"]
    assert "OOM" not in f["detail"] and "out of memory" not in f["detail"].lower()


def test_per_connection_rule_edge_is_strictly_greater():
    per_conn = 262144 * 2 + 131072 + 262144 + 1048576 + 32768
    # pool exactly half of the per-connection total: not above 2x
    v = config_vars(max_connections=10, innodb_buffer_pool_size=10 * per_conn // 2)
    assert memory_rule_fires(v) == []
    v = config_vars(max_connections=10, innodb_buffer_pool_size=10 * per_conn // 2 - 1)
    assert len(memory_rule_fires(v)) == 1


def test_per_connection_rule_skipped_without_variables():
    _, checked = advisor.run_config_rules(
        {"innodb_buffer_pool_size": "1", "max_connections": "5"}, {}, MYSQL84, None
    )
    assert "per_connection_memory_high" not in checked


# --- query_review rules ------------------------------------------------------------------

D1 = "a" * 64


def row(**kw):
    base = {
        "db": "app",
        "digest": D1,
        "query": "SELECT * FROM t WHERE c = ?",
        "exec_count": 0,
        "total_latency_s": 1.0,
        "rows_examined": 0,
        "rows_sent": 0,
        "no_index_used": 0,
        "tmp_disk_tables": 0,
        "sort_merge_passes": 0,
        "errors": 0,
    }
    base.update(kw)
    return base


def rules(*rows, total_pad=True):
    """Rules fired. A big filler digest keeps 'dominant statement' out of the way."""
    data = list(rows)
    if total_pad:
        data.append(row(digest="f" * 64, db="other", total_latency_s=1000.0))
    return [f["rule"] for f in advisor.review_digests(data)]


@pytest.mark.parametrize(
    "kw, fires",
    [
        ({"exec_count": 100, "no_index_used": 51}, True),
        ({"exec_count": 100, "no_index_used": 50}, False),  # exactly 50% is not "more than"
        ({"exec_count": 99, "no_index_used": 99}, False),  # below exec threshold
    ],
)
def test_rule_no_index_edges(kw, fires):
    assert ("no_index_used" in rules(row(**kw))) is fires


@pytest.mark.parametrize(
    "kw, fires",
    [
        ({"exec_count": 50, "rows_examined": 1001, "rows_sent": 1}, True),
        ({"exec_count": 50, "rows_examined": 1000, "rows_sent": 1}, False),
        ({"exec_count": 49, "rows_examined": 5000, "rows_sent": 1}, False),
        ({"exec_count": 50, "rows_examined": 5000, "rows_sent": 0}, False),
    ],
)
def test_rule_rows_examined_per_sent_edges(kw, fires):
    assert ("rows_examined_per_sent" in rules(row(**kw))) is fires


@pytest.mark.parametrize(
    "kw, fires",
    [
        ({"exec_count": 100, "tmp_disk_tables": 51}, True),
        ({"exec_count": 100, "tmp_disk_tables": 50}, False),
    ],
)
def test_rule_tmp_disk_edges(kw, fires):
    assert ("tmp_disk_tables" in rules(row(**kw))) is fires


def test_rule_sort_merge_only_on_hot_digests_and_is_info():
    assert "sort_merge_passes" not in rules(row(exec_count=99, sort_merge_passes=5))
    out = advisor.review_digests([row(exec_count=100, sort_merge_passes=1, total_latency_s=1)])
    merge = [f for f in out if f["rule"] == "sort_merge_passes"]
    assert merge and merge[0]["severity"] == "info"


@pytest.mark.parametrize(
    "kw, fires",
    [
        ({"exec_count": 200, "errors": 3}, True),
        ({"exec_count": 200, "errors": 2}, False),  # exactly 1% is not above
    ],
)
def test_rule_errors_edges(kw, fires):
    assert ("errors" in rules(row(**kw))) is fires


def test_rule_dominant_statement_edges():
    big = row(digest="b" * 64, total_latency_s=41.0)
    rest = [row(digest=c * 64, total_latency_s=19.7) for c in "cde"]
    out = advisor.review_digests([big, *rest])
    dom = [f for f in out if f["rule"] == "dominant_statement"]
    assert [f["digest"] for f in dom] == ["b" * 64] and dom[0]["severity"] == "info"
    assert dom[0]["title"] == "Dominant statement"
    exactly = advisor.review_digests(
        [
            row(digest="b" * 64, total_latency_s=40.0),
            row(digest="c" * 64, total_latency_s=30.0),
            row(digest="d" * 64, total_latency_s=30.0),
        ]
    )
    assert not [f for f in exactly if f["rule"] == "dominant_statement"]


@pytest.mark.parametrize(
    "db", ["performance_schema", "mysql", "sys", "information_schema", "MYSQL"]
)
def test_system_schemas_are_excluded(db):
    heavy = row(db=db, exec_count=1000, no_index_used=1000, errors=1000, total_latency_s=99.0)
    assert advisor.review_digests([heavy]) == []


def test_finding_shape_and_text_truncation():
    long_text = "SELECT " + "x" * 1000
    (f, *_) = advisor.review_digests(
        [row(exec_count=100, no_index_used=100, query=long_text, total_latency_s=1.0)]
    )
    assert f["digest"] == D1 and f["db"] == "app" and f["severity"] == "warning"
    assert len(f["query"]) <= advisor.QUERY_REVIEW_TEXT_MAX + 3
    assert f["recommendation"].startswith(f"Run explain_digest('{D1}')")


def test_findings_ranked_by_severity_then_latency_and_limited():
    a = row(digest="1" * 64, exec_count=100, no_index_used=100, total_latency_s=1.0)
    b = row(digest="2" * 64, exec_count=100, no_index_used=100, total_latency_s=5.0)
    c = row(digest="3" * 64, exec_count=100, sort_merge_passes=1, total_latency_s=9.0)
    pad = row(digest="f" * 64, total_latency_s=1000.0)
    out = advisor.review_digests([a, b, c, pad])
    assert [f["digest"][0] for f in out] == ["2", "1", "f", "3"]  # pad is dominant (info, 1000s)
    assert len(advisor.review_digests([a, b, c, pad], limit=2)) == 2


def test_query_review_unavailable_when_performance_schema_off():
    s = FakeSession(MYSQL84, [PS_OFF])
    assert tools.query_review(s)["available"] is False
    assert len(s.queries) == 1


def test_query_review_tool_binds_system_schemas_and_schema_filter():
    s = FakeSession(
        MYSQL84,
        [
            PS_ON,
            (
                "events_statements_summary_by_digest",
                [row(exec_count=100, no_index_used=100)],
            ),
        ],
    )
    res = tools.query_review(s, schema="app", limit=5)
    sql, args = s.queries[-1]
    assert "SCHEMA_NAME NOT IN (%s,%s,%s,%s)" in sql and "SCHEMA_NAME = %s" in sql
    assert args[:4] == list(tools.SYSTEM_SCHEMAS) and args[4] == "app"
    assert res["available"] is True and res["findings"][0]["rule"] == "no_index_used"


# --- health_check integration of query_review --------------------------------------------


def qr_finding(rule="no_index_used"):
    f = advisor.review_digests(
        [row(exec_count=100, no_index_used=100, tmp_disk_tables=100, total_latency_s=1.0)]
    )
    return {"available": True, "findings": [x for x in f if x["rule"] == rule]}


def test_health_includes_query_findings_and_dedupes_status_ones():
    status = {
        "Created_tmp_tables": "1000",
        "Created_tmp_disk_tables": "900",
        "Select_full_join": "5",
        "Uptime": "100",
    }
    base = advisor.evaluate_health({"status": status, "variables": {}})
    assert {"status_tmp_disk_tables", "status_select_full_join"} <= {
        f["id"] for f in base["findings"]
    }
    both = {"available": True, "findings": qr_finding("no_index_used")["findings"]}
    both["findings"] += qr_finding("tmp_disk_tables")["findings"]
    report = advisor.evaluate_health({"status": status, "variables": {}, "query_review": both})
    ids = {f["id"] for f in report["findings"]}
    assert "status_tmp_disk_tables" not in ids and "status_select_full_join" not in ids
    assert any(i.startswith("query_no_index_used") for i in ids)
    assert any(f["recommendation"].startswith("Run explain_digest") for f in report["findings"])


def test_health_keeps_status_finding_when_no_matching_digest_rule():
    status = {"Created_tmp_tables": "1000", "Created_tmp_disk_tables": "900", "Uptime": "1"}
    report = advisor.evaluate_health(
        {"status": status, "variables": {}, "query_review": qr_finding("no_index_used")}
    )
    kept = [f for f in report["findings"] if f["id"] == "status_tmp_disk_tables"]
    assert kept and "query_review" in kept[0]["recommendation"]


def test_health_takes_only_top_five_query_findings():
    rows = [
        row(digest=f"{i:x}" * 64, exec_count=100, no_index_used=100, total_latency_s=float(i))
        for i in range(1, 9)
    ]
    qr = {"available": True, "findings": advisor.review_digests(rows, 20)}
    report = advisor.evaluate_health({"query_review": qr})
    assert len([f for f in report["findings"] if f["id"].startswith("query_")]) == 5


def test_health_lists_query_review_in_skipped_when_unavailable():
    report = advisor.evaluate_health(
        {"query_review": {"available": False, "reason": "performance_schema is OFF"}}
    )
    assert any(c["check"] == "query_review" for c in report["skipped_checks"])
