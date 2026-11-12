"""Round 11: heartbeat-table replication lag, health_check output control."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.db import ConfigError, Settings

from .fakes import MYSQL84, FakeSession

APPLIER_EMPTY = [
    ("performance_schema.replication_connection_status", []),
    ("performance_schema.replication_applier_status_by_coordinator", []),
    ("performance_schema.replication_applier_status_by_worker", []),
]

# --- heartbeat table: settings ---------------------------------------------------------------


def test_heartbeat_settings_default_unset():
    s = Settings.from_env({})
    assert s.heartbeat_table is None
    assert s.heartbeat_warn_seconds == 30.0


def test_heartbeat_settings_configured():
    s = Settings.from_env(
        {"MYSQL_HEARTBEAT_TABLE": " percona.heartbeat ", "MYSQL_HEARTBEAT_WARN_SECONDS": "12.5"}
    )
    assert s.heartbeat_table == "percona.heartbeat"
    assert s.heartbeat_warn_seconds == 12.5


@pytest.mark.parametrize(
    "bad",
    [
        "heartbeat",
        "a.b.c",
        "a.`b`",
        "a.b; DROP TABLE x",
        "a. b",
        ".b",
        "a.",
        "a" * 65 + ".b",
        "a-b.c",
    ],
)
def test_heartbeat_table_invalid_is_config_error(bad):
    with pytest.raises(ConfigError, match="MYSQL_HEARTBEAT_TABLE"):
        Settings.from_env({"MYSQL_HEARTBEAT_TABLE": bad})


@pytest.mark.parametrize("bad", ["x", "0", "-3"])
def test_heartbeat_warn_invalid_is_config_error(bad):
    with pytest.raises(ConfigError, match="MYSQL_HEARTBEAT_WARN_SECONDS"):
        Settings.from_env({"MYSQL_HEARTBEAT_WARN_SECONDS": bad})


# --- heartbeat table: collector ----------------------------------------------------------------


def _replication_session(heartbeat_answer=None, table="percona.heartbeat", lag_row=None):
    responses = [
        (
            "SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS",
            [lag_row] if lag_row else [],
        ),
        ("SHOW BINARY LOGS|SHOW BINLOG", []),
        ("SHOW BINARY LOG STATUS|SHOW MASTER STATUS", [{"File": "b.1", "Position": 4}]),
        ("SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
        *APPLIER_EMPTY,
        ("SHOW GLOBAL VARIABLES", [{"Variable_name": "server_id", "Value": "2"}]),
    ]
    if heartbeat_answer is not None:
        responses.insert(0, ("heartbeat_lag_seconds", heartbeat_answer))
    s = FakeSession(MYSQL84, responses)
    s.heartbeat_table = table
    return s


def test_heartbeat_unset_issues_no_heartbeat_query():
    s = _replication_session()
    s.heartbeat_table = None
    res = tools.replication_status(s)
    assert "heartbeat" not in res
    assert not s.sql_seen("heartbeat_lag_seconds")


def test_heartbeat_configured_reads_max_ts_per_server_id_in_one_select():
    s = _replication_session(
        [
            {"server_id": 1, "heartbeat_lag_seconds": "0.512300"},
            {"server_id": 3, "heartbeat_lag_seconds": "95.250000"},
        ]
    )
    res = tools.replication_status(s)
    hb = res["heartbeat"]
    assert hb["table"] == "percona.heartbeat"
    assert hb["rows"] == [
        {"server_id": 1, "lag_seconds": 0.512},
        {"server_id": 3, "lag_seconds": 95.25},
    ]
    assert "UTC" in hb["note"]
    (sql,) = s.sql_seen("heartbeat_lag_seconds")
    assert "FROM `percona`.`heartbeat`" in sql
    assert "MAX(ts)" in sql and "UTC_TIMESTAMP(6)" in sql and "GROUP BY server_id" in sql
    assert "heartbeat" not in res.get("errors", {})


def test_heartbeat_empty_table_says_so():
    res = tools.replication_status(_replication_session([]))
    assert res["heartbeat"]["rows"] == []
    assert "no rows" in res["heartbeat"]["note"]


def test_heartbeat_missing_table_is_fail_soft_and_reaches_skipped_checks():
    err = pymysql.err.ProgrammingError(1146, "Table 'percona.heartbeat' doesn't exist")
    res = tools.replication_status(_replication_session(err))
    assert "heartbeat" not in res
    assert "doesn't exist" in res["errors"]["heartbeat"]
    report = advisor.evaluate_health({"replication": res})
    skipped = {c["check"]: c["reason"] for c in report["skipped_checks"]}
    assert "doesn't exist" in skipped["replication.heartbeat"]


def test_heartbeat_unreadable_table_is_fail_soft():
    err = pymysql.err.OperationalError(1142, "SELECT command denied to user")
    res = tools.replication_status(_replication_session(err))
    assert "denied" in res["errors"]["heartbeat"] or res["heartbeat"].get("available") is False


def test_heartbeat_name_is_revalidated_before_interpolation():
    s = _replication_session([], table="a.b`; DROP TABLE x; --")
    res = tools.replication_status(s)
    assert "MYSQL_HEARTBEAT_TABLE" in res["errors"]["heartbeat"]
    assert not s.sql_seen("heartbeat_lag_seconds")


# --- heartbeat table: advisor ------------------------------------------------------------------


def _rep(rows, behind=None):
    channels = []
    if behind is not None:
        channels = [{"channel": "", "health": "running", "lag_seconds": behind}]
    return {
        "replica": {"is_replica": bool(channels), "channels": channels},
        "heartbeat": {
            "table": "percona.heartbeat",
            "rows": [{"server_id": i, "lag_seconds": v} for i, v in rows],
        },
    }


def _by_id(findings, fid):
    return [f for f in findings if f["id"] == fid]


def test_heartbeat_below_threshold_is_quiet():
    assert advisor.heartbeat_findings(_rep([(1, 29.9)]), 30) == []


def test_heartbeat_warning_then_critical_at_ten_times():
    warn = _by_id(advisor.heartbeat_findings(_rep([(1, 31)]), 30), "heartbeat_lag")
    assert [f["severity"] for f in warn] == ["warning"]
    at_limit = advisor.heartbeat_findings(_rep([(1, 300)]), 30)
    assert _by_id(at_limit, "heartbeat_lag")[0]["severity"] == "warning"
    crit = advisor.heartbeat_findings(_rep([(1, 300.5)]), 30)
    assert _by_id(crit, "heartbeat_lag")[0]["severity"] == "critical"


def test_heartbeat_threshold_is_configurable():
    assert _by_id(advisor.heartbeat_findings(_rep([(1, 6)]), 5), "heartbeat_lag")
    assert not advisor.heartbeat_findings(_rep([(1, 6)]), 10)


def test_heartbeat_disagreement_with_seconds_behind_source():
    f = advisor.heartbeat_findings(_rep([(1, 5)], behind=0), 30)
    assert f == []
    f = advisor.heartbeat_findings(_rep([(1, 20)], behind=0), 30)
    assert f == []  # 20 s apart is within 60
    f = advisor.heartbeat_findings(_rep([(1, 20.0)], behind=100), 30)
    assert [x["id"] for x in f] == ["heartbeat_lag_mismatch"]
    f = advisor.heartbeat_findings(_rep([(1, 80)], behind=0), 30)
    assert {x["id"] for x in f} == {"heartbeat_lag", "heartbeat_lag_mismatch"}


def test_health_report_uses_session_threshold():
    rep = _rep([(1, 40)])
    quiet = advisor.evaluate_health({"replication": rep, "heartbeat_warn_seconds": 60})
    assert not _by_id(quiet["findings"], "heartbeat_lag")
    loud = advisor.evaluate_health({"replication": rep})
    assert _by_id(loud["findings"], "heartbeat_lag")


# --- health_check: min_severity and sections ---------------------------------------------------

STATUS_ROWS = [
    {"Variable_name": "Uptime", "Value": "100"},
    {"Variable_name": "Max_used_connections", "Value": "490"},
    {"Variable_name": "Threads_connected", "Value": "5"},
]
VARIABLE_ROWS = [
    {"Variable_name": "log_bin", "Value": "OFF"},
    {"Variable_name": "max_connections", "Value": "500"},
    {"Variable_name": "innodb_buffer_pool_size", "Value": "134217728"},
    {"Variable_name": "innodb_flush_log_at_trx_commit", "Value": "0"},
]


def _health_session():
    return FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS", STATUS_ROWS),
            ("SHOW GLOBAL VARIABLES", VARIABLE_ROWS),
            (".", pymysql.err.OperationalError(1227, "denied")),
        ],
    )


def _skipped(report):
    return {c["check"]: c["reason"] for c in report["skipped_checks"]}


def test_health_default_behaviour_unchanged():
    report = tools.health_check(_health_session())
    assert report["min_severity"] == "info"
    assert not any(r == "not requested" for r in _skipped(report).values())
    assert {"status", "variables", "replication", "clients"} <= set(report["timings"])
    assert sum(report["counts_by_severity"].values()) == len(report["findings"])
    assert report["findings"]


def test_health_sections_run_only_requested_collectors():
    s = _health_session()
    report = tools.health_check(s, sections=["status"])
    assert set(report["timings"]) == {"status"}
    assert len(s.queries) == 1 and "SHOW GLOBAL STATUS" in s.queries[0][0].upper()
    skipped = _skipped(report)
    for name in tools.HEALTH_SECTIONS:
        if name != "status":
            assert skipped[name] == "not requested"
    assert "status" not in skipped


def test_health_sections_two_sections_run_their_sql_only():
    s = _health_session()
    report = tools.health_check(s, sections=["status", "variables"])
    assert set(report["timings"]) == {"status", "variables"}
    assert not s.sql_seen("SLAVE|REPLICA|BINARY LOG|innodb_trx|processlist")
    assert report["findings"], "config findings still come from the sections that ran"


def test_health_sections_empty_list_runs_nothing():
    s = _health_session()
    report = tools.health_check(s, sections=[])
    assert s.queries == []
    assert report["overall"] == "ok" and report["findings"] == []
    assert len(report["skipped_checks"]) >= len(tools.HEALTH_SECTIONS)


def test_health_min_severity_filters_findings_but_keeps_counts():
    full = tools.health_check(_health_session())
    sevs = {f["severity"] for f in full["findings"]}
    assert len(sevs) >= 2, f"fixture must produce mixed severities, got {sevs}"
    top = "critical" if "critical" in sevs else "warning"
    cut = tools.health_check(_health_session(), min_severity=top)
    assert cut["findings"] and all(f["severity"] == top for f in cut["findings"])
    assert cut["counts_by_severity"] == full["counts_by_severity"]
    assert cut["overall"] == full["overall"]
    assert cut["min_severity"] == top
    assert len(cut["findings"]) < len(full["findings"])


def test_health_min_severity_warning_drops_info_only():
    full = tools.health_check(_health_session())
    cut = tools.health_check(_health_session(), min_severity="warning")
    assert {f["severity"] for f in cut["findings"]} <= {"warning", "critical"}
    assert len(cut["findings"]) == sum(f["severity"] != "info" for f in full["findings"])
    assert cut["counts_by_severity"]["info"] == full["counts_by_severity"]["info"]


def test_health_unknown_section_or_severity_raise_valueerror_with_valid_names():
    with pytest.raises(ValueError, match=r"unknown section.*'nope'.*Valid sections:.*clients"):
        tools.health_check(_health_session(), sections=["status", "nope"])
    with pytest.raises(ValueError, match=r"unknown min_severity.*Valid values:.*critical"):
        tools.health_check(_health_session(), min_severity="fatal")


def test_health_unknown_section_becomes_toolerror_via_server(monkeypatch):
    from fastmcp.exceptions import ToolError

    from mcp_mysql_ops import server

    monkeypatch.setattr(server, "open_session", lambda _s: _CtxSession(_health_session()))
    server.set_settings(Settings.from_env({}))
    try:
        with pytest.raises(ToolError, match="Valid sections:.*status"):
            server.health_check(sections=["bogus"])
    finally:
        server.set_settings(None)


class _CtxSession:
    def __init__(self, s):
        self.s = s

    def __enter__(self):
        return self.s

    def __exit__(self, *exc):
        return False


def test_health_sections_cover_every_timing_key():
    report = tools.health_check(_health_session())
    assert set(report["timings"]) <= set(tools.HEALTH_SECTIONS)
    skipped = set(_skipped(report))
    assert set(tools.HEALTH_SECTIONS) <= set(report["timings"]) | skipped
