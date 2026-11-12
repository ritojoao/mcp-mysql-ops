"""Round 13: fleet_overview and config_drift with one FakeSession per target."""

from __future__ import annotations

import json
import threading
from contextlib import contextmanager

import pymysql
import pytest

from mcp_mysql_ops import advisor, server
from mcp_mysql_ops.collectors import fleet
from mcp_mysql_ops.db import Settings
from tests.fakes import MYSQL84, FakeSession

SECRET = "s3cr3t-pw-xyz"
DOWN = "Cannot connect to MySQL server"


def _vars(**kw):
    return [{"Variable_name": k, "Value": str(v)} for k, v in kw.items()]


def _status(max_used):
    return [
        {"Variable_name": "Uptime", "Value": "1000"},
        {"Variable_name": "Max_used_connections", "Value": str(max_used)},
    ]


def _health_session(max_used):
    return FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL STATUS", _status(max_used)),
            ("SHOW GLOBAL VARIABLES", _vars(max_connections=100)),
        ],
    )


def _settings():
    return Settings(
        host="h-ok",
        user="svc_user",
        password=SECRET,
        targets={
            "b-crit": Settings(host="h-crit", user="svc_user", password=SECRET),
            "a-down": Settings(host="h-down", user="svc_user", password=SECRET),
        },
    )


def _opener(sessions):
    @contextmanager
    def opener(st):
        item = sessions[st.host]
        if isinstance(item, BaseException):
            raise item
        yield item

    return opener


def _fleet(**kw):
    sessions = {
        "h-ok": _health_session(10),
        "h-crit": _health_session(99),
        "h-down": pymysql.err.OperationalError(2003, DOWN),
    }
    return fleet.fleet_overview(
        _settings(),
        ["status", "variables"],
        opener=_opener(sessions),
        mapper=server.map_error,
        budget_seconds=20,
        **kw,
    )


def test_fleet_orders_worst_first_and_totals():
    out = _fleet()
    assert [t["name"] for t in out["targets"]] == ["a-down", "b-crit", "default"]
    assert [t.get("overall") for t in out["targets"]] == [None, "critical", "ok"]
    assert out["totals"] == {
        "targets": 3,
        "ok": 1,
        "warning": 0,
        "critical": 1,
        "unreachable": 1,
    }
    assert out["overall"] == "unreachable"


def test_fleet_unreachable_entry_has_hint_and_no_failure():
    down = _fleet()["targets"][0]
    assert down["status"] == "unreachable"
    assert "2003" in down["hint"] and "h-down:3306" in down["hint"]
    assert "overall" not in down


def test_fleet_target_entry_fields():
    crit = _fleet()["targets"][1]
    assert crit["endpoint"] == "h-crit:3306"
    assert crit["version"] == MYSQL84.version_str
    assert crit["counts_by_severity"]["critical"] == 1
    assert crit["findings"][0]["id"] == "status_connections_peak"
    assert crit["elapsed_ms"] >= 0 and crit["status"] == "ok"


def test_fleet_min_severity_and_top_n():
    out = _fleet(min_severity="critical", max_findings_per_target=1)
    ok = out["targets"][2]
    assert ok["findings"] == []
    assert len(out["targets"][1]["findings"]) == 1


def test_fleet_output_has_no_secret_or_user():
    text = json.dumps(_fleet())
    assert SECRET not in text and "svc_user" not in text


def test_fleet_rejects_bad_arguments():
    with pytest.raises(ValueError, match="min_severity"):
        fleet.fleet_overview(_settings(), min_severity="fatal", opener=_opener({}))
    with pytest.raises(ValueError, match="unknown section"):
        fleet.fleet_overview(_settings(), sections=["nope"], opener=_opener({}))


def test_fleet_time_budget_marks_unfinished_targets():
    gate = threading.Event()

    @contextmanager
    def slow(st):
        gate.wait(5)
        yield _health_session(1)

    clock_values = iter([0.0] + [1000.0] * 50)
    try:
        out = fleet.fleet_overview(
            Settings(host="h"),
            ["status"],
            opener=slow,
            mapper=server.map_error,
            budget_seconds=1,
            clock=lambda: next(clock_values),
        )
    finally:
        gate.set()
    assert out["targets"][0]["status"] == "unreachable"
    assert out["targets"][0]["hint"] == fleet.BUDGET_REASON


def test_fleet_runs_with_bounded_concurrency():
    live = 0
    peak = 0
    lock = threading.Lock()
    release = threading.Event()

    @contextmanager
    def opener(st):
        nonlocal live, peak
        with lock:
            live += 1
            peak = max(peak, live)
            if live >= fleet.MAX_WORKERS:
                release.set()
        release.wait(0.3)
        try:
            yield _health_session(1)
        finally:
            with lock:
                live -= 1

    st = Settings(host="h0", targets={f"t{i}": Settings(host=f"h{i}") for i in range(1, 9)})
    out = fleet.fleet_overview(st, ["status"], opener=opener, budget_seconds=20)
    assert out["totals"]["ok"] == 9
    assert 2 <= peak <= fleet.MAX_WORKERS


# --- config_drift ---------------------------------------------------------------------------

SRC_VARS = dict(
    server_id=1,
    server_uuid="aaa",
    port=3306,
    datadir="/var/lib/mysql/",
    log_error="/var/lib/mysql/err.log",
    general_log_file="/var/lib/mysql/g.log",
    gtid_executed="aaa:1-10",
    binlog_format="ROW",
    sync_binlog=1,
    sql_mode="STRICT_TRANS_TABLES",
    max_allowed_packet=67108864,
    read_only="OFF",
    super_read_only="OFF",
    log_bin="ON",
    max_connections=500,
    long_query_time="10.000000",
    same="x",
)
REP_VARS = dict(
    SRC_VARS,
    server_id=2,
    server_uuid="bbb",
    gtid_executed="aaa:1-9",
    binlog_format="MIXED",
    sync_binlog="1",  # numerically equal: no drift
    sql_mode="STRICT_TRANS_TABLES,NO_ZERO_DATE",
    max_allowed_packet=16777216,
    read_only="ON",
    super_read_only="ON",
    max_connections=200,
    long_query_time="2.000000",
)


def _drift_session(values, replica_rows):
    return FakeSession(
        MYSQL84,
        [
            ("SHOW GLOBAL VARIABLES LIKE", _vars(**values)),
            ("SHOW (REPLICAS|SLAVE HOSTS)", []),
            ("STATUS", replica_rows),
        ],
    )


def _drift(sessions, **kw):
    st = Settings(
        host="h-src", targets={"replica": Settings(host="h-rep"), "gone": Settings(host="h-gone")}
    )
    return fleet.config_drift(
        st, opener=_opener(sessions), mapper=server.map_error, budget_seconds=20, **kw
    )


def _sessions():
    return {
        "h-src": _drift_session(SRC_VARS, []),
        "h-rep": _drift_session(REP_VARS, [{"Source_Host": "h-src"}]),
        "h-gone": pymysql.err.OperationalError(2003, DOWN),
    }


def test_drift_reports_only_differences_and_ignores_identity():
    out = _drift(_sessions())
    diff = {d["variable"]: d for d in out["differences"]}
    assert set(diff) == {
        "binlog_format",
        "sql_mode",
        "max_allowed_packet",
        "read_only",
        "super_read_only",
        "max_connections",
        "long_query_time",
    }
    for ignored in ("server_id", "server_uuid", "gtid_executed", "log_error", "general_log_file"):
        assert ignored not in diff
    assert diff["binlog_format"]["values"] == {"default": "ROW", "replica": "MIXED"}
    assert "sync_binlog" not in diff and "same" not in diff


def test_drift_read_only_on_replica_is_expected():
    out = _drift(_sessions())
    kinds = {d["variable"]: d["kind"] for d in out["differences"]}
    assert kinds["read_only"] == kinds["super_read_only"] == "expected"
    assert kinds["binlog_format"] == "drift"
    assert out["expected_count"] == 2 and out["drift_count"] == 5


def test_drift_read_only_on_non_replica_is_drift():
    sessions = _sessions()
    sessions["h-rep"] = _drift_session(REP_VARS, [])  # read_only ON but not a replica
    kinds = {d["variable"]: d["kind"] for d in _drift(sessions)["differences"]}
    assert kinds["read_only"] == "drift"


def test_drift_findings_severity():
    out = _drift(_sessions())
    by_id = {f["id"]: f["severity"] for f in out["findings"]}
    assert by_id["config_drift_binlog_format"] == "warning"
    assert by_id["config_drift_sql_mode"] == "warning"
    assert by_id["config_drift_max_allowed_packet_replica"] == "warning"
    assert by_id["config_drift_other"] == "info"
    assert "config_drift_read_only" not in by_id
    other = next(f for f in out["findings"] if f["id"] == "config_drift_other")
    assert "max_connections" in other["detail"] and "long_query_time" in other["detail"]


def test_drift_packet_larger_on_replica_is_info():
    values = dict(REP_VARS, max_allowed_packet=134217728)
    sessions = _sessions()
    sessions["h-rep"] = _drift_session(values, [{"Source_Host": "h-src"}])
    ids = {f["id"] for f in _drift(sessions)["findings"]}
    assert "config_drift_max_allowed_packet_replica" not in ids
    assert "config_drift_other" in ids


def test_drift_unreachable_target_is_skipped_check():
    out = _drift(_sessions())
    assert out["compared_targets"] == ["default", "replica"]
    gone = next(t for t in out["targets"] if t["name"] == "gone")
    assert gone["status"] == "unreachable" and "2003" in gone["hint"]
    assert any(
        s["check"] == "config_drift.gone" and "unreachable" in s["reason"]
        for s in out["skipped_checks"]
    )


def test_drift_targets_argument_and_errors():
    out = _drift(_sessions(), targets=["default", "replica"], pattern="max%")
    assert [t["name"] for t in out["targets"]] == ["default", "replica"]
    with pytest.raises(ValueError, match="Valid targets"):
        _drift(_sessions(), targets=["default", "nope"])
    with pytest.raises(ValueError, match="at least two"):
        _drift(_sessions(), targets=["default"])


def test_drift_single_reachable_target_compares_nothing():
    sessions = _sessions()
    sessions["h-rep"] = pymysql.err.OperationalError(2003, DOWN)
    out = _drift(sessions)
    assert out["differences"] == [] and out["compared_targets"] == ["default"]
    assert any("fewer than two" in s["reason"] for s in out["skipped_checks"])


def test_drift_redacts_secret_looking_variables_and_uses_bind_only():
    src = dict(SRC_VARS, wsrep_sst_auth="u:" + SECRET)
    rep = dict(REP_VARS, wsrep_sst_auth="u:other")
    sessions = _sessions()
    sessions["h-src"] = _drift_session(src, [])
    sessions["h-rep"] = _drift_session(rep, [{"Source_Host": "x"}])
    out = _drift(sessions, pattern="x%")
    text = json.dumps(out)
    assert SECRET not in text and "u:other" not in text
    assert sessions["h-src"].queries[0] == ("SHOW GLOBAL VARIABLES LIKE %s", ["x%"])


def test_compare_variables_skips_datadir_paths_and_timestamps():
    values = {
        "a": {"datadir": "/d1/", "x_path": "/d1/x", "started": "2026-01-01 10:00:00", "k": "1"},
        "b": {"datadir": "/d2/", "x_path": "/d2/x", "started": "2026-02-02 11:00:00", "k": "1"},
    }
    res = advisor.compare_variables(values, {})
    assert res["differences"] == [] and res["ignored_count"] >= 2
