"""Regression tests for failover_readiness and the fleet tools (no server)."""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any

import pymysql
import pytest
from fastmcp.exceptions import ToolError

from mcp_mysql_ops import changes, findings_config, tools
from mcp_mysql_ops.collectors import failover, fleet
from mcp_mysql_ops.collectors.failover import assess_replica, source_state
from mcp_mysql_ops.db import Settings
from mcp_mysql_ops.rules._core import make_finding
from mcp_mysql_ops.server import core, fleet as server_fleet
from tests.fakes import MYSQL84, FakeSession

UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
DUMP_SQL = r"SELECT HOST FROM information_schema\.PROCESSLIST WHERE COMMAND IN"


class _Fake(FakeSession):
    res: dict[str, Any]


def _session(res, responses=()):
    s = _Fake(MYSQL84, list(responses))
    s.res = res
    return s


@pytest.fixture
def _mocked_status(monkeypatch):
    monkeypatch.setattr(failover, "replication_status", lambda s, include_raw=False: s.res)
    monkeypatch.setattr(failover, "_processlist_table", lambda s: "information_schema.PROCESSLIST")


def _channel(**raw: Any) -> dict[str, Any]:
    base = {"Replica_IO_Running": "Yes", "Replica_SQL_Running": "Yes"}
    return {"summary": {"lag_seconds": 0}, "raw": base | raw}


def _position_replica(*channels) -> dict[str, Any]:
    return {
        "flavor": "mysql",
        "variables": {"server_id": "2", "gtid_mode": "OFF"},
        "replica": {"channels": list(channels)},
    }


@pytest.mark.parametrize(
    ("other_id", "own_id", "files_behind"), [("99", "1", 0), ("99", "7", None)]
)
def test_position_gap_ignores_channels_of_other_sources(other_id, own_id, files_behind):
    src = source_state(
        {
            "variables": {"server_id": "1"},
            "binlog": {"status": {"File": "bin.000007", "Position": 5000}},
        }
    )
    own = _channel(
        Source_Server_Id=int(own_id),
        Relay_Source_Log_File="bin.000007",
        Exec_Source_Log_Pos=5000,
    )
    other = _channel(
        Source_Server_Id=int(other_id),
        Relay_Source_Log_File="other.000002",
        Exec_Source_Log_Pos=10,
    )
    out = assess_replica("r", _position_replica(own, other), src)
    assert out["gap"].get("files_behind") == files_behind
    assert "failover_replica_gtid_gap" not in {w.get("code") for w in out["warnings"]}


# Aurora is not testable here: mocked rows only.
@pytest.mark.parametrize(("read_only", "role"), [("ON", "aurora_reader"), ("OFF", "aurora_writer")])
def test_aurora_is_not_reported_as_standalone(_mocked_status, read_only, role):
    rows = [
        {"Variable_name": "aurora_version", "Value": "3.05.2"},
        {"Variable_name": "innodb_read_only", "Value": read_only},
    ]
    s = _session(
        {"flavor": "mysql", "variables": {"server_uuid": UUID}},
        [(DUMP_SQL, []), (r"SHOW GLOBAL VARIABLES", rows)],
    )
    out = tools.failover_readiness(s)
    assert out["role"] == role and out["available"] is False
    assert "RDS" in out["note"] and "no replicas are connected" not in out["reason"]


def _source(replicas):
    return _session(
        {
            "flavor": "mysql",
            "variables": {"gtid_executed": f"{UUID}:1-100", "server_id": "1"},
            "connected_replicas": {
                "replicas": [{"Server_Id": i, "Host": h, "Port": 3306} for i, h in replicas]
            },
        },
        [(DUMP_SQL, [])],
    )


def test_unreachable_target_hint_has_error_code_and_endpoint(_mocked_status):
    settings = Settings(targets={"down": Settings(host="down")})

    @contextmanager
    def opener(st):
        raise pymysql.err.OperationalError(2003, "refused")
        yield

    out = tools.failover_readiness(_source([("2", "down")]), settings=settings, opener=opener)
    hint = out["unreachable_targets"][0]["hint"]
    assert "2003" in hint and "down:3306" in hint


def test_replicas_over_the_caps_are_listed(_mocked_status):
    names = [f"r{i:02d}" for i in range(25)]
    sessions = {
        n: _session(
            {
                "flavor": "mysql",
                "variables": {"server_id": str(i + 2), "gtid_mode": "ON"},
                "replica": {"channels": [_channel()]},
            }
        )
        for i, n in enumerate(names)
    }
    settings = Settings(targets={n: Settings(host=n, port=3306) for n in names})

    @contextmanager
    def opener(st):
        yield sessions[st.host]

    src = _source([(str(i + 2), n) for i, n in enumerate(names)])
    out = tools.failover_readiness(src, settings=settings, opener=opener)
    assert out["discovery"]["reported_replicas"] == 25
    assert out["discovery"]["matched"] == 20
    assert out["discovery"]["targets_not_checked"] == names[20:]
    capped = [r["name"] for r in out["not_inspected"] if "cap" in r.get("reason", "")]
    assert capped == names[10:20]
    assert "partial" in out["note"] and "MYSQL_TARGETS_FILE" not in out["note"]


def _fleet_settings(*names):
    return Settings(targets={n: Settings(host=n) for n in names})


def test_fleet_overview_leaves_since_last_baselines_alone(monkeypatch):
    changes.reset()
    sentinel = make_finding("failover_proxy_in_path", "info", "replication", "t", "d", "r")
    changes.record_and_diff("default", [sentinel])

    def fake_health(s, **kw):
        if kw.get("record", True):
            changes.record_and_diff(kw.get("store_key"), [])
        return {"overall": "ok", "counts_by_severity": {}, "findings": []}

    monkeypatch.setattr(tools, "health_check", fake_health)

    @contextmanager
    def opener(st):
        yield FakeSession(MYSQL84)

    fleet.fleet_overview(_fleet_settings("other"), opener=opener)
    diff = changes.record_and_diff("default", [sentinel])
    assert diff["new"] == [] and diff["resolved"] == []


def test_config_drift_with_only_the_default_target_says_how_to_add_more():
    with pytest.raises(ValueError, match="MYSQL_TARGETS_FILE"):
        fleet.config_drift(Settings.from_env({}))


@pytest.fixture
def _server_settings():
    core.set_settings(_fleet_settings("a", "b"))
    yield
    core.set_settings(None)


def test_fleet_tools_write_one_audit_line(monkeypatch, tmp_path, _server_settings):
    log = tmp_path / "audit.log"
    monkeypatch.setenv("MCP_AUDIT_LOG", str(log))
    monkeypatch.setattr(fleet, "fleet_overview", lambda *a, **k: {})
    monkeypatch.setattr(fleet, "config_drift", lambda *a, **k: {})
    monkeypatch.setattr(fleet, "schema_diff", lambda *a, **k: {})
    server_fleet.list_targets()
    server_fleet.fleet_overview()
    server_fleet.config_drift()
    server_fleet.schema_diff("a", "b")

    def reject(*a, **k):
        raise ValueError("no")

    monkeypatch.setattr(fleet, "config_drift", reject)
    with pytest.raises(ToolError):
        server_fleet.config_drift(["a"])
    lines = [json.loads(x) for x in log.read_text().splitlines()]
    assert [(x["tool"], x["target"], x["outcome"]) for x in lines] == [
        ("list_targets", "*", "ok"),
        ("fleet_overview", "*", "ok"),
        ("config_drift", "*", "ok"),
        ("schema_diff", "a,b", "ok"),
        ("config_drift", "a", "rejected"),
    ]


def test_config_drift_applies_suppressions(monkeypatch, _server_settings):
    finding = make_finding("config_drift_sync_binlog", "warning", "configuration", "t", "d", "r")
    monkeypatch.setattr(
        fleet,
        "config_drift",
        lambda *a, **k: {"findings": [finding], "counts_by_severity": {"warning": 1}},
    )
    rule = {"code": "config_drift_sync_binlog", "target": None, "reason": "known"}
    monkeypatch.setattr(findings_config, "suppress_rules", lambda: [rule])
    out = server_fleet.config_drift()
    assert out["findings"] == [] and out["suppressed"][0]["id"] == finding["id"]
