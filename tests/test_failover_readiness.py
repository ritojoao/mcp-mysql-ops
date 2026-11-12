"""failover_readiness: ranking, blockers and discovery, driven by FakeSession (no server)."""

from __future__ import annotations

import re
from contextlib import contextmanager
from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors import failover
from mcp_mysql_ops.collectors.failover import assess_replica, gtid_set_difference, source_state
from mcp_mysql_ops.db import Settings
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

UUID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
OTHER = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
DUMP_SQL = r"SELECT HOST FROM information_schema\.PROCESSLIST WHERE COMMAND IN"


def _raw(**kw: Any) -> dict[str, Any]:
    raw = {
        "Replica_IO_Running": "Yes",
        "Replica_SQL_Running": "Yes",
        "Last_SQL_Errno": 0,
        "Last_SQL_Error": "",
        "SQL_Delay": 0,
    }
    raw.update(kw)
    return raw


def _res(
    flavor: str = "mysql",
    *,
    raw: dict[str, Any] | None = None,
    lag: int | None = 0,
    channels: bool = True,
    **variables: Any,
) -> dict[str, Any]:
    base = {
        "server_id": "2",
        "read_only": "ON",
        "super_read_only": "ON",
        "log_bin": "ON",
        "log_replica_updates": "ON",
        "binlog_format": "ROW",
    }
    base.update(variables)
    res: dict[str, Any] = {"flavor": flavor, "variables": base}
    if channels:
        res["replica"] = {"channels": [{"summary": {"lag_seconds": lag}, "raw": raw or _raw()}]}
    return res


def _src(**kw: Any) -> dict[str, Any]:
    res: dict[str, Any] = {
        "flavor": "mysql",
        "variables": {"gtid_executed": f"{UUID}:1-100"},
        "binlog": {"status": {"File": "bin.000007", "Position": 5000}},
    }
    res.update(kw)
    return source_state(res)


def _check(c: dict[str, Any], name: str) -> dict[str, Any]:
    return next(x for x in c["checks"] if x["check"] == name)


def test_gtid_set_difference():
    assert gtid_set_difference(f"{UUID}:1-100", f"{UUID}:1-90") == 10
    assert gtid_set_difference(f"{UUID}:1-100", f"{UUID}:1-100") == 0
    assert gtid_set_difference(f"{UUID}:1-5", f"{OTHER}:1-5") == 5
    assert gtid_set_difference(None, f"{UUID}:1-5") == 0


def test_mysql84_gtid_clean_replica_is_eligible():
    c = assess_replica("r1", _res(gtid_executed=f"{UUID}:1-100", gtid_mode="ON"), _src())
    assert c["eligible"] and not c["blockers"] and not c["warnings"]
    assert c["gap"]["method"] == "gtid_executed" and c["gap"]["missing"] == 0
    assert _check(c, "errant")["status"] == "pass"


def test_mysql84_errant_gtid_blocks():
    res = _res(gtid_executed=f"{UUID}:1-100,{OTHER}:1-3", gtid_mode="ON")
    c = assess_replica("r1", res, _src())
    assert not c["eligible"]
    assert c["gap"]["errant"] == 3
    assert [b["code"] for b in c["blockers"]] == ["failover_replica_errant_gtid"]


def test_mysql84_lagging_replica_with_gap_warns_but_stays_eligible():
    res = _res(
        lag=120,
        gtid_executed=f"{UUID}:1-80",
        gtid_mode="ON",
        raw=_raw(Retrieved_Gtid_Set=f"{UUID}:1-95"),
    )
    c = assess_replica("r1", res, _src())
    assert c["eligible"]
    codes = {w["code"] for w in c["warnings"]}
    assert {
        "failover_replica_lagging",
        "failover_replica_gtid_gap",
        "failover_replica_relay_incomplete",
    } <= codes
    assert c["gap"]["missing"] == 20 and c["relay_unapplied_transactions"] == 15


def test_applier_error_and_stopped_io():
    res = _res(
        gtid_mode="ON",
        gtid_executed=f"{UUID}:1-100",
        raw=_raw(
            Replica_SQL_Running="No",
            Replica_IO_Running="No",
            Last_SQL_Errno=1062,
            Last_SQL_Error="Duplicate entry",
        ),
    )
    c = assess_replica("r1", res, _src())
    assert not c["eligible"]
    assert "Duplicate entry" in _check(c, "applier")["detail"]
    assert _check(c, "receiver")["status"] == "warn"


def test_mysql57_non_gtid_position_gap():
    raw = _raw(Relay_Source_Log_File="bin.000007", Exec_Source_Log_Pos=4000)
    c = assess_replica("r57", _res(raw=raw, gtid_mode="OFF"), _src())
    assert c["gap"]["method"] == "binlog_position"
    assert c["gap"]["missing"] == 1000 and c["gap"]["unit"] == "bytes"
    assert {w["code"] for w in c["warnings"]} == {
        "failover_replica_gtid_gap",
        "failover_replica_not_gtid",
    }
    assert _check(c, "errant")["status"] == "skipped"


def test_position_gap_file_behind():
    raw = _raw(Relay_Source_Log_File="bin.000005", Exec_Source_Log_Pos=100)
    c = assess_replica("r57", _res(raw=raw, gtid_mode="OFF"), _src())
    assert c["gap"]["files_behind"] == 2 and c["gap"]["missing"] is None
    assert _check(c, "gap")["status"] == "warn"


def test_mariadb_gtid_gap():
    src = _src(
        flavor="mariadb",
        variables={"gtid_current_pos": "0-1-100", "gtid_binlog_pos": "0-1-100"},
    )
    raw = _raw(Using_Gtid="Slave_Pos")
    res = _res("mariadb", raw=raw, gtid_current_pos="0-1-90", gtid_slave_pos="0-1-90")
    c = assess_replica("m1", res, src)
    assert c["gap"]["method"] == "gtid_position" and c["gap"]["missing"] == 10
    assert c["eligible"]


def test_mariadb_without_gtid_warns():
    c = assess_replica("m1", _res("mariadb", raw=_raw(Using_Gtid="No")), None)
    assert _check(c, "gtid")["status"] == "warn"
    assert _check(c, "gap")["status"] == "skipped"


def test_config_blockers_and_warnings():
    res = _res(
        gtid_mode="ON",
        gtid_executed=f"{UUID}:1-100",
        read_only="OFF",
        log_replica_updates="OFF",
        binlog_format="MIXED",
    )
    res["filters"] = {"values": {"replicate_do_db": "x", "replicate_ignore_db": ""}}
    res["semi_sync"] = {"replica_enabled": False}
    c = assess_replica("r1", res, _src(semi_sync={"enabled": True}), peers=3)
    codes = {w["code"] for w in c["warnings"]}
    assert {
        "failover_replica_not_read_only",
        "failover_replica_no_log_replica_updates",
        "failover_replica_filters",
        "failover_replica_semi_sync",
    } <= codes
    nolog = assess_replica("r2", _res(log_bin="OFF"), None)
    assert [b["code"] for b in nolog["blockers"]] == ["failover_replica_no_binlog"]


def test_not_a_replica_is_blocker():
    c = assess_replica("x", _res(channels=False), None)
    assert not c["eligible"]
    assert c["blockers"][0]["code"] == "failover_replica_sql_error"


def test_findings_include_no_eligible():
    bad = assess_replica("x", _res(log_bin="OFF"), None)
    ids = {f["id"] for f in failover._findings([bad])}
    assert {"failover_replica_no_binlog", "failover_no_eligible_candidate"} <= ids


# --- tool level --------------------------------------------------------------------------


class _Fake(FakeSession):
    res: dict[str, Any]


def _session(info, res, responses=()):
    s = _Fake(info, list(responses))
    s.res = res
    return s


@pytest.fixture(autouse=True)
def _patch(monkeypatch):
    monkeypatch.setattr(failover, "replication_status", lambda s, include_raw=False: s.res)
    monkeypatch.setattr(failover, "_processlist_table", lambda s: "information_schema.PROCESSLIST")


def _fleet(sessions: dict[str, FakeSession]):
    settings = Settings(targets={name: Settings(host=name, port=3306) for name in sessions})

    @contextmanager
    def opener(st):
        yield sessions[st.host]

    return settings, opener


def _source(replicas, dump_rows=()):
    res = {
        "flavor": "mysql",
        "version": "8.4.0",
        "variables": {"gtid_executed": f"{UUID}:1-100", "server_id": "1"},
        "binlog": {"status": {"File": "bin.000007", "Position": 5000}},
        "connected_replicas": {
            "replicas": [{"Server_Id": sid, "Host": host, "Port": 3306} for sid, host in replicas]
        },
    }
    return _session(MYSQL84, res, [(DUMP_SQL, list(dump_rows))])


def test_source_ranks_replicas_and_flags_errant():
    good = _res(server_id="2", gtid_mode="ON", gtid_executed=f"{UUID}:1-100")
    behind = _res(server_id="3", gtid_mode="ON", gtid_executed=f"{UUID}:1-90", lag=5)
    errant = _res(server_id="4", gtid_mode="ON", gtid_executed=f"{UUID}:1-100,{OTHER}:1-2")
    settings, opener = _fleet(
        {
            "good": _session(MYSQL84, good),
            "behind": _session(MYSQL84, behind),
            "errant": _session(MYSQL84, errant),
        }
    )
    src = _source([("2", "good"), ("3", "behind"), ("4", "errant"), ("9", "ghost")])
    out = tools.failover_readiness(src, settings=settings, source_name="default", opener=opener)
    assert out["role"] == "source"
    assert [c["name"] for c in out["candidates"]] == ["good", "behind", "errant"]
    assert [c["rank"] for c in out["candidates"]] == [1, 2, 3]
    assert out["recommended"] == "good"
    assert [r["server_id"] for r in out["not_inspected"]] == ["9"]
    ids = {f["id"] for f in out["findings"]}
    assert "failover_replica_errant_gtid" in ids and "failover_replica_gtid_gap" in ids


def test_source_unreachable_target_listed():
    settings = Settings(targets={"down": Settings(host="down")})

    @contextmanager
    def opener(st):
        raise pymysql.err.OperationalError(2003, "refused")
        yield

    src = _source([("2", "down")])
    out = tools.failover_readiness(src, settings=settings, source_name="default", opener=opener)
    assert out["candidates"] == [] and out["recommended"] is None
    assert [u["name"] for u in out["unreachable_targets"]] == ["down"]
    assert out["note"]


def test_source_matches_by_binlog_dump_host_when_ids_missing():
    res = _res(server_id="2", gtid_mode="ON", gtid_executed=f"{UUID}:1-100")
    settings, opener = _fleet({"r1": _session(MYSQL84, res)})
    src = _source([], dump_rows=[{"HOST": "r1:50122"}])
    out = tools.failover_readiness(src, settings=settings, source_name="default", opener=opener)
    assert [c["name"] for c in out["candidates"]] == ["r1"]
    assert re.search(r"Binlog Dump", src.queries[0][0])


def test_replica_mode_assesses_alone():
    rep = _session(MYSQL57, _res(gtid_mode="OFF"))
    out = tools.failover_readiness(rep, source_name="rep")
    assert out["role"] == "replica" and out["candidates"][0]["rank"] == 1
    assert _check(out["candidates"][0], "gap")["status"] == "skipped"


def test_standalone():
    s = _session(MARIADB118, {"flavor": "mariadb", "variables": {}}, [(DUMP_SQL, [])])
    out = tools.failover_readiness(s)
    assert out["role"] == "standalone" and out["available"] is False
    assert out["candidates"] == [] and out["findings"] == []


# --- low-privilege source: every source-side probe degrades, nothing raises --------------

_DENIED = pymysql.err.OperationalError(1227, "Access denied; you need REPLICATION SLAVE")


def _denied_source(*, replicas=True, binlog=True, semi=True, dump=True):
    """A source whose monitor account is refused on the chosen probes (error 1227)."""
    res: dict[str, Any] = {
        "flavor": "mysql",
        "version": "8.4.0",
        "variables": {"gtid_executed": f"{UUID}:1-100", "server_id": "1"},
        "binlog": {"status": {"File": "bin.000007", "Position": 5000}},
        "connected_replicas": {"replicas": [{"Server_Id": "2", "Host": "r1", "Port": 3306}]},
        "semi_sync": {"enabled": False},
    }
    if replicas:
        res["connected_replicas"] = {"available": False, "reason": str(_DENIED.args[-1])}
    if binlog:
        res["binlog"] = {"available": False, "reason": str(_DENIED.args[-1])}
    if semi:
        res["semi_sync"] = {"available": False, "reason": str(_DENIED.args[-1])}
    rows = [{"HOST": "r1:50122"}]
    return _session(MYSQL84, res, [(DUMP_SQL, _DENIED if dump else rows)])


@pytest.mark.parametrize("probe", ["binlog", "connected_replicas", "semi_sync", "dump"])
def test_each_denied_source_probe_degrades_with_reason(probe):
    kw = {"replicas": False, "binlog": False, "semi": False, "dump": False}
    kw[{"connected_replicas": "replicas", "semi_sync": "semi"}.get(probe, probe)] = True
    good = _res(server_id="2", gtid_mode="ON", gtid_executed=f"{UUID}:1-100")
    settings, opener = _fleet({"r1": _session(MYSQL84, good)})
    src = _denied_source(**kw)
    out = tools.failover_readiness(src, settings=settings, source_name="default", opener=opener)
    assert isinstance(out, dict) and out["role"] == "source"
    key = "binlog_dump_threads" if probe == "dump" else probe
    assert out["unavailable_probes"][key]["available"] is False
    assert out["unavailable_probes"][key]["reason"]
    assert "failover_privilege_missing" in {f["id"] for f in out["findings"]}
    assert "failover_privilege_missing" in out["note"]
    assert [c["name"] for c in out["candidates"]] == ["r1"]  # other sections intact
    assert out["limits"]["max_replicas"] == failover.MAX_REPLICAS


def test_all_probes_denied_is_standalone_with_privilege_note_not_error():
    src = _denied_source()
    out = tools.failover_readiness(src)
    assert out["role"] == "standalone" and out["available"] is False
    assert set(out["unavailable_probes"]) == {
        "binlog",
        "connected_replicas",
        "semi_sync",
        "binlog_dump_threads",
    }
    assert [f["id"] for f in out["findings"]] == ["failover_privilege_missing"]
    assert "failover_privilege_missing" in out["note"]
    assert "may exist" in out["reason"]


def test_real_replication_status_degrades_on_1227_for_each_probe(monkeypatch):
    """Through the real collector: SHOW REPLICAS, binlog status and semi-sync all refused."""
    from mcp_mysql_ops.collectors.replication import replication_status as real

    monkeypatch.setattr(failover, "replication_status", real)
    s = FakeSession(
        MYSQL84,
        [
            (r"SHOW REPLICAS|SHOW SLAVE HOSTS", _DENIED),
            (r"SHOW BINARY LOG STATUS|SHOW MASTER STATUS", _DENIED),
            (r"Rpl_semi_sync", _DENIED),
            (DUMP_SQL, _DENIED),
            (r"SHOW (REPLICA|SLAVE) STATUS", []),
            (r"SHOW (GLOBAL )?VARIABLES|@@", []),
            (r"SHOW BINARY LOGS|SHOW MASTER LOGS", []),
        ],
    )
    out = tools.failover_readiness(s)
    assert isinstance(out, dict)
    assert out["role"] == "standalone"
    assert {"binlog", "connected_replicas", "semi_sync"} <= set(out["unavailable_probes"])
    assert "failover_privilege_missing" in {f["id"] for f in out["findings"]}


def test_replication_status_itself_refused_returns_dict(monkeypatch):
    def boom(s, include_raw=False):
        raise pymysql.err.OperationalError(1227, "Access denied")

    monkeypatch.setattr(failover, "replication_status", boom)
    out = tools.failover_readiness(_session(MYSQL84, {}))
    assert out["available"] is False and out["candidates"] == []
    assert out["findings"][0]["id"] == "failover_privilege_missing"


def test_proxy_probe_refused_does_not_raise(monkeypatch):
    def boom(s):
        raise pymysql.err.OperationalError(1142, "SELECT command denied")

    monkeypatch.setattr(failover, "detect_proxies", boom)
    rep = _session(MYSQL57, _res(gtid_mode="OFF"))
    out = tools.failover_readiness(rep, source_name="rep")
    assert out["proxy_in_path"]["detected"] is False and out["proxy_in_path"]["reason"]
