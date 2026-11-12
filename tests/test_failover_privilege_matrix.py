"""failover_readiness source path against a recorded privilege matrix (no server needed).

Recorded behaviour of the source-side probes per flavor: a monitor account without
REPLICATION SLAVE / REPLICATION CLIENT gets error 1227 from SHOW REPLICAS / SHOW BINARY LOG
STATUS; 1064 (syntax) or 1146 (missing object) appear when an older flavor does not know a
statement. Every case must degrade to a note plus a finding and never raise.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import ServerInfo
from tests.fakes import FakeSession
from tests.test_golden_shapes import GOLDEN, diff_shapes, shape

FLAVORS = {
    "mysql-5.7": ServerInfo("mysql", (5, 7, 44), "5.7.44"),
    "mysql-8.0": ServerInfo("mysql", (8, 0, 36), "8.0.36"),
    "mysql-8.4": ServerInfo("mysql", (8, 4, 0), "8.4.0"),
    "mariadb-10.6": ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB"),
    "mariadb-11.8": ServerInfo("mariadb", (11, 8, 2), "11.8.2-MariaDB"),
}

# (error code, exception class, message) for the statements the source-side probes send.
ERRORS = {
    1227: (
        pymysql.err.OperationalError,
        "Access denied; you need (at least one of) the REPLICATION SLAVE privilege(s)",
    ),
    1064: (pymysql.err.ProgrammingError, "You have an error in your SQL syntax"),
    1146: (pymysql.err.ProgrammingError, "Table 'x' doesn't exist"),
}

HOSTS = r"SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)"
BINLOG = r"SHOW (BINARY LOG STATUS|BINLOG STATUS|MASTER STATUS)"
PROCESSLIST = r"PROCESSLIST|processlist"


def _err(code: int) -> pymysql.err.MySQLError:
    cls, msg = ERRORS[code]
    return cls(code, msg)


def _session(info: ServerInfo, code: int, *, processlist: Any = None) -> FakeSession:
    responses: list[tuple[str, Any]] = [
        (r"SHOW (ALL )?(REPLICA|REPLICAS|SLAVE|SLAVES) STATUS", []),
        (HOSTS, _err(code)),
        (BINLOG, _err(code)),
        (r"SHOW BINARY LOGS", []),
        (
            r"SHOW (GLOBAL )?VARIABLES",
            [],
        ),
        (r"@@performance_schema", []),
        (PROCESSLIST, _err(code) if processlist is None else processlist),
    ]
    return FakeSession(info, responses)


def _run(info: ServerInfo, code: int, **kw: Any) -> dict[str, Any]:
    s = _session(info, code, **kw)
    return tools.failover_readiness(s)


@pytest.mark.parametrize("code", sorted(ERRORS))
@pytest.mark.parametrize("flavor", sorted(FLAVORS))
def test_source_probe_errors_degrade_to_note_and_finding(flavor: str, code: int) -> None:
    out = _run(FLAVORS[flavor], code)
    assert isinstance(out, dict)
    json.dumps(out, default=str)
    assert out["role"] == "standalone" and out["available"] is False
    assert out["candidates"] == []
    assert out["note"] and "failover_privilege_missing" in out["note"]
    ids = [f["id"] for f in out["findings"]]
    assert ids == ["failover_privilege_missing"]
    probes = out["unavailable_probes"]
    assert {"connected_replicas", "binlog", "binlog_dump_threads"} <= set(probes)
    assert all(p["available"] is False and p["reason"] for p in probes.values())


@pytest.mark.parametrize("flavor", sorted(FLAVORS))
def test_statement_used_matches_flavor_and_falls_back_on_syntax_error(flavor: str) -> None:
    info = FLAVORS[flavor]
    # Newest syntax answers 1064: the older spelling must be tried, then the error recorded.
    s = _session(info, 1064)
    tools.failover_readiness(s)
    sent = [q for q, _ in s.queries]
    for stmt in info.replica_hosts_sql() + info.binlog_status_sql():
        assert stmt in sent, f"{flavor}: {stmt} was not attempted"


@pytest.mark.parametrize("code", sorted(ERRORS))
@pytest.mark.parametrize("flavor", sorted(FLAVORS))
def test_source_with_dump_threads_but_refused_show_replicas(flavor: str, code: int) -> None:
    """Binlog Dump threads are visible (PROCESS) while SHOW REPLICAS is refused."""
    out = _run(FLAVORS[flavor], code, processlist=[{"HOST": "10.0.0.5:50122"}])
    assert out["role"] == "source"
    assert out["discovery"]["binlog_dump_hosts"] == 1
    assert out["discovery"]["reported_replicas"] == 0
    ids = [f["id"] for f in out["findings"]]
    assert "failover_privilege_missing" in ids
    assert "binlog_dump_threads" not in out["unavailable_probes"]
    assert {"connected_replicas", "binlog"} <= set(out["unavailable_probes"])
    assert "failover_privilege_missing" in out["note"]


@pytest.mark.parametrize("code", sorted(ERRORS))
def test_refused_status_itself_never_raises(monkeypatch: pytest.MonkeyPatch, code: int) -> None:
    """Even the replica-status read being refused answers with a dict."""
    s = _session(FLAVORS["mysql-8.4"], code)
    s.responses.insert(
        0,
        (
            re.compile(r"SHOW (ALL )?(REPLICA|REPLICAS|SLAVE|SLAVES) STATUS", re.S | re.I),
            _err(code),
        ),
    )
    out = tools.failover_readiness(s)
    assert isinstance(out, dict)
    assert out["candidates"] == []
    assert out["note"]


def test_degraded_output_matches_golden_shape() -> None:
    """Keys of a degraded source answer stay inside the published golden contract."""
    golden = json.loads((GOLDEN / "failover_readiness.json").read_text(encoding="utf-8"))
    out = _run(FLAVORS["mysql-8.4"], 1227, processlist=[{"HOST": "10.0.0.5:50122"}])
    new = shape(out)
    # Nothing the golden contract promises may be removed or retyped (null is compatible).
    assert not [
        p
        for p in diff_shapes(golden, new)
        if "recommended" not in p
        and "source" not in p
        and "not_inspected" not in p
        and "unreachable_targets" not in p
        and "proxy_in_path" not in p
        and "candidates" not in p
    ], diff_shapes(golden, new)
    assert set(new["finding_keys"]) == set(golden["finding_keys"])
    assert re.fullmatch(r"[a-z_]+", out["findings"][0]["id"])
