"""Relay log space risk: collector block, rules, replication_status wiring (5.7, 8.4, MariaDB)."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.replication import normalize_replica_row, relay_status
from mcp_mysql_ops.db import check_read_only
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

GIB = 1024**3


def _ids(findings):
    return {f["id"]: f for f in findings}


def row84(channel="", space=1000, read=5000, execute=2000, same=True, **extra):
    return {
        "Channel_Name": channel,
        "Replica_IO_Running": "Yes",
        "Replica_SQL_Running": "Yes",
        "Seconds_Behind_Source": 0,
        "Source_Log_File": "bin.000007",
        "Read_Source_Log_Pos": read,
        "Relay_Source_Log_File": "bin.000007" if same else "bin.000006",
        "Exec_Source_Log_Pos": execute,
        "Relay_Log_Space": space,
        **extra,
    }


def row_legacy(connection="", space=1000, read=5000, execute=2000, **extra):
    """5.7 and MariaDB column names."""
    return {
        "Connection_name": connection,
        "Slave_IO_Running": "Yes",
        "Slave_SQL_Running": "Yes",
        "Seconds_Behind_Master": 0,
        "Master_Log_File": "bin.000007",
        "Read_Master_Log_Pos": read,
        "Relay_Master_Log_File": "bin.000007",
        "Exec_Master_Log_Pos": execute,
        "Relay_Log_Space": space,
        **extra,
    }


def block(rows, variables):
    return relay_status([normalize_replica_row(r) for r in rows], variables)


def test_sql_behind_bytes_same_file_and_different_file():
    b = block([row84(read=5000, execute=2000)], {})
    (ch,) = b["channels"]
    assert ch["sql_behind_bytes"] == 3000 and ch["sql_behind"] == "2.9 KiB"
    other = block([row84(same=False)], {})
    assert other["channels"][0]["sql_behind_bytes"] is None


def test_space_pct_needs_a_limit():
    b = block([row84(space=900)], {"relay_log_space_limit": "1000", "relay_log_purge": "ON"})
    assert b["channels"][0]["relay_log_space_pct"] == 90.0
    assert b["relay_log_purge"] is True and b["relay_log_space_limit"] == 1000
    unlimited = block([row84(space=900)], {"relay_log_space_limit": "0"})
    assert unlimited["channels"][0]["relay_log_space_pct"] is None


@pytest.mark.parametrize(
    ("space", "severity"),
    [(700, None), (800, "warning"), (949, "warning"), (950, "critical"), (1000, "critical")],
)
def test_space_high_thresholds_against_limit(space, severity):
    b = block([row84(space=space)], {"relay_log_space_limit": "1000"})
    found = _ids(advisor.relay_findings(b))
    if severity is None:
        assert "replica_relay_space_high" not in found
    else:
        assert found["replica_relay_space_high"]["severity"] == severity


def test_unlimited_relay_space_flags_only_when_large():
    small = block([row84(space=GIB)], {"relay_log_space_limit": "0"})
    large = block([row84(space=11 * GIB)], {"relay_log_space_limit": "0"})
    assert advisor.relay_findings(small) == []
    assert "replica_relay_space_high" in _ids(advisor.relay_findings(large))


def test_purge_off_only_on_a_replica():
    b = block([row84()], {"relay_log_purge": "OFF"})
    assert b["relay_log_purge"] is False
    assert "replica_relay_purge_off" in _ids(advisor.relay_findings(b))
    assert "replica_relay_purge_off" not in _ids(
        advisor.relay_findings(block([row84()], {"relay_log_purge": "ON"}))
    )
    assert advisor.relay_findings(block([], {"relay_log_purge": "OFF"})) == []
    assert advisor.relay_findings(None) == []


def test_multi_channel_names_in_findings():
    b = block(
        [row84("east", space=990), row84("west", space=100)],
        {"relay_log_space_limit": "1000"},
    )
    assert [c["channel"] for c in b["channels"]] == ["east", "west"]
    (f,) = [f for f in advisor.relay_findings(b) if f["id"] == "replica_relay_space_high"]
    assert "channel 'east'" in f["title"]


def test_mariadb_multi_source_connection_names():
    b = block(
        [row_legacy("db1", space=900, read=900, execute=100), row_legacy("", space=1)],
        {"relay_log_space_limit": "1000"},
    )
    assert [c["channel"] for c in b["channels"]] == ["db1", ""]
    assert b["channels"][0]["sql_behind_bytes"] == 800
    (f,) = advisor.relay_findings(b)
    assert "channel 'db1'" in f["title"]


def _session(info, rows, variables):
    var_rows = [{"Variable_name": k, "Value": v} for k, v in variables.items()]
    return FakeSession(
        info,
        [
            (r"SHOW GLOBAL VARIABLES", var_rows),
            (r"SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS", rows),
            (r"SHOW (BINARY LOG|BINLOG|MASTER) STATUS", []),
            (r"SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
            (r"SHOW BINARY LOGS", []),
            (r"replication_", []),
        ],
    )


@pytest.mark.parametrize(
    ("info", "rows"),
    [
        (MYSQL84, [row84("", space=900, read=9000, execute=1000)]),
        (MYSQL57, [row_legacy("", space=900, read=9000, execute=1000)]),
        (MARIADB118, [row_legacy("", space=900, read=9000, execute=1000)]),
    ],
)
def test_replication_status_relay_block_and_findings(info, rows):
    s = _session(info, rows, {"relay_log_space_limit": "1000", "relay_log_purge": "OFF"})
    out = tools.replication_status(s)
    relay = out["relay"]
    assert relay["relay_log_purge"] is False and relay["relay_log_space_limit"] == 1000
    assert relay["channels"][0]["relay_log_space_pct"] == 90.0
    assert relay["channels"][0]["sql_behind_bytes"] == 8000
    found = _ids(advisor._replication_findings(out, []))
    assert {"replica_relay_space_high", "replica_relay_purge_off"} <= set(found)
    for sql, _ in s.queries:
        check_read_only(sql)


def test_standalone_server_has_no_relay_block():
    s = _session(MYSQL84, [], {"relay_log_purge": "OFF"})
    out = tools.replication_status(s)
    assert "relay" not in out
    found = _ids(advisor._replication_findings(out, []))
    assert not {"replica_relay_space_high", "replica_relay_purge_off"} & set(found)
