"""Replication fixes: message scrubbing, tagged and unverified GTIDs, lag and cluster rules."""

from __future__ import annotations

from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.failover import gtid_set_difference
from mcp_mysql_ops.collectors.gtid_housekeeping import gtid_executed_table
from mcp_mysql_ops.collectors.replication import scrub_message, summarize_binlog_events
from mcp_mysql_ops.rules import replication as rules
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

OWN = "11111111-1111-1111-1111-111111111111"
SRC = "22222222-2222-2222-2222-222222222222"
OLD = "33333333-3333-3333-3333-333333333333"

STMT = (
    "Error 'Duplicate entry 'hunter2' for key 'u.PRIMARY'' on query. Default database: 'd1'. "
    "Query: 'INSERT INTO d1.u VALUES ('hunter2')'"
)
ROW = (
    "Could not execute Write_rows event on table d1.u; Duplicate entry 'hunter2row' for key "
    "'u.PRIMARY', Error_code: 1062; handler error HA_ERR_FOUND_DUPP_KEY; the event's master "
    "log FIRST, end_log_pos 1234"
)


@pytest.mark.parametrize(
    "message",
    [
        STMT,
        ROW,
        "Duplicate entry 'O'hunter2' x' for key 'u.PRIMARY'",
        "Duplicate entry 'hunter2 trunc",
        "Incorrect integer value: 'hunter2' for column 'id' at row 1",
        "Truncated incorrect DOUBLE value: 'it's hunter2'",
        "You have an error in your SQL syntax near 'VALUES ('hunter2')' at line 1",
        "Error 'Truncated incorrect value: 'hunter2'' on query. Query: 'x'",
        "Error 'it broke for 'hunter2",
        "Unsafe statement. Statement: INSERT INTO t VALUES ('hunter2')",
        "MySQL thread id 8, query id 30 localhost root updating\nUPDATE t SET a='hunter2'",
        " 0: len 7; hex 68756e74657232; asc hunter2;;",
        'Invalid JSON value "hunter2" in column',
    ],
)
def test_scrub_message_removes_values(message):
    out = scrub_message(message)
    assert "hunter2" not in out and "68756e" not in out and "\x00" not in out


def test_scrub_message_keeps_codes_and_object_names():
    out = scrub_message(STMT)
    assert "Duplicate entry '?' for key 'u.PRIMARY'' on query" in out
    assert "Default database: 'd1'. Query: [redacted]" in out
    out = scrub_message(ROW)
    assert "table d1.u" in out and "'u.PRIMARY', Error_code: 1062" in out and "1234" in out
    assert scrub_message("x. Query: 'y', Error_code: MY-001062").endswith("Error_code: MY-001062")
    for same in (
        "Table 'd1.u' doesn't exist",
        "Unknown database 'd9'",
        "Access denied for user 'repl'@'10.0.0.1' (using password: YES)",
        "Worker 1 failed executing transaction 'ANONYMOUS' at master log b.000001",
    ):
        assert scrub_message(same) == same


def _replica(**extra: Any) -> dict[str, Any]:
    return {
        "Replica_IO_Running": "Yes",
        "Replica_SQL_Running": "Yes",
        "Seconds_Behind_Source": 0,
        "Source_UUID": SRC,
        "Retrieved_Gtid_Set": "",
        **extra,
    }


def _session(info, rows, variables, extra=(), redact=True):
    s = FakeSession(
        info,
        [
            *extra,
            ("SHOW (ALL )?(REPLICAS?|SLAVES?) STATUS", rows),
            ("SHOW BINARY LOGS|SHOW BINLOG", []),
            ("SHOW BINARY LOG STATUS|SHOW MASTER STATUS", [{"File": "b.1", "Position": 4}]),
            ("SHOW (REPLICAS|REPLICA HOSTS|SLAVE HOSTS)", []),
            ("replication_connection_status", []),
            ("replication_applier_status_by_coordinator", []),
            (
                "replication_applier_status_by_worker",
                lambda *_: [{"channel": "", "worker_id": 1, "last_error_message": STMT}],
            ),
            (
                "SHOW GLOBAL VARIABLES",
                [{"Variable_name": k, "Value": v} for k, v in variables.items()],
            ),
        ],
    )
    s.redact_sql = redact
    return s


@pytest.mark.parametrize("include_raw", [False, True])
@pytest.mark.parametrize("redact", [True, False])
def test_replication_status_scrubs_error_messages(include_raw, redact):
    row = _replica(Last_SQL_Error=STMT, Last_IO_Error=ROW, Last_Error=STMT)
    out = tools.replication_status(_session(MYSQL84, [row], {}, redact=redact), include_raw)
    text = str((out["replica"], out["appliers"]))
    assert ("hunter2" in text) is not redact


def test_error_log_messages_are_scrubbed():
    s = FakeSession(
        MYSQL84,
        [(r"performance_schema\.error_log", [{"prio": "Error", "message": STMT}])],
    )
    assert "hunter2" not in str(tools.error_log(s)["entries"])


def _gtid(executed: str, retrieved: str = "") -> dict[str, Any]:
    s = _session(
        MYSQL84,
        [_replica(Retrieved_Gtid_Set=retrieved)],
        {"gtid_mode": "ON", "server_uuid": OWN, "gtid_executed": executed},
    )
    return tools.replication_status(s)


def test_tagged_gtids_are_a_separate_sequence():
    diff = gtid_set_difference
    assert diff(f"{SRC}:1-100:maint:1-3", f"{SRC}:1-100") == 3
    assert diff(f"{SRC}:1-100", f"{SRC}:1-100:maint:1-3") == 0
    assert diff(f"{SRC}:maint:1-3", f"{SRC}:1-100") == 3
    g = _gtid(f"{OWN}:maint:1-3,{SRC}:1-5:maint:1-2")["gtid"]
    assert g["errant"] == [
        {
            "uuid": OWN,
            "tag": "maint",
            "count": 3,
            "intervals": "1-3",
            "reason": "own_server_uuid",
        }
    ]
    assert g["executed_uuids"] == [OWN, SRC]


def test_former_source_history_is_unverified_info_not_direct_writes():
    res = _gtid(f"{OLD}:1-5,{SRC}:1-2", retrieved=f"{SRC}:1-2")
    assert res["gtid"]["errant_count"] == 5  # still reported
    (f,) = rules._errant_gtid_findings(res["gtid"])
    assert f["severity"] == "info" and f["title"].startswith("Unverified")
    assert "GTID_SUBTRACT" in f["recommendation"] and "directly" not in f["recommendation"]


def test_own_uuid_wording_allows_for_a_former_primary():
    (f,) = rules._errant_gtid_findings(_gtid(f"{OWN}:1-5")["gtid"])
    assert f["severity"] == "warning" and "verify against the source" in f["title"]
    assert "once a primary" in f["detail"] and "directly" not in f["recommendation"]


def _maria(pos: str, state: str, slave: str) -> dict[str, Any]:
    row = {"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes", "Seconds_Behind_Master": 0}
    s = _session(
        MARIADB118,
        [row],
        {
            "server_id": "10",
            "gtid_binlog_pos": pos,
            "gtid_binlog_state": state,
            "gtid_slave_pos": slave,
        },
    )
    return tools.replication_status(s)["gtid"]


def test_mariadb_local_write_hidden_by_a_later_replicated_event():
    g = _maria("0-1-4", "0-10-56,0-1-4", "0-1-4")
    assert g["errant_count"] == 1 and g["errant"][0]["last_seq"] == 56
    assert g["unverified"] == []
    (f,) = rules._errant_gtid_findings(g)
    assert f["severity"] == "warning" and "gtid_binlog_state" in f["detail"]


def test_mariadb_former_primary_history_is_unverified():
    g = _maria("0-1-150", "0-10-100,0-1-150", "0-1-150")
    assert g["errant_count"] == 0 and g["unverified"][0]["last_seq"] == 100
    (f,) = rules._errant_gtid_findings(g)
    assert f["severity"] == "info" and "server_id 10" in f["title"]


def test_cluster_status_on_57_group():
    def members(sql, args):
        if "MEMBER_ROLE" in sql or "MEMBER_VERSION" in sql:
            return pymysql.err.OperationalError(1054, "Unknown column 'MEMBER_ROLE'")
        return [{"id": OWN, "host": "a", "port": 3306, "state": "ONLINE", "role": None}]

    def stats(sql, args):
        if "COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE" in sql:
            return pymysql.err.OperationalError(1054, "Unknown column")
        return [{"member_id": OWN, "remote_applier_queue": None}]

    s = FakeSession(
        MYSQL57,
        [
            ("replication_group_member_stats", stats),
            ("replication_group_members", members),
            ("SHOW GLOBAL VARIABLES", []),
            ("@@server_uuid", [{"@@server_uuid": OWN}]),
            ("mysql_innodb_cluster_metadata", []),
        ],
    )
    out = tools.cluster_status(s)
    assert out["type"] == "group_replication" and out["online_members"] == 1
    assert out["stats"] and "errors" not in out


@pytest.mark.parametrize(
    "event", ["Query_compressed", "Execute_load_query", "User var", "Annotate_rows"]
)
def test_statement_events_are_redacted(event):
    s = FakeSession(MARIADB118)
    info = "insert into t values ('hunter2')"
    out = summarize_binlog_events(
        s, [{"Pos": 4, "End_log_pos": 90, "Event_type": event, "Info": info}], False
    )
    assert "hunter2" not in out["events"][0]["info"]


def _rep(channels: list[dict[str, Any]], heartbeat: dict[int, float]) -> dict[str, Any]:
    return {
        "replica": {"channels": channels},
        "heartbeat": {
            "table": "percona.heartbeat",
            "rows": [{"server_id": k, "lag_seconds": v} for k, v in heartbeat.items()],
        },
    }


def _channel(source: int | None = None, lag: int = 0, delay: int = 0, name: str = ""):
    ch: dict[str, Any] = {"channel": name, "lag_seconds": lag, "SQL_Delay": delay}
    if source is not None:
        ch["Source_Server_Id"] = source
    return ch


def test_source_server_id_is_in_the_summary():
    row = _replica(Master_Server_Id=2)
    assert tools.normalize_replica_row(row)["summary"]["Source_Server_Id"] == 2


def test_stale_heartbeat_row_is_info_and_no_mismatch():
    out = rules.heartbeat_findings(_rep([_channel(2)], {1: 864000, 2: 0.5}))
    assert [(f["id"], f["severity"]) for f in out] == [("heartbeat_lag", "info")]


def test_heartbeat_compares_each_channel_with_its_source():
    channels = [_channel(1, lag=500, name="a"), _channel(2, name="b")]
    out = rules.heartbeat_findings(_rep(channels, {1: 500, 2: 1}))
    assert [f["id"] for f in out] == ["heartbeat_lag"]
    assert out[0]["severity"] == "critical"


def test_heartbeat_chain_without_a_source_row_is_not_dropped():
    out = rules.heartbeat_findings(_rep([_channel(2)], {1: 900}))
    assert [(f["id"], f["severity"]) for f in out] == [
        ("heartbeat_lag", "critical"),
        ("heartbeat_lag_mismatch", "warning"),
    ]


def _findings(channel: dict[str, Any], applier_lag: float) -> dict[str, str]:
    rep = {
        "replica": {"channels": [{**channel, "health": "running"}]},
        "appliers": {
            "available": True,
            "channels": [{"channel": "", "lag_seconds": applier_lag, "applying": True}],
        },
    }
    out = rules._replication_findings(rep, [])
    return {f["id"]: f["severity"] for f in out}


def test_delayed_replica_on_schedule_is_quiet():
    assert _findings(_channel(2, lag=3600, delay=3600), 3601) == {}
    assert rules.heartbeat_findings(_rep([_channel(2, lag=3600, delay=3600)], {2: 3601})) == []


def test_delayed_replica_behind_its_delay():
    got = _findings(_channel(2, lag=4000, delay=3600), 4000)
    assert got == {"replication_lag": "warning", "replication_applier_lag": "warning"}
    hb = rules.heartbeat_findings(_rep([_channel(2, lag=4000, delay=3600)], {2: 4000}))
    assert [f["severity"] for f in hb] == ["critical"]
    assert advisor.heartbeat_findings is rules.heartbeat_findings


@pytest.mark.parametrize("version, expected", [(MYSQL84, False), (MYSQL57, True)])
def test_gtid_table_bloat_depends_on_the_persister(version, expected):
    s = FakeSession(
        version,
        [
            (
                "gtid_executed",
                [{"TABLE_ROWS": 900_000, "DATA_LENGTH": 1, "INDEX_LENGTH": 1}],
            )
        ],
    )
    block = gtid_executed_table(s, {"log_bin": "OFF", "gtid_executed_compression_period": "0"})
    found = rules.housekeeping_findings({"gtid_housekeeping": block})
    assert bool(found) is expected
