"""mysql.gtid_executed bloat and clone status in replication_status and health_check."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors import gtid_housekeeping
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import replication as repl_rules
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

# before 8.0.23 compression_period = 0 really means the table is not compressed
MYSQL8022 = ServerInfo("mysql", (8, 0, 22), "8.0.22")

GTID_TABLE = r"information_schema\.TABLES.*gtid_executed"
CLONE = r"performance_schema\.clone_status"


def _session(info, variables, responses=()):
    def show(sql, args):
        wanted = {str(a).lower() for a in (args or ())}
        return [{"Variable_name": k, "Value": v} for k, v in variables.items() if k in wanted]

    return FakeSession(
        info,
        [
            *responses,
            (r"^\s*SHOW\s+GLOBAL\s+VARIABLES", show),
            (r"^\s*SHOW\s+GLOBAL\s+STATUS", []),
            (r"^\s*SELECT\s+@@", [{"v": 1}]),
            (r".", []),
        ],
    )


BLOAT = {"log_bin": "OFF", "gtid_mode": "ON", "gtid_executed_compression_period": "0"}


def _table(rows):
    return [{"TABLE_ROWS": rows, "DATA_LENGTH": 1000, "INDEX_LENGTH": 24}]


def _clone(state, age=2, err=0, msg=None):
    return [
        {
            "STATE": state,
            "BEGIN_TIME": "2026-11-12 01:00:00",
            "END_TIME": "2026-11-12 01:30:00",
            "ERROR_NO": err,
            "ERROR_MESSAGE": msg,
            "AGE_HOURS": age,
        }
    ]


def _ids(findings):
    return {f["id"] for f in findings}


def test_80_reports_both_blocks_and_findings():
    s = _session(
        MYSQL8022,
        BLOAT,
        [(GTID_TABLE, _table(900_000)), (CLONE, _clone("Failed", 3, 3862, "boom"))],
    )
    out = tools.replication_status(s)
    g = out["gtid_housekeeping"]
    assert (
        g["rows_estimate"] == 900_000 and g["size_bytes"] == 1024 and g["compression_period"] == 0
    )
    assert out["clone"]["latest"]["state"] == "Failed"
    found = repl_rules.housekeeping_findings(out)
    assert _ids(found) == {"gtid_executed_table_bloat", "clone_failed"}
    assert all(f["severity"] == "warning" for f in found)
    assert "boom" in next(f for f in found if f["id"] == "clone_failed")["detail"]
    assert "gtid_executed_table_bloat" in _ids(advisor.evaluate_health(_inputs(out))["findings"])


def _inputs(rep):
    return {
        "info": MYSQL84,
        "server": {"flavor": "mysql", "version": "8.4.0", "uptime_seconds": 10},
        "status": {"Uptime": "10"},
        "variables": {},
        "replication": rep,
    }


def test_sql_is_bounded_and_read_only():
    s = _session(MYSQL84, BLOAT, [(GTID_TABLE, _table(1)), (CLONE, [])])
    tools.replication_status(s)
    clone_sql = s.sql_seen(CLONE)[0]
    assert "LIMIT 1" in clone_sql and "ORDER BY ID DESC" in clone_sql
    assert "LIMIT 1" in s.sql_seen(GTID_TABLE)[0]


def test_57_has_gtid_table_but_no_clone():
    s = _session(MYSQL57, BLOAT, [(GTID_TABLE, _table(10))])
    out = tools.replication_status(s)
    assert "gtid_housekeeping" in out and "clone" not in out
    assert not s.sql_seen(CLONE)


def test_mariadb_skips_both_silently():
    s = _session(MARIADB118, {"log_bin": "ON"})
    out = tools.replication_status(s)
    assert "gtid_housekeeping" not in out and "clone" not in out
    assert not s.sql_seen(GTID_TABLE) and not s.sql_seen(CLONE)
    assert "errors" not in out


@pytest.mark.parametrize(
    "variables, rows, quiet",
    [
        (BLOAT, 100, True),  # small table
        ({**BLOAT, "gtid_executed_compression_period": "1000"}, 900_000, True),  # compressing
        ({**BLOAT, "log_bin": "ON"}, 900_000, True),  # binlog on: table written at rotation
        ({**BLOAT, "log_bin": "ON", "log_replica_updates": "OFF"}, 900_000, False),
        (BLOAT, 900_000, False),
    ],
)
def test_bloat_conditions(variables, rows, quiet):
    out = tools.replication_status(_session(MYSQL8022, variables, [(GTID_TABLE, _table(rows))]))
    assert (not repl_rules.housekeeping_findings(out)) is quiet


def test_clone_failed_needs_recent_failure():
    for state, age, expect in (("Failed", 30, False), ("Completed", 1, False), ("Failed", 5, True)):
        s = _session(MYSQL84, {}, [(CLONE, _clone(state, age))])
        found = repl_rules.housekeeping_findings(tools.replication_status(s))
        assert ("clone_failed" in _ids(found)) is expect


def test_missing_privileges_degrade_to_a_note():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied to user for table")
    s = _session(MYSQL84, BLOAT, [(GTID_TABLE, denied), (CLONE, denied)])
    out = tools.replication_status(s)
    assert out["gtid_housekeeping"]["available"] is False
    assert "not readable" in out["clone"]["reason"]
    assert "errors" not in out  # a note, not an error
    assert repl_rules.housekeeping_findings(out) == []


def test_invisible_table_is_a_note():
    out = tools.replication_status(_session(MYSQL84, BLOAT, [(GTID_TABLE, [])]))
    assert out["gtid_housekeeping"]["available"] is False
    assert "privilege" in out["gtid_housekeeping"]["reason"]


def test_threshold_constant_and_clone_collector_shape():
    assert repl_rules.GTID_EXECUTED_ROWS_WARN > 0
    s = _session(MYSQL84, {}, [(CLONE, [])])
    assert gtid_housekeeping.clone_status(s) == {"available": True, "latest": None}
