"""Round 11 integration: heartbeat-table lag and health_check sections on a real server."""

from __future__ import annotations

import dataclasses

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def _heartbeat_table(root, lag_seconds: int) -> None:
    # pt-heartbeat layout: ts is VARCHAR(26) holding an ISO-8601 UTC timestamp
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.heartbeat")
        c.execute(
            "CREATE TABLE opsdb.heartbeat (ts VARCHAR(26) NOT NULL, "
            "server_id INT UNSIGNED NOT NULL PRIMARY KEY) ENGINE=InnoDB"
        )
        c.execute(
            "INSERT INTO opsdb.heartbeat VALUES "
            "(DATE_FORMAT(UTC_TIMESTAMP(6) - INTERVAL %s SECOND, "
            "'%%Y-%%m-%%dT%%H:%%i:%%s.%%f'), 1)",
            [lag_seconds],
        )


def test_heartbeat_lag_end_to_end(root, monitor_settings):
    _heartbeat_table(root, 45)
    try:
        cfg = dataclasses.replace(monitor_settings, heartbeat_table="opsdb.heartbeat")
        with open_session(cfg) as s:
            rep = tools.replication_status(s)
            report = tools.health_check(s, sections=["variables", "replication"])
        rows = rep["heartbeat"]["rows"]
        assert [r["server_id"] for r in rows] == [1]
        assert 44 <= rows[0]["lag_seconds"] <= 60
        ids = {f["id"] for f in report["findings"]}
        assert "heartbeat_lag" in ids
        assert report["timings"].keys() == {"variables", "replication"}
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.heartbeat")


def test_heartbeat_missing_table_is_skipped_not_fatal(root, monitor_settings):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.heartbeat")
    cfg = dataclasses.replace(monitor_settings, heartbeat_table="opsdb.heartbeat")
    with open_session(cfg) as s:
        rep = tools.replication_status(s)
        report = tools.health_check(s, sections=["variables", "replication"])
    assert "heartbeat" not in rep and "heartbeat" in rep["errors"]
    assert any(c["check"] == "replication.heartbeat" for c in report["skipped_checks"])


def test_health_check_min_severity_keeps_counts(monitor_settings):
    with open_session(monitor_settings) as s:
        full = tools.health_check(s)
    with open_session(monitor_settings) as s:
        cut = tools.health_check(s, min_severity="critical")
    assert cut["min_severity"] == "critical"
    assert all(f["severity"] == "critical" for f in cut["findings"])
    assert cut["counts_by_severity"]["critical"] == full["counts_by_severity"]["critical"]
