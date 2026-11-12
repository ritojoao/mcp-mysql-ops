"""binlog_events against a live server with log_bin on (MySQL 8.4 and MariaDB 11.8)."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration

TABLE = "binlog_probe"


def test_binlog_events_window_redaction_and_hostile_file(root, root_settings, monitor_settings):
    with root.cursor() as c:
        c.execute(f"DROP TABLE IF EXISTS opsdb.{TABLE}")
        c.execute(f"CREATE TABLE opsdb.{TABLE} (id INT PRIMARY KEY, note VARCHAR(40))")
        c.execute(f"INSERT INTO opsdb.{TABLE} VALUES (1, 'hunter2-secret')")
        c.execute(f"UPDATE opsdb.{TABLE} SET note = 'other-secret-77' WHERE id = 1")
    with open_session(root_settings) as s:
        out = tools.binlog_events(s, limit=200)
        assert out["available"] is True, out
        assert out["log_file_is_current"] is True and out["file_count"] >= 1
        first = out["events"][0]
        assert first["event_type"] == "Format_desc" and first["position"] == 4
        assert 1 <= len(out["events"]) <= 200
        # the DDL statement text lives in Query events; literals must be redacted
        assert "hunter2-secret" not in str(out) and "other-secret-77" not in str(out)
        assert out["statement"].startswith("SHOW BINLOG EVENTS IN '")
        small = tools.binlog_events(s, position=4, limit=2)
        assert len(small["events"]) == 2
        if small.get("window_truncated"):
            assert small["next_position"] == small["events"][-1]["end_log_pos"]
            nxt = tools.binlog_events(s, position=small["next_position"], limit=2)
            assert nxt["available"] is True and nxt["events"][0]["position"] >= 4
        with pytest.raises(ValueError, match="SHOW BINARY LOGS"):
            tools.binlog_events(s, "binlog.000001'; DROP TABLE x; --")
        bad_pos = tools.binlog_events(s, position=5)
        # MySQL may refuse (error 1220) or return no event for a mid-event position; both are
        # structured answers, never an exception
        if bad_pos["available"]:
            assert bad_pos["events"] == [] or bad_pos["events"][0]["position"] >= 5
        else:
            assert "not the start of an event" in bad_pos["note"]
    with root.cursor() as c:
        c.execute(f"DROP TABLE IF EXISTS opsdb.{TABLE}")
    with open_session(monitor_settings) as s:
        res = tools.binlog_events(s, limit=5)
        # monitor holds REPLICATION CLIENT only: events may be refused, never an exception
        assert res["available"] is True or "REPLICATION" in res["note"]
