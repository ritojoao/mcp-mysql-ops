"""slow_log against a real mysql.slow_log.

scripts/test-docker.sh starts the throwaway server with --slow-query-log=ON --log-output=TABLE
--long-query-time=0 (container flags, never SET GLOBAL from the product).
"""

from __future__ import annotations

import json

import pytest

from mcp_mysql_ops import server, tools

pytestmark = pytest.mark.integration

SECRET_A = "slowlog-secret-alpha"
SECRET_B = "slowlog-secret-bravo"


def _run(settings, fn, **kw):
    server.set_settings(settings)
    try:
        return server.run(fn, **kw)
    finally:
        server.set_settings(None)


def _variables(root) -> dict:
    with root.cursor() as c:
        c.execute(
            "SELECT @@global.log_output AS o, @@global.slow_query_log AS s, "
            "@@global.long_query_time AS t"
        )
        return c.fetchone()


@pytest.fixture
def table_log(root):
    v = _variables(root)
    if "TABLE" not in str(v["o"]).upper() or str(v["s"]).upper() not in ("1", "ON"):
        pytest.skip("server was not started with the slow log flags of scripts/test-docker.sh")
    return v


def test_slow_log_returns_grouped_redacted_entries(root, root_settings, table_log):
    with root.cursor() as c:
        for secret in (SECRET_A, SECRET_B, SECRET_A):
            c.execute(f"SELECT COUNT(*) AS n FROM opsdb.orders WHERE customer = '{secret}'")
            c.fetchall()
    out = _run(root_settings, tools.slow_log, limit=500, since_minutes=10)
    assert out["available"] is True, out
    assert out["long_query_time"] is not None and float(out["long_query_time"]) == 0.0
    assert out["returned"] > 0 and out["entries"]
    blob = json.dumps(out, default=str)
    assert SECRET_A not in blob and SECRET_B not in blob
    ours = [
        g
        for g in out["statements"]
        if "opsdb" in g["statement"] and "customer" in g["statement"] and "COUNT" in g["statement"]
    ]
    assert len(ours) == 1, ours  # three runs, two literals: one group
    assert ours[0]["count"] >= 3
    assert "?" in ours[0]["statement"]
    assert {"total_query_time_s", "max_query_time_s", "examined_per_sent"} <= set(ours[0])
    assert all("statement" not in e for e in out["entries"])


def test_slow_log_unavailable_with_advice_when_log_output_is_file(root, root_settings, table_log):
    """Test setup only: root flips log_output to FILE and restores it; the tool never SETs."""
    original = str(table_log["o"])
    try:
        with root.cursor() as c:
            c.execute("SET GLOBAL log_output = 'FILE'")
        out = _run(root_settings, tools.slow_log, limit=5)
        assert out["available"] is False
        assert "FILE" in out["reason"]
        assert "log_output" in out["advice"]
        assert out["log_output"] == "FILE"
    finally:
        with root.cursor() as c:
            c.execute(f"SET GLOBAL log_output = '{original}'")
    assert str(_variables(root)["o"]) == original
