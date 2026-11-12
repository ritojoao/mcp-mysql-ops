"""Round 31 features against a live server: TLS posture inputs, session defaults and, on MySQL,
the GTID table and clone status blocks of replication_status."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def test_config_review_session_defaults_live(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.config_review(s)
    block = out["session_defaults"]
    assert block["sql_mode"] is not None and block["time_zone"]
    tz = block["time_zone_tables"]
    assert "available" in tz, tz
    if tz["available"]:
        assert tz["count"] >= 0
    else:
        assert tz.get("reason")
    ids = {f["id"] for f in out["findings"]}
    # a stock container ships empty zone tables and a latin1 or utf8mb4 default: both are info only
    for code in ("tz_tables_not_loaded", "charset_server_non_default"):
        if code in ids:
            assert next(f for f in out["findings"] if f["id"] == code)["severity"] == "info"


def test_tls_rules_use_existing_status_counter(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.config_review(s)
    ids = {f["id"] for f in out["findings"]}
    # the container's certificate is valid (or TLS is off): never expired
    assert "tls_cert_expired" not in ids


def test_replication_status_gtid_and_clone_live(monitor_settings):
    with open_session(monitor_settings) as s:
        info = s.info
        out = tools.replication_status(s)
    if info.is_mariadb:
        assert "gtid_housekeeping" not in out and "clone" not in out
        return
    g = out["gtid_housekeeping"]
    assert "available" in g, g
    if g["available"]:
        assert g["rows_estimate"] is None or g["rows_estimate"] >= 0
    if info.at_least(8, 0, 17):
        assert "available" in out["clone"], out["clone"]
    assert "gtid_executed_table_bloat" not in {f["id"] for f in out.get("findings", [])}
