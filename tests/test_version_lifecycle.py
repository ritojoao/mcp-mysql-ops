"""Version lifecycle: support_status table, server_info, config_review and health_check."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.compat import ServerInfo, parse_version, support_status
from mcp_mysql_ops.rules import catalog
from tests.fakes import _COMMON_VARS, VersionProfile, profile_session


@pytest.mark.parametrize(
    ("version", "comment", "expected"),
    [
        ("5.7.44-log", "", "eol"),
        ("8.0.36", "", "eol"),
        ("8.4.3", "", "lts"),
        ("9.0.1", "", "innovation"),
        ("9.5.0", "", "innovation"),
        ("5.6.51", "", "eol"),
        ("10.4.32-MariaDB", "", "eol"),
        ("10.5.25-MariaDB", "", "eol"),
        ("10.6.18-MariaDB", "", "lts"),
        ("10.11.9-MariaDB", "", "lts"),
        ("11.4.3-MariaDB", "", "lts"),
        ("11.8.2-MariaDB-ubu2404", "", "lts"),
        ("11.2.5-MariaDB", "", "innovation"),
        ("5.5.5-10.6.18-MariaDB", "", "lts"),
        ("8.2.0", "", "unknown"),
    ],
)
def test_support_status_table(version, comment, expected):
    assert support_status(parse_version(version, comment))["status"] == expected


def test_version_gates_on_9x():
    info = parse_version("9.0.1")
    assert info.at_least(8, 4) and info.at_least(8, 0, 22) and info.at_least(9, 0)
    assert not info.at_least(9, 1)
    assert info.binlog_status_sql()[0] == "SHOW BINARY LOG STATUS"
    assert info.replica_status_sql()[0] == "SHOW REPLICA STATUS"
    assert info.has_applier_tables and info.has_error_log_table
    assert info.processlist_source == "performance_schema.processlist"


def _session(raw: str, info: ServerInfo):
    variables = {
        **_COMMON_VARS,
        "version": raw,
        "log_bin": "ON",
        "binlog_expire_logs_seconds": "604800",
    }
    return profile_session(VersionProfile(f"test-{raw}", info, variables))


def _ids(report):
    return {f["id"] for f in report["findings"]}


def test_mysql_9_innovation_in_server_info_config_review_and_health():
    s = _session("9.0.1", ServerInfo("mysql", (9, 0, 1), "9.0.1"))
    assert tools.server_info(s)["support_status"]["status"] == "innovation"
    cfg = tools.config_review(s)
    assert "version_innovation" in _ids(cfg) and "version_eol" not in _ids(cfg)
    assert "version_lifecycle" in cfg["checked_rules"]
    # removed variables are not reported as missing or misconfigured on 9.x
    assert not any("query_cache" in f["id"] for f in cfg["findings"])
    health = tools.health_check(s, budget_seconds=0)
    assert "version_innovation" in _ids(health)
    f = next(f for f in cfg["findings"] if f["id"] == "version_innovation")
    assert f["severity"] == "info"


def test_mysql_57_eol_warns():
    s = _session("5.7.44", ServerInfo("mysql", (5, 7, 44), "5.7.44"))
    assert tools.server_info(s)["support_status"]["status"] == "eol"
    cfg = tools.config_review(s)
    f = next(f for f in cfg["findings"] if f["id"] == "version_eol")
    assert f["severity"] == "warning"
    assert "version_eol" in _ids(tools.health_check(s, budget_seconds=0))


def test_lts_series_has_no_lifecycle_finding():
    s = _session("8.4.3", ServerInfo("mysql", (8, 4, 3), "8.4.3"))
    assert tools.server_info(s)["support_status"]["status"] == "lts"
    assert not _ids(tools.config_review(s)) & {"version_eol", "version_innovation"}


def test_codes_registered():
    assert catalog.CATALOG["version_eol"]["default_severity"] == "warning"
    assert catalog.CATALOG["version_innovation"]["default_severity"] == "info"
