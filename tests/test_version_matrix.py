"""Version-matrix contract tests: every tool against fake 5.7, 8.0.21, 8.0.36 and MariaDB 10.6.

The fake answers like the old server (missing tables raise 1146, missing columns 1054, new syntax
raises 1064). Each tool must not raise, must report missing areas as ``{available: false, reason}``
or ``skipped_checks`` and must send the SQL ``compat.py`` picks for that version.
"""

from __future__ import annotations

import json
import re
from typing import Any

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import check_read_only
from tests.fakes import PROFILES, VersionProfile, profile_session

DIGEST = "a" * 64

CALLS: dict[str, Any] = {
    "health_check": lambda s: tools.health_check(s, budget_seconds=0),
    "processlist": lambda s: tools.processlist(s),
    "lock_waits": lambda s: tools.lock_waits(s),
    "replication_status": lambda s: tools.replication_status(s),
    "error_log": lambda s: tools.error_log(s),
    "top_queries": lambda s: tools.top_queries(s),
    "explain_digest": lambda s: tools.explain_digest(s, DIGEST),
    "upgrade_check": lambda s: tools.upgrade_check(s),
    "access_check": lambda s: tools.access_check(s),
}


def _run(profile: VersionProfile, tool: str):
    s = profile_session(profile)
    return s, CALLS[tool](s)


def _walk(value: Any):
    """Yield every dict in a nested result."""
    if isinstance(value, dict):
        yield value
        for v in value.values():
            yield from _walk(v)
    elif isinstance(value, list):
        for v in value:
            yield from _walk(v)


@pytest.fixture(params=PROFILES, ids=lambda p: p.id)
def profile(request) -> VersionProfile:
    return request.param


@pytest.mark.parametrize("tool", list(CALLS))
def test_tool_survives_profile(profile, tool):
    s, result = _run(profile, tool)  # (a) no exception
    assert isinstance(result, dict)
    assert "Traceback" not in json.dumps(result, default=str)
    for node in _walk(result):  # (b) unavailable areas carry a reason
        if node.get("available") is False:
            assert node.get("reason"), node
    for item in result.get("skipped_checks", []):
        assert item.get("check") and item.get("reason"), item
    for sql, _ in s.queries:  # (d) the read-only guard accepts everything the tool sent
        check_read_only(sql)


def test_processlist_source(profile):
    s, _ = _run(profile, "processlist")
    expected = profile.info.processlist_source
    assert s.sql_seen(re.escape(expected) + r"\b")
    if expected == "information_schema.PROCESSLIST":
        assert not s.sql_seen(r"performance_schema\.processlist")
    else:
        assert not s.sql_seen(r"information_schema\.PROCESSLIST")


def test_lock_waits_source(profile):
    s, result = _run(profile, "lock_waits")
    if profile.info.lock_waits_source == "information_schema":
        assert s.sql_seen(r"INNODB_LOCK_WAITS")
        assert not s.sql_seen(r"performance_schema.data_lock")
        assert result["row_lock_source"] == "information_schema"
    else:
        assert s.sql_seen(r"data_lock_waits")
        assert not s.sql_seen(r"INNODB_LOCK")
        assert result["row_lock_source"] == "performance_schema"


def test_replication_syntax(profile):
    s, result = _run(profile, "replication_status")
    assert isinstance(result, dict)
    statements = s.sql_seen(r"^\s*SHOW\s+(ALL\s+)?(SLAVES?|REPLICAS?)\s+STATUS")
    assert statements
    info = profile.info
    if info.is_mariadb:
        assert any("SHOW ALL" in q for q in statements)
    elif not info.at_least(8, 0, 22):
        assert statements == ["SHOW SLAVE STATUS"]
        assert not s.sql_seen(r"SHOW\s+REPLICA")
    else:
        assert statements[0] == "SHOW REPLICA STATUS"
    assert not s.sql_seen(r"SHOW\s+BINARY\s+LOG\s+STATUS")  # 8.2+ only


def test_error_log_table(profile):
    s, result = _run(profile, "error_log")
    if profile.info.has_error_log_table:
        assert s.sql_seen(r"performance_schema\.error_log")
    else:
        assert result["available"] is False and result["reason"]
        assert not s.sql_seen(r"performance_schema\.error_log")


def test_upgrade_check_flavor(profile):
    _, result = _run(profile, "upgrade_check")
    if profile.info.is_mariadb:
        assert result["unsupported_target"] is True
        assert result["skipped_checks"]
    else:
        assert result["server"]["version"] == profile.info.version_str
        assert result["path"]


def test_session_timeout_variable(profile):
    s, result = _run(profile, "access_check")
    expected = "max_statement_time" if profile.info.is_mariadb else "max_execution_time"
    assert result["session"]["statement_timeout_variable"] == expected
    assert s.sql_seen(rf"@@session\.{expected}")


def test_health_check_report_shape(profile):
    s, result = _run(profile, "health_check")
    assert isinstance(result["findings"], list)
    assert result["overall"]
    for item in result["skipped_checks"]:
        assert item["reason"]
    if profile.info.lock_waits_source == "information_schema":
        assert not s.sql_seen(r"performance_schema.data_lock")


# --- semi-sync and managed platforms ---------------------------------------------------------

_BY_ID = {p.id: p for p in PROFILES}
_MANAGED_SKIPS = {
    "config_review.local_infile_on",
    "config_review.secure_file_priv_empty",
    "config_review.replica_not_read_only",
}


@pytest.mark.parametrize(
    "pid", ["mysql-8.0.36-semisync", "mysql-5.7.44-semisync", "mariadb-10.6.18-semisync"]
)
def test_semi_sync_block_in_replication_status(pid):
    s, result = _run(_BY_ID[pid], "replication_status")
    block = result["semi_sync"]
    assert block["enabled"] is True and block["status"] == "ON" and block["clients"] == 1
    assert block["timeout_ms"] == 10000 and block["wait_point"] == "AFTER_SYNC"
    assert s.sql_seen(r"SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'")


def test_semi_sync_absent_plugin_in_matrix(profile):
    if "semisync" in profile.id:
        return
    _, result = _run(profile, "replication_status")
    assert result["semi_sync"]["enabled"] is False


@pytest.mark.parametrize("pid", ["rds-mysql-8.0", "aurora-mysql-3"])
def test_managed_platform_detected_and_rules_skipped(pid):
    profile = _BY_ID[pid]
    s, report = _run(profile, "health_check")
    assert report["platform"]["managed"] is True
    assert report["platform"]["name"] == ("aurora" if pid.startswith("aurora") else "rds")
    assert report["server"]["platform"]["name"] == report["platform"]["name"]
    skipped = {i["check"]: i["reason"] for i in report["skipped_checks"]}
    for check in ("config_review.local_infile_on", "config_review.secure_file_priv_empty"):
        assert "managed platform" in skipped[check]
    finding_ids = {f["id"] for f in report["findings"]}
    assert not finding_ids & {"local_infile_on", "secure_file_priv_empty"}
    for sql, _ in s.queries:
        check_read_only(sql)


def test_managed_platform_config_review_and_server_info():
    s = profile_session(_BY_ID["rds-mysql-8.0"])
    review = tools.config_review(s)
    assert review["platform"]["name"] == "rds"
    assert {i["check"] for i in review["skipped_checks"]} >= {
        "config_review.local_infile_on",
        "config_review.secure_file_priv_empty",
    }
    assert "local_infile_on" not in review["checked_rules"]
    assert tools.server_info(profile_session(_BY_ID["aurora-mysql-3"]))["platform"]["name"] == (
        "aurora"
    )


def test_self_managed_profile_is_not_managed_and_still_reports_findings():
    s, report = _run(_BY_ID["mysql-8.0.36"], "health_check")
    assert report["platform"]["managed"] is False
    assert not {i["check"] for i in report["skipped_checks"]} & _MANAGED_SKIPS


def test_binlog_retention_hint_on_rds_is_text_only_advice():
    s, report = _run(_BY_ID["rds-mysql-8.0"], "health_check")
    # the expiry variables do not apply there, so the rule is skipped and the reason says where
    # the real setting is
    assert "binlog_never_purged" not in {f["id"] for f in report["findings"]}
    skipped = {i["check"]: i["reason"] for i in report["skipped_checks"]}
    assert "'binlog retention hours'" in skipped["config_review.binlog_retention"]
    assert "mysql.rds_show_configuration" in skipped["config_review.binlog_retention"]
    assert not s.sql_seen(r"rds_(set|show)_configuration")  # never called


@pytest.mark.parametrize(
    ("version", "comment", "legacy"),
    [
        ("5.7.44", "", True),
        ("10.5.25-MariaDB", "", True),
        ("10.6.18-MariaDB", "", False),
        ("8.0.36", "", False),
        ("8.4.3", "", False),
    ],
)
def test_binlog_never_purged_advice_names_variable_that_exists(version, comment, legacy):
    from mcp_mysql_ops.compat import parse_version
    from mcp_mysql_ops.rules.config import run_config_rules

    variables = {
        "log_bin": "ON",
        "innodb_buffer_pool_size": str(8 << 30),
        "expire_logs_days": "0",
    }
    if not legacy:
        variables["binlog_expire_logs_seconds"] = "0"
    findings, _ = run_config_rules(variables, {}, parse_version(version, comment))
    found = [f for f in findings if f["id"] == "binlog_never_purged"]
    assert found
    text = found[0]["recommendation"]
    if legacy:
        assert "expire_logs_days" in text
        assert "binlog_expire_logs_seconds" not in text
        assert "binlog_expire_logs_seconds" not in found[0]["detail"]
    else:
        assert "binlog_expire_logs_seconds" in text
