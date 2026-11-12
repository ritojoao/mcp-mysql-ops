"""Encryption at rest and keyring posture: version gating, severities, health_check unchanged."""

from __future__ import annotations

from dataclasses import replace

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.collectors.schema import encrypted_tables_report
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import config as config_rules
from tests.fakes import (
    MARIADB118,
    MYSQL57,
    MYSQL84,
    PROFILES,
    FakeSession,
    profile_session,
)

MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")


def _plugins(*names, components=None, available=True):
    return {
        "available": available,
        "plugins": [{"name": n, "status": "ACTIVE"} for n in names],
        "components": components,
    }


def _enc(count):
    return {"available": True, "count": count, "truncated": False, "source": "t"}


def _run(variables, info, plugins=None, encryption=None):
    findings, checked = advisor.run_config_rules(
        variables, {}, info, None, None, None, None, plugins, encryption
    )
    return {f["id"]: f for f in findings if f["id"].startswith("encryption_")}, checked


MYSQL8_OFF = {
    "default_table_encryption": "OFF",
    "binlog_encryption": "OFF",
    "innodb_redo_log_encrypt": "OFF",
    "innodb_undo_log_encrypt": "OFF",
    "log_bin": "ON",
}
MARIA_OFF = {
    "innodb_encrypt_tables": "OFF",
    "innodb_encrypt_log": "OFF",
    "encrypt_binlog": "OFF",
    "log_bin": "ON",
}


def test_mysql84_keyring_loaded_but_everything_off():
    found, checked = _run(MYSQL8_OFF, MYSQL84, _plugins(), None)
    assert found == {}  # keyring component not loaded and no encrypted tables: nothing to say
    found, checked = _run(
        MYSQL8_OFF, MYSQL84, _plugins(components=["file://component_keyring_file"])
    )
    assert set(found) == {
        "encryption_default_off_with_keyring",
        "encryption_key_in_file",
        "encryption_logs_unencrypted",
    }
    found, _ = _run(
        MYSQL8_OFF, MYSQL84, _plugins(components=["file://component_keyring_file"]), _enc(0)
    )
    assert found["encryption_logs_unencrypted"]["severity"] == "info"
    found, _ = _run(
        MYSQL8_OFF, MYSQL84, _plugins(components=["file://component_keyring_file"]), _enc(3)
    )
    assert found["encryption_logs_unencrypted"]["severity"] == "warning"
    assert "binlog_encryption" in found["encryption_logs_unencrypted"]["detail"]


def test_mysql84_encrypted_tables_without_keyring_is_a_warning():
    found, _ = _run(MYSQL8_OFF, MYSQL84, _plugins(components=[]), _enc(2))
    assert found["encryption_keyring_missing"]["severity"] == "warning"


def test_unreadable_components_never_claim_the_keyring_is_missing():
    found, checked = _run(MYSQL8_OFF, MYSQL84, _plugins(components=None), _enc(2))
    assert "encryption_keyring_missing" not in found
    assert "encryption_keyring_missing" not in checked


def test_mysql57_has_only_the_plugin_rules():
    v = {"default_table_encryption": "OFF", "binlog_encryption": "OFF"}  # cannot exist on 5.7
    found, checked = _run(v, MYSQL57, _plugins("keyring_file"), _enc(1))
    assert set(found) == {"encryption_key_in_file"}
    assert "encryption_default_off_with_keyring" not in checked
    assert "encryption_logs_unencrypted" not in checked
    found, _ = _run({}, MYSQL57, _plugins("INNODB_TABLES"), _enc(1))
    assert set(found) == {"encryption_keyring_missing"}


@pytest.mark.parametrize("info", [MARIADB106, MARIADB118], ids=["mariadb106", "mariadb118"])
def test_mariadb_variables_and_key_plugin(info):
    found, _ = _run(MARIA_OFF, info, _plugins("file_key_management"), _enc(4))
    assert set(found) == {
        "encryption_default_off_with_keyring",
        "encryption_logs_unencrypted",
        "encryption_key_in_file",
    }
    assert "innodb_encrypt_log" in found["encryption_logs_unencrypted"]["detail"]
    assert found["encryption_logs_unencrypted"]["severity"] == "warning"
    found, _ = _run(MARIA_OFF, info, _plugins("InnoDB"), _enc(4))
    assert set(found) == {"encryption_keyring_missing", "encryption_logs_unencrypted"}
    on = {
        **MARIA_OFF,
        "innodb_encrypt_tables": "FORCE",
        "innodb_encrypt_log": "ON",
        "encrypt_binlog": "ON",
    }
    found, _ = _run(on, info, _plugins("hashicorp_key_management"), _enc(4))
    assert found == {}


def test_binlog_variable_is_ignored_when_the_binary_log_is_off():
    v = {
        **MYSQL8_OFF,
        "log_bin": "OFF",
        "innodb_redo_log_encrypt": "ON",
        "innodb_undo_log_encrypt": "ON",
    }
    found, _ = _run(v, MYSQL84, _plugins(components=["file://component_keyring_file"]), _enc(1))
    assert "encryption_logs_unencrypted" not in found


def test_never_critical():
    for sev in (
        c["default_severity"]
        for k, c in __import__("mcp_mysql_ops.rules.catalog", fromlist=["CATALOG"]).CATALOG.items()
        if k.startswith("encryption_")
    ):
        assert sev in ("info", "warning")


def test_rules_skip_without_inventory_so_health_check_style_runs_are_unchanged():
    found, checked = _run(MYSQL8_OFF, MYSQL84, None, None)
    assert found == {}
    assert not [c for c in checked if c.startswith("encryption_")]


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB106, MARIADB118])
def test_collector_picks_the_source_by_flavor(info):
    s = FakeSession(info, [(r"COUNT\(\*\) AS n", [{"n": 7}])])
    rep = encrypted_tables_report(s)
    assert rep["available"] and rep["count"] == 7
    sql = s.queries[0][0]
    if info.is_mariadb:
        assert "INNODB_TABLESPACES_ENCRYPTION" in sql and "ENCRYPTION_SCHEME > 0" in sql
    else:
        assert "CREATE_OPTIONS" in sql
    assert "LIMIT 20000" in sql


def test_collector_fails_soft_and_gates_old_versions():
    denied = pymysql.err.OperationalError(1142, "SELECT command denied to user")
    s = FakeSession(MYSQL84, [(r"COUNT\(\*\) AS n", denied)])
    rep = encrypted_tables_report(s)
    assert rep["available"] is False and "denied" in rep["reason"]
    old = ServerInfo("mysql", (5, 7, 8), "5.7.8")
    rep = encrypted_tables_report(FakeSession(old))
    assert rep["available"] is False and "5.7.11" in rep["reason"]
    assert encrypted_tables_report(FakeSession(MYSQL84))["available"] is False  # empty answer


def test_config_review_reports_the_count_and_findings():
    base = next(p for p in PROFILES if p.id == "mysql-8.0.36")
    s = profile_session(replace(base, variables={**base.variables, **MYSQL8_OFF}))
    scripted = [
        (r"COUNT\(\*\) AS n", [{"n": 2}]),
        (r"information_schema\.PLUGINS", [{"name": "InnoDB", "status": "ACTIVE"}]),
        (r"FROM mysql\.component", []),
    ]
    import re

    s.responses = [(re.compile(p, re.S | re.I), a) for p, a in scripted] + s.responses
    rep = tools.config_review(s)
    assert rep["encryption_at_rest"]["count"] == 2
    ids = {f["id"] for f in rep["findings"]}
    assert "encryption_keyring_missing" in ids


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p.id)
def test_health_check_is_unchanged_on_a_fake_without_encryption_variables(profile, monkeypatch):
    for name in ("default_table_encryption", "binlog_encryption", "innodb_encrypt_tables"):
        assert name not in profile.variables
    with_rules = tools.health_check(profile_session(profile), budget_seconds=0)
    monkeypatch.setattr(config_rules, "ENCRYPTION_RULES", ())
    without = tools.health_check(profile_session(profile), budget_seconds=0)
    for key in ("findings", "counts_by_severity", "overall", "skipped_checks"):
        assert with_rules[key] == without[key]
    assert not [f for f in with_rules["findings"] if f["id"].startswith("encryption_")]
