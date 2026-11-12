"""Engine and row-format findings: MySQL 8.4 and MariaDB 11.8 fakes, pure rules and the tools."""

from __future__ import annotations

import re
from dataclasses import replace

import pytest

from mcp_mysql_ops import advisor, tools
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import catalog
from tests.fakes import MARIADB118, MYSQL84, PROFILES, profile_session

TABLES = [
    {"TABLE_SCHEMA": "app", "TABLE_NAME": "a", "ENGINE": "InnoDB", "ROW_FORMAT": "Dynamic"},
    {"TABLE_SCHEMA": "app", "TABLE_NAME": "legacy", "ENGINE": "MyISAM", "ROW_FORMAT": "Fixed"},
    {"TABLE_SCHEMA": "app", "TABLE_NAME": "cache", "ENGINE": "MEMORY", "ROW_FORMAT": "Fixed"},
    {"TABLE_SCHEMA": "app", "TABLE_NAME": "old", "ENGINE": "InnoDB", "ROW_FORMAT": "Compact"},
    {"TABLE_SCHEMA": "app", "TABLE_NAME": "older", "ENGINE": "InnoDB", "ROW_FORMAT": "Redundant"},
    {"TABLE_SCHEMA": "mysql", "TABLE_NAME": "sysaria", "ENGINE": "Aria", "ROW_FORMAT": "Page"},
]
BINLOG = {"log_bin": "ON", "binlog_format": "ROW", "read_only": "1"}


def ids(rows, info=MYSQL84, binlog=BINLOG):
    return {f["id"]: f for f in advisor.engine_review_findings(rows, info, binlog)}


def test_all_three_findings_fire_on_mysql84():
    found = ids(TABLES)
    assert set(found) == {
        "schema_non_innodb_user_tables",
        "schema_old_row_format",
        "schema_myisam_with_replication",
    }
    assert found["schema_non_innodb_user_tables"]["severity"] == "warning"
    assert "app.legacy" in found["schema_non_innodb_user_tables"]["detail"]
    assert "sysaria" not in found["schema_non_innodb_user_tables"]["detail"]  # system schema
    assert "COMPACT/REDUNDANT" in found["schema_old_row_format"]["title"]
    assert "DYNAMIC" in found["schema_old_row_format"]["recommendation"]
    assert "replica" in found["schema_myisam_with_replication"]["detail"]


def test_mariadb_aria_user_table_warns_but_system_aria_is_silent():
    user_aria = [{"TABLE_SCHEMA": "app", "TABLE_NAME": "x", "ENGINE": "Aria", "ROW_FORMAT": "Page"}]
    assert ids(user_aria, MARIADB118)["schema_non_innodb_user_tables"]["severity"] == "warning"
    assert ids([TABLES[-1]], MARIADB118) == {}


def test_memory_archive_csv_only_is_info():
    rows = [
        {"TABLE_SCHEMA": "app", "TABLE_NAME": n, "ENGINE": e}
        for n, e in (("m", "MEMORY"), ("a", "ARCHIVE"), ("c", "CSV"))
    ]
    assert ids(rows, binlog=None)["schema_non_innodb_user_tables"]["severity"] == "info"


def test_row_format_rule_is_innodb_only_and_version_gated():
    old57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
    assert "schema_old_row_format" not in ids(TABLES, old57)
    assert "schema_old_row_format" in ids(TABLES, MARIADB118)
    myisam = [{"TABLE_SCHEMA": "a", "TABLE_NAME": "t", "ENGINE": "MyISAM", "ROW_FORMAT": "Compact"}]
    assert "schema_old_row_format" not in ids(myisam)


def test_replication_rule_needs_binlog():
    assert "schema_myisam_with_replication" not in ids(TABLES, binlog={"log_bin": "OFF"})
    assert "schema_myisam_with_replication" not in ids(TABLES, binlog=None)


def test_clean_schema_is_silent():
    assert ids([TABLES[0]]) == {}


def test_finding_names_are_bounded():
    rows = [{"TABLE_SCHEMA": "app", "TABLE_NAME": f"t{i}", "ENGINE": "MyISAM"} for i in range(500)]
    f = ids(rows)["schema_non_innodb_user_tables"]
    assert len(f["detail"]) < 400 and "495 more" in f["detail"]


def _session(base_id, info, rows):
    base = next(p for p in PROFILES if p.id == base_id)
    profile = replace(
        base, info=info, variables={**base.variables, "log_bin": "ON", "binlog_format": "ROW"}
    )
    s = profile_session(profile)
    pattern = re.compile(r"information_schema\.TABLES t\s+WHERE t\.TABLE_TYPE = 'BASE TABLE'", re.S)
    s.responses.insert(0, (pattern, lambda sql, args: rows))
    return s


@pytest.mark.parametrize(
    ("base_id", "info"),
    [("mysql-8.0.36", MYSQL84), ("mariadb-10.6.18", MARIADB118)],
    ids=["mysql-8.4", "mariadb-11.8"],
)
def test_schema_review_and_health_check_section(base_id, info):
    rows = [dict(r) for r in TABLES if r["TABLE_SCHEMA"] != "mysql"]
    report = tools.schema_review(_session(base_id, info, rows))
    got = {f["id"] for f in report["findings"]}
    assert "schema_non_innodb_user_tables" in got and "schema_myisam_with_replication" in got
    assert "by_engine" in report["tables_without_primary_key"]
    health = tools.health_check(
        _session(base_id, info, rows), budget_seconds=0, sections=["engine_review"]
    )
    assert "schema_old_row_format" in {f["id"] for f in health["findings"]}
    default = tools.health_check(_session(base_id, info, rows), budget_seconds=0)
    assert "engine_review" in {c["check"] for c in default["skipped_checks"]}


def test_catalog_has_the_codes():
    for code in (
        "schema_non_innodb_user_tables",
        "schema_old_row_format",
        "schema_myisam_with_replication",
    ):
        assert catalog.explain(code)["found"] is True
