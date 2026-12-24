"""Fixes to backup_readiness. RDS and Aurora are tested with mocked rows only."""

from __future__ import annotations

import re
from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from tests.fakes import MARIADB118, MYSQL84, FakeSession
from tests.test_backup_readiness import MARIADB_VARS, MYSQL84_VARS, ids, session

NO_BINLOG = pymysql.err.OperationalError(1381, "no binary logging")
RDS = {"basedir": "/rdsdbbin/mysql-8.4.3.R1/"}
AURORA = {"aurora_version": "3.07.1", "basedir": "/rdsdbbin/oscar/"}


def test_auto_purge_off_means_nothing_is_purged():
    variables = {
        **MYSQL84_VARS,
        "binlog_expire_logs_seconds": "600",
        "binlog_expire_logs_auto_purge": "OFF",
    }
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["retention"] == {
        "days": None,
        "variable": "binlog_expire_logs_auto_purge",
        "auto_purge": False,
    }
    assert "backup_retention_short" not in ids(report)


def test_auto_purge_on_keeps_the_expiry_setting():
    variables = {**MYSQL84_VARS, "binlog_expire_logs_auto_purge": "ON"}
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["retention"]["days"] == 7.0 and report["retention"]["auto_purge"] is True


@pytest.mark.parametrize(("platform_vars", "name"), [(RDS, "rds"), (AURORA, "aurora")])
def test_rds_and_aurora_retention_is_not_judged(platform_vars, name):
    variables = {**MYSQL84_VARS, **platform_vars, "binlog_expire_logs_seconds": "600"}
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["platform"] == name
    retention = report["retention"]
    assert retention["days"] is None and retention["auto_purge"] is None
    assert retention["variable"] is None
    assert "cannot see" in retention["note"] and "rds_show_configuration" in retention["note"]
    assert "backup_retention_short" not in ids(report)
    assert [c["check"] for c in report["skipped_checks"]] == ["backup_readiness.retention"]


def test_aurora_without_binlog_is_not_told_pitr_is_impossible():
    variables = {**MYSQL84_VARS, **AURORA, "log_bin": "OFF"}
    report = tools.backup_readiness(session(MYSQL84, variables, logs=NO_BINLOG))
    assert ids(report) == set()
    (skipped,) = report["skipped_checks"]
    assert skipped["check"] == "backup_readiness.pitr"
    assert "cannot see" in skipped["reason"]
    assert advisor.backup_findings(report) == []  # the health_check path


def test_rds_without_binlog_still_reports_no_pitr():
    variables = {**MYSQL84_VARS, **RDS, "log_bin": "OFF"}
    report = tools.backup_readiness(session(MYSQL84, variables, logs=NO_BINLOG))
    assert ids(report) == {"backup_no_pitr"}


def mariadb(needed: str, connected: Any) -> FakeSession:
    variables = {**MARIADB_VARS, "slave_connections_needed_for_purge": needed}
    s = session(MARIADB118, variables)
    status = (
        connected
        if isinstance(connected, Exception)
        else [{"Variable_name": "Slaves_connected", "Value": connected}]
    )
    s.responses.insert(0, (re.compile(r"^\s*SHOW\s+GLOBAL\s+STATUS", re.I), status))
    return s


def test_mariadb_purge_held_back_without_enough_replicas():
    report = tools.backup_readiness(mariadb("1", "0"))
    retention = report["retention"]
    assert retention["auto_purge"] is False and retention["days"] == 2.0
    assert "slave_connections_needed_for_purge = 1" in retention["note"]
    (short,) = [f for f in report["findings"] if f["id"] == "backup_retention_short"]
    assert "held back" in str(short) and "keeps binary logs" not in str(short)


@pytest.mark.parametrize(("needed", "connected"), [("0", "0"), ("1", "1")])
def test_mariadb_purge_not_held_back(needed, connected):
    report = tools.backup_readiness(mariadb(needed, connected))
    assert report["retention"]["auto_purge"] is True
    assert "backup_retention_short" in ids(report)


def test_mariadb_unreadable_replica_count_leaves_auto_purge_unknown():
    boom = pymysql.err.OperationalError(2013, "lost connection")
    report = tools.backup_readiness(mariadb("1", boom))
    assert report["retention"]["auto_purge"] is None
    checks = [c["check"] for c in report["skipped_checks"]]
    assert checks == ["backup_readiness.connected_replicas"]


def test_read_only_without_super_read_only_is_read_only():
    variables = {**MYSQL84_VARS, "read_only": "ON", "super_read_only": "OFF"}
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["backup_source"]["read_only"] is True
