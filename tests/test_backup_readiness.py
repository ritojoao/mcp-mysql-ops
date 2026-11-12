"""backup_readiness: recoverability signals and findings on MySQL 5.7, 8.4 and MariaDB."""

from __future__ import annotations

from typing import Any

import pymysql
import pytest

from mcp_mysql_ops import advisor, tools
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

DAY = 86400
LOGS = [
    {"Log_name": "bin.000001", "File_size": 1048576},
    {"Log_name": "bin.000002", "File_size": 2097152},
]


def session(info, variables, logs: Any = LOGS, replica_rows=None, log_status=False):
    def show_vars(sql, args):
        wanted = {str(a).lower() for a in args or ()}
        return [
            {"Variable_name": k, "Value": v}
            for k, v in variables.items()
            if not wanted or k.lower() in wanted
        ]

    return FakeSession(
        info,
        [
            (r"^\s*SHOW\s+GLOBAL\s+VARIABLES", show_vars),
            (r"^\s*SHOW\s+BINARY\s+LOGS", logs),
            (r"^\s*SHOW\s+(ALL\s+)?(SLAVES?|REPLICAS?)\s+STATUS", replica_rows or []),
            (r"^\s*SHOW\s+(REPLICAS|(SLAVE|REPLICA)\s+HOSTS)", []),
            (r"^\s*SHOW\s+(MASTER|BINARY\s+LOG|BINLOG)\s+STATUS", []),
            (
                r"information_schema\.TABLES.*log_status",
                [{"TABLE_NAME": "log_status"}] * log_status,
            ),
        ],
    )


MYSQL84_VARS = {
    "log_bin": "ON",
    "binlog_expire_logs_seconds": str(7 * DAY),
    "expire_logs_days": "0",
    "sync_binlog": "1",
    "innodb_flush_log_at_trx_commit": "1",
    "gtid_mode": "ON",
    "binlog_format": "ROW",
    "read_only": "OFF",
    "super_read_only": "OFF",
    "version_comment": "MySQL Community Server - GPL",
}
MYSQL57_VARS = {
    "log_bin": "ON",
    "expire_logs_days": "1",
    "sync_binlog": "0",
    "innodb_flush_log_at_trx_commit": "2",
    "gtid_mode": "OFF",
    "binlog_format": "MIXED",
    "read_only": "OFF",
    "version_comment": "MySQL Community Server (GPL)",
}
MARIADB_VARS = {
    "log_bin": "ON",
    "binlog_expire_logs_seconds": str(2 * DAY),
    "expire_logs_days": "0",
    "sync_binlog": "1",
    "innodb_flush_log_at_trx_commit": "1",
    "binlog_format": "MIXED",
    "read_only": "OFF",
    "version_comment": "mariadb.org binary distribution",
}


def ids(report):
    return {f["id"] for f in report["findings"]}


def test_mysql84_healthy_has_no_findings_and_reports_signals():
    report = tools.backup_readiness(session(MYSQL84, MYSQL84_VARS, log_status=True))
    assert report["findings"] == []
    assert report["log_bin"] is True
    assert report["retention"] == {
        "days": 7.0,
        "variable": "binlog_expire_logs_seconds",
        "auto_purge": True,
    }
    assert report["binlog_files"]["count"] == 2
    assert report["binlog_files"]["oldest"] == "bin.000001"
    assert report["binlog_files"]["span_days"] is None
    assert report["backup_lock"]["available"] is True
    assert "performance_schema.log_status" in report["backup_lock"]["mechanisms"]
    assert report["backup_source"]["replica"] is False


def test_mysql57_fires_retention_format_durability_gtid_and_lock():
    report = tools.backup_readiness(session(MYSQL57, MYSQL57_VARS))
    assert ids(report) == {
        "backup_retention_short",
        "backup_binlog_format_not_row",
        "sync_binlog_not_durable",
        "innodb_flush_log_not_durable",
        "backup_gtid_off",
        "backup_lock_unavailable",
    }
    assert report["retention"]["variable"] == "expire_logs_days"
    assert report["retention"]["days"] == 1.0


def test_mysql57_percona_backup_locks_are_a_lock_mechanism():
    variables = {**MYSQL57_VARS, "have_backup_locks": "YES", "version_comment": "Percona Server"}
    report = tools.backup_readiness(session(MYSQL57, variables))
    assert report["backup_lock"]["mechanisms"] == ["LOCK TABLES FOR BACKUP (Percona Server)"]
    assert report["backup_lock"]["percona"] is True
    assert "backup_lock_unavailable" not in ids(report)


def test_mariadb_retention_format_and_backup_stage_without_gtid_mode_finding():
    report = tools.backup_readiness(session(MARIADB118, MARIADB_VARS))
    assert ids(report) == {"backup_retention_short", "backup_binlog_format_not_row"}
    assert report["backup_lock"]["mechanisms"] == ["BACKUP STAGE"]


def test_no_binlog_means_no_point_in_time_recovery():
    variables = {**MYSQL84_VARS, "log_bin": "OFF"}
    s = session(MYSQL84, variables, logs=pymysql.err.OperationalError(1381, "no binary logging"))
    report = tools.backup_readiness(s)
    assert ids(report) == {"backup_no_pitr"}
    assert not s.sql_seen(r"SHOW BINARY LOGS")  # not even asked when log_bin is OFF
    assert "binlog_files" not in report


def test_expire_zero_means_no_auto_purge_and_no_retention_finding():
    variables = {**MYSQL84_VARS, "binlog_expire_logs_seconds": "0", "expire_logs_days": "0"}
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["retention"]["auto_purge"] is False
    assert "backup_retention_short" not in ids(report)


def test_seconds_wins_over_days_and_exactly_three_days_is_enough():
    variables = {
        **MYSQL84_VARS,
        "binlog_expire_logs_seconds": str(3 * DAY),
        "expire_logs_days": "1",
    }
    report = tools.backup_readiness(session(MYSQL84, variables))
    assert report["retention"]["variable"] == "binlog_expire_logs_seconds"
    assert "backup_retention_short" not in ids(report)


def test_missing_privilege_on_binary_logs_fails_soft():
    denied = pymysql.err.OperationalError(1227, "Access denied; you need REPLICATION CLIENT")
    report = tools.backup_readiness(session(MYSQL84, MYSQL84_VARS, logs=denied))
    assert report["binlog_files"]["available"] is False
    assert "REPLICATION CLIENT" in report["binlog_files"]["reason"]
    assert report["findings"] == [] and report["log_bin"] is True


def test_other_binary_log_error_is_listed_in_skipped_checks():
    boom = pymysql.err.OperationalError(2013, "lost connection")
    report = tools.backup_readiness(session(MYSQL84, MYSQL84_VARS, logs=boom))
    assert [c["check"] for c in report["skipped_checks"]] == ["backup_readiness.binlog_files"]


def test_unreadable_log_bin_gives_no_finding():
    variables = {k: v for k, v in MYSQL84_VARS.items() if k != "log_bin"}
    assert tools.backup_readiness(session(MYSQL84, variables))["log_bin"] is None
    assert advisor.backup_findings({"log_bin": None}) == []


def test_replica_is_reported_as_backup_source():
    row = {"Replica_IO_Running": "Yes", "Replica_SQL_Running": "Yes", "Source_Host": "src"}
    variables = {**MYSQL84_VARS, "super_read_only": "ON", "log_replica_updates": "ON"}
    report = tools.backup_readiness(session(MYSQL84, variables, replica_rows=[row]))
    source = report["backup_source"]
    assert source["replica"] is True and source["read_only"] is True
    assert source["log_replica_updates"] is True


def test_only_show_and_select_statements_run():
    s = session(MYSQL84, MYSQL84_VARS, log_status=True)
    tools.backup_readiness(s)
    assert s.queries
    for sql, _ in s.queries:
        assert sql.lstrip().upper().startswith(("SHOW", "SELECT"))


def test_every_finding_code_is_in_the_catalog():
    from mcp_mysql_ops.rules import catalog

    for code in (
        "backup_no_pitr",
        "backup_retention_short",
        "backup_binlog_format_not_row",
        "backup_gtid_off",
        "backup_lock_unavailable",
    ):
        assert code in catalog.CATALOG


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB118], ids=["5.7", "8.4", "mariadb"])
def test_health_check_has_a_backup_section(info):
    variables = {"57": MYSQL57_VARS, "84": MYSQL84_VARS}.get(
        f"{info.version[0]}{info.version[1]}", MARIADB_VARS
    )
    variables = {**variables, "max_connections": "151", "performance_schema": "ON"}
    s = session(info, variables)
    report = tools.health_check(s, sections=["variables", "replication", "backup"])
    assert "backup" in report["timings"]
    fired = {f["id"] for f in report["findings"]}
    assert ("backup_retention_short" in fired) == (info is not MYSQL84)


def test_health_check_reports_a_disabled_binlog_once():
    variables = {**MYSQL84_VARS, "log_bin": "OFF", "max_connections": "151"}
    s = session(MYSQL84, variables, logs=pymysql.err.OperationalError(1381, "no binary logging"))
    report = tools.health_check(s, sections=["variables", "backup"])
    fired = [f["id"] for f in report["findings"]]
    assert fired.count("binlog_disabled") == 1
    assert "backup_no_pitr" not in fired
    alone = tools.backup_readiness(s)
    assert ids(alone) == {"backup_no_pitr"}
