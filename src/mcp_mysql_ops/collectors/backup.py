"""Recoverability signals for backup_readiness. Strictly SHOW and SELECT; every part fails soft."""

from __future__ import annotations

from typing import Any

import pymysql

from ..compat import PLATFORM_VARIABLES, detect_platform
from ..db import Session
from ..rules._core import _is_on, _to_float
from ._common import _ACCESS_DENIED, fmt_bytes
from .replication import _NO_BINLOG, binlog_files

BACKUP_VARIABLES = (
    "log_bin",
    "binlog_expire_logs_seconds",
    "expire_logs_days",
    "binlog_expire_logs_auto_purge",  # MySQL 8.0.29+
    "slave_connections_needed_for_purge",  # MariaDB 11.4+
    "sync_binlog",
    "innodb_flush_log_at_trx_commit",
    "gtid_mode",
    "binlog_format",
    "log_replica_updates",
    "log_slave_updates",
    "read_only",
    "super_read_only",
    "have_backup_locks",  # Percona Server 5.7
    *PLATFORM_VARIABLES,  # includes version_comment
)
DAY_SECONDS = 86400
# RDS and Aurora purge by their own setting, not by the server's expiry variables.
_RDS_PLATFORMS = ("rds", "aurora")
RDS_RETENTION_NOTE = (
    "managed platform: binary log retention is set by 'binlog retention hours', which this tool "
    "cannot see; the server's expiry variables do not reflect it. Read it with "
    "CALL mysql.rds_show_configuration (run it yourself; this server never calls it)."
)
AURORA_PITR_NOTE = (
    "managed platform (aurora): point-in-time recovery comes from cluster storage, not the "
    "binary log, and this tool cannot see its settings; enable the binary log only for external "
    "replication or CDC"
)


def _error(exc: BaseException) -> str:
    return str(exc.args[-1]) if exc.args else str(exc)


def retention_days(variables: dict[str, Any]) -> tuple[float | None, str | None]:
    """Configured binary log retention in days and the variable it came from.

    ``binlog_expire_logs_seconds`` wins when it is set above 0; otherwise ``expire_logs_days``.
    ``(None, None)`` means no automatic purge (both 0 or absent).
    """
    seconds = _to_float(variables.get("binlog_expire_logs_seconds"))
    if seconds and seconds > 0:
        return seconds / DAY_SECONDS, "binlog_expire_logs_seconds"
    days = _to_float(variables.get("expire_logs_days"))
    if days and days > 0:
        return days, "expire_logs_days"
    return None, None


def _retention(
    s: Session, variables: dict[str, Any], platform: str | None, errors: dict[str, str]
) -> dict[str, Any]:
    """Retention as the server applies it; None where it cannot be told."""
    if platform in _RDS_PLATFORMS:
        return {"days": None, "variable": None, "auto_purge": None, "note": RDS_RETENTION_NOTE}
    switch = variables.get("binlog_expire_logs_auto_purge")
    if switch is not None and not _is_on(switch):
        return {"days": None, "variable": "binlog_expire_logs_auto_purge", "auto_purge": False}
    days, source = retention_days(variables)
    out: dict[str, Any] = {
        "days": round(days, 2) if days is not None else None,
        "variable": source,
        "auto_purge": days is not None,
    }
    needed = _to_float(variables.get("slave_connections_needed_for_purge"))
    if days is None or not s.info.is_mariadb or not needed:
        return out
    try:
        connected = _to_float(s.status(("Slaves_connected",)).get("Slaves_connected"))
    except pymysql.err.MySQLError as exc:
        errors["connected_replicas"] = _error(exc)
        connected = None
    if connected is None or connected < needed:
        out["auto_purge"] = None if connected is None else False
        seen = "an unknown number" if connected is None else str(int(connected))
        out["note"] = (
            f"automatic purge needs slave_connections_needed_for_purge = {int(needed)} connected "
            f"replica(s); {seen} connected"
        )
    return out


def _backup_lock(s: Session, variables: dict[str, Any], errors: dict[str, str]) -> dict[str, Any]:
    """Which consistent-snapshot aid the server offers. Nothing is locked or changed."""
    info = s.info
    comment = str(variables.get("version_comment") or "")
    mechanisms: list[str] = []
    log_status: bool | None = None
    if info.is_mariadb:
        if info.at_least(10, 4, 1):
            mechanisms.append("BACKUP STAGE")
    elif info.at_least(8, 0):
        mechanisms.append("LOCK INSTANCE FOR BACKUP (BACKUP_ADMIN)")
        try:
            rows = s.all(
                "SELECT TABLE_NAME FROM information_schema.TABLES "
                "WHERE TABLE_SCHEMA = 'performance_schema' AND TABLE_NAME = 'log_status'"
            )
            log_status = bool(rows)
            if log_status:
                mechanisms.append("performance_schema.log_status")
        except pymysql.err.MySQLError as exc:
            errors["log_status"] = _error(exc)
    elif _is_on(variables.get("have_backup_locks")):
        mechanisms.append("LOCK TABLES FOR BACKUP (Percona Server)")
    return {
        "available": bool(mechanisms),
        "mechanisms": mechanisms,
        "log_status_table": log_status,
        "percona": "percona" in comment.lower(),
    }


def backup_signals(
    s: Session,
    variables: dict[str, Any] | None = None,
    role: dict[str, Any] | None = None,
    binlogs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Collect the recoverability signals; pure SHOW/SELECT.

    ``variables``, ``role`` and ``binlogs`` (the ``binlog_files`` result) may be passed in by a
    caller that already has them (health_check); missing variables are read here. Parts the
    account cannot read land in ``errors`` or become ``{"available": False, ...}``.
    """
    errors: dict[str, str] = {}
    have = dict(variables or {})
    missing = [n for n in BACKUP_VARIABLES if n not in have]
    if missing:
        try:
            have.update(s.variables(missing))
        except pymysql.err.MySQLError as exc:
            errors["variables"] = _error(exc)

    log_bin = _is_on(have["log_bin"]) if "log_bin" in have else None
    platform = detect_platform(have)["name"]
    out: dict[str, Any] = {
        "flavor": s.info.flavor,
        "version": s.info.version_str,
        "platform": platform,
        "log_bin": log_bin,
        "binlog_format": have.get("binlog_format"),
        "gtid_mode": have.get("gtid_mode"),
        "durability": {
            "sync_binlog": have.get("sync_binlog"),
            "innodb_flush_log_at_trx_commit": have.get("innodb_flush_log_at_trx_commit"),
        },
    }
    out["retention"] = _retention(s, have, str(platform) if platform else None, errors)
    # errors become skipped_checks: say what was not judged
    if log_bin is False and platform == "aurora":
        errors["pitr"] = AURORA_PITR_NOTE
    elif log_bin is not False and platform in _RDS_PLATFORMS:
        errors["retention"] = RDS_RETENTION_NOTE

    if binlogs is None and log_bin is not False:
        try:
            binlogs = binlog_files(s)
        except pymysql.err.MySQLError as exc:
            if exc.args and exc.args[0] == _NO_BINLOG:
                binlogs = {"available": False, "reason": "binary logging is disabled"}
            elif exc.args and exc.args[0] in _ACCESS_DENIED:
                binlogs = {"available": False, "reason": _error(exc)}
            else:
                binlogs = None
                errors["binlog_files"] = _error(exc)
    if binlogs is not None and binlogs.get("available", True) is not False:
        out["binlog_files"] = {
            "count": binlogs.get("count"),
            "total_bytes": binlogs.get("total_bytes"),
            "total": binlogs.get("total") or fmt_bytes(int(binlogs.get("total_bytes") or 0)),
            "oldest": (binlogs.get("oldest") or {}).get("name"),
            "current": (binlogs.get("current") or {}).get("name"),
            # SHOW BINARY LOGS carries no timestamps, so the span in days is bounded by the
            # retention setting only.
            "span_days": None,
            "span_note": "SQL does not expose binary log file times; see retention.days",
        }
    elif binlogs is not None:
        out["binlog_files"] = {"available": False, "reason": binlogs.get("reason")}

    replica_updates = have.get("log_replica_updates", have.get("log_slave_updates"))
    read_only_vars = [have[n] for n in ("read_only", "super_read_only") if have.get(n) is not None]
    out["backup_source"] = {
        "replica": (role or {}).get("replica"),
        "source": (role or {}).get("source"),
        "read_only": any(map(_is_on, read_only_vars)) if read_only_vars else None,
        "log_replica_updates": _is_on(replica_updates) if replica_updates is not None else None,
    }
    out["backup_lock"] = _backup_lock(s, have, errors)
    out["errors"] = errors
    return out
