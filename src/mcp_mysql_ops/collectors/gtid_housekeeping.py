"""GTID table size and clone status for replication_status (MySQL only, bounded, fail-soft).

MariaDB keeps GTID state in mysql.gtid_slave_pos and has no clone plugin, so both reads are
skipped silently there. A missing privilege or table degrades to ``available: False`` with a
note; nothing here raises on a MySQL error.
"""

from __future__ import annotations

from typing import Any

import pymysql

from ..db import Session

GTID_TABLE_SQL = (
    "SELECT TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES "
    "WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'gtid_executed' LIMIT 1"
)
CLONE_STATUS_SQL = (
    "SELECT STATE, BEGIN_TIME, END_TIME, ERROR_NO, ERROR_MESSAGE, "
    "TIMESTAMPDIFF(HOUR, COALESCE(END_TIME, BEGIN_TIME), NOW()) AS AGE_HOURS "
    "FROM performance_schema.clone_status ORDER BY ID DESC LIMIT 1"
)
_MESSAGE_MAX = 200


def _unreadable(what: str, exc: pymysql.err.MySQLError) -> dict[str, Any]:
    reason = str(exc.args[-1]) if exc.args else str(exc)
    return {"available": False, "reason": f"{what} is not readable: {reason}"}


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def gtid_executed_table(s: Session, variables: dict[str, Any]) -> dict[str, Any] | None:
    """Size of mysql.gtid_executed plus the compression settings; None where it does not apply."""
    if s.info.is_mariadb or not s.info.at_least(5, 6, 0):
        return None
    try:
        rows = s.all(GTID_TABLE_SQL)
    except pymysql.err.MySQLError as exc:
        return _unreadable("mysql.gtid_executed size", exc)
    out: dict[str, Any] = {
        "available": bool(rows),
        "compression_period": _int(variables.get("gtid_executed_compression_period")),
        "log_bin": variables.get("log_bin"),
        "log_replica_updates": variables.get(
            "log_replica_updates", variables.get("log_slave_updates")
        ),
        # 8.0.23+: the GTID persister thread compresses the table whatever the period says
        "persister_compresses": s.info.at_least(8, 0, 23),
    }
    if not rows:
        out["reason"] = (
            "mysql.gtid_executed is not visible to this account (no privilege on mysql.*)"
        )
        return out
    row = rows[0]
    out["rows_estimate"] = _int(row.get("TABLE_ROWS"))
    out["size_bytes"] = (_int(row.get("DATA_LENGTH")) or 0) + (_int(row.get("INDEX_LENGTH")) or 0)
    out["note"] = "rows_estimate comes from InnoDB statistics, not COUNT(*)"
    return out


def clone_status(s: Session) -> dict[str, Any] | None:
    """The latest performance_schema.clone_status row (MySQL 8.0.17+); None elsewhere."""
    if s.info.is_mariadb or not s.info.at_least(8, 0, 17):
        return None
    try:
        rows = s.all(CLONE_STATUS_SQL)
    except pymysql.err.MySQLError as exc:
        return _unreadable("performance_schema.clone_status", exc)
    if not rows:
        return {"available": True, "latest": None}
    r = rows[0]
    message = r.get("ERROR_MESSAGE")
    return {
        "available": True,
        "latest": {
            "state": r.get("STATE"),
            "begin_time": str(r["BEGIN_TIME"]) if r.get("BEGIN_TIME") else None,
            "end_time": str(r["END_TIME"]) if r.get("END_TIME") else None,
            "error_no": _int(r.get("ERROR_NO")),
            "error_message": str(message)[:_MESSAGE_MAX] if message else None,
            "age_hours": _int(r.get("AGE_HOURS")),
        },
    }
