"""Error log and memory usage."""

from __future__ import annotations

from typing import Any

import pymysql

from .. import advisor
from ..db import Session
from ._common import (
    _ACCESS_DENIED,
    _SYS_PLACEHOLDERS,
    QUERY_TEXT_MAX,
    SYSTEM_SCHEMAS,
    _num,
    _perf_schema_on,
    _unavailable,
    clamp,
    fmt_bytes,
)
from .queries import _io_section
from .replication import scrub_rows

ERROR_LOG_PRIORITIES = ("System", "Error", "Warning", "Note")  # most to least severe
_ERROR_LOG_MISSING = (*_ACCESS_DENIED, 1146, 1109, 1054)


def error_log(
    s: Session,
    since_minutes: int = 60,
    min_priority: str = "Warning",
    subsystem: str | None = None,
    limit: int = 50,
) -> dict[str, Any]:
    """Recent MySQL error log entries from performance_schema.error_log (MySQL 8.0.22+)."""
    wanted = {p.lower(): p for p in ERROR_LOG_PRIORITIES}
    prio = wanted.get(str(min_priority).strip().lower())
    if prio is None:
        raise ValueError(f"min_priority must be one of {', '.join(ERROR_LOG_PRIORITIES)}")
    if not s.info.has_error_log_table:
        return _unavailable(
            "performance_schema.error_log exists only on MySQL 8.0.22+; this server "
            f"({s.info.flavor} {s.info.version_str}) has no SQL-accessible error log"
        )
    minutes = clamp(since_minutes, 1, 10080)
    limit = clamp(limit, 1, 500)
    prios = list(ERROR_LOG_PRIORITIES[: ERROR_LOG_PRIORITIES.index(prio) + 1])
    where = ["LOGGED >= NOW() - INTERVAL %s MINUTE", f"PRIO IN ({','.join(['%s'] * len(prios))})"]
    args: list[Any] = [minutes, *prios]
    if subsystem:
        where.append("SUBSYSTEM = %s")
        args.append(subsystem)
    args.append(limit)
    try:
        rows = s.all(
            f"""SELECT LOGGED AS logged, PRIO AS prio, ERROR_CODE AS error_code,
                       SUBSYSTEM AS subsystem, LEFT(DATA, {QUERY_TEXT_MAX}) AS message
                FROM performance_schema.error_log
                WHERE {" AND ".join(where)}
                ORDER BY LOGGED DESC
                LIMIT %s""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        if exc.args and exc.args[0] in _ERROR_LOG_MISSING:
            return _unavailable(str(exc.args[-1]))
        raise
    scrub_rows(s, rows, "message")
    by_prio: dict[str, int] = {}
    by_code: dict[str, int] = {}
    for r in rows:
        by_prio[str(r.get("prio"))] = by_prio.get(str(r.get("prio")), 0) + 1
        code = str(r.get("error_code"))
        by_code[code] = by_code.get(code, 0) + 1
    top_codes = sorted(by_code.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
    return {
        "available": True,
        "since_minutes": minutes,
        "min_priority": prio,
        "subsystem": subsystem,
        "count": len(rows),
        "truncated": len(rows) >= limit,
        "counts_by_prio": by_prio,
        "top_error_codes": [{"error_code": c, "count": n} for c, n in top_codes],
        "entries": rows,
    }


def _memory_section(s: Session, sql: str, args: list[Any], shape: Any) -> dict[str, Any]:
    section = _io_section(s, sql, args, shape)
    if section.get("available"):
        section = {"available": True, "rows": section["rows"]}
    return section


def _bytes_row(r: dict[str, Any], *names: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in r.items():
        out[key] = int(_num(value)) if key.endswith("_bytes") else value
    for name in names:
        out[f"fmt_{name}"] = fmt_bytes(out.get(name))
    return out


def memory_usage(s: Session, limit: int = 20) -> dict[str, Any]:
    """Allocated memory from performance_schema instrumentation plus a worst-case estimate."""
    limit = clamp(limit, 1, 200)
    estimate: dict[str, Any] | None = None
    try:
        estimate = advisor.memory_estimate(s.variables(advisor.MEMORY_VARIABLES))
    except pymysql.err.MySQLError:
        estimate = None
    if s.info.is_mariadb and not s.info.at_least(10, 5, 0):
        return {
            **_unavailable("memory instrumentation in performance_schema needs MariaDB 10.5+"),
            "estimate": estimate,
        }
    if not _perf_schema_on(s):
        return {
            **_unavailable("performance_schema is OFF (set performance_schema = ON and restart)"),
            "estimate": estimate,
        }

    total_sec = _memory_section(
        s,
        """SELECT COALESCE(SUM(CURRENT_NUMBER_OF_BYTES_USED), 0) AS current_bytes
           FROM performance_schema.memory_summary_global_by_event_name""",
        [],
        lambda r: _bytes_row(r, "current_bytes"),
    )
    total: dict[str, Any] = (
        {"available": True, **total_sec["rows"][0]}
        if total_sec.get("available") and total_sec.get("rows")
        else total_sec
    )
    top_events = _memory_section(
        s,
        """SELECT EVENT_NAME AS event_name, CURRENT_NUMBER_OF_BYTES_USED AS current_bytes,
                  HIGH_NUMBER_OF_BYTES_USED AS high_water_bytes
           FROM performance_schema.memory_summary_global_by_event_name
           WHERE CURRENT_NUMBER_OF_BYTES_USED > 0
           ORDER BY CURRENT_NUMBER_OF_BYTES_USED DESC LIMIT %s""",
        [limit],
        lambda r: _bytes_row(r, "current_bytes", "high_water_bytes"),
    )
    by_thread = _memory_section(
        s,
        """SELECT t.PROCESSLIST_ID AS processlist_id, t.PROCESSLIST_USER AS user,
                  t.PROCESSLIST_HOST AS host, t.NAME AS thread_name,
                  SUM(m.CURRENT_NUMBER_OF_BYTES_USED) AS current_bytes
           FROM performance_schema.memory_summary_by_thread_by_event_name m
           JOIN performance_schema.threads t ON t.THREAD_ID = m.THREAD_ID
           GROUP BY t.THREAD_ID, t.PROCESSLIST_ID, t.PROCESSLIST_USER, t.PROCESSLIST_HOST, t.NAME
           HAVING SUM(m.CURRENT_NUMBER_OF_BYTES_USED) > 0
           ORDER BY current_bytes DESC LIMIT %s""",
        [limit],
        lambda r: _bytes_row(r, "current_bytes"),
    )
    by_user = _memory_section(
        s,
        """SELECT COALESCE(USER, 'background') AS user,
                  SUM(CURRENT_NUMBER_OF_BYTES_USED) AS current_bytes
           FROM performance_schema.memory_summary_by_user_by_event_name
           GROUP BY USER
           HAVING SUM(CURRENT_NUMBER_OF_BYTES_USED) > 0
           ORDER BY current_bytes DESC LIMIT %s""",
        [limit],
        lambda r: _bytes_row(r, "current_bytes"),
    )
    if estimate is not None:
        estimate = {
            **estimate,
            "fmt_total_upper_bound": fmt_bytes(estimate["total_upper_bound_bytes"]),
        }
    return {
        "available": True,
        "total": total,
        "top_events": top_events,
        "by_thread": by_thread,
        "by_user": by_user,
        "estimate": estimate,
    }


def _user_data_bytes(s: Session) -> int | None:
    value = s.scalar(
        f"""SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0)
            FROM information_schema.TABLES
            WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})""",
        SYSTEM_SCHEMAS,
    )
    return int(_num(value)) if value is not None else None
