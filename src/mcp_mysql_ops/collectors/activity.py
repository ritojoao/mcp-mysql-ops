"""Sessions, transactions summaries, DDL progress and session drill-down (read-only)."""

from __future__ import annotations

import re
from collections.abc import Callable
from typing import Any

import pymysql

from ..db import Session
from ._common import (
    QUERY_TEXT_MAX,
    _ms,
    _num,
    _perf_schema_on,
    _processlist_table,
    _rd,
    _rd_rows,
    _unavailable,
    clamp,
    fmt_bytes,
    redact_sql,
)
from .innodb import _MDL_WAITS

# ---------------------------------------------------------------------------
# Sessions and transactions


def processlist(
    s: Session,
    include_sleeping: bool = False,
    min_time_seconds: int = 0,
    limit: int = 50,
    user: str | None = None,
    db: str | None = None,
    command: str | None = None,
) -> dict[str, Any]:
    table = _processlist_table(s)
    where = ["ID <> CONNECTION_ID()", "TIME >= %s"]
    args: list[Any] = [int(min_time_seconds)]
    for column, value in (("USER", user), ("DB", db), ("COMMAND", command)):
        if value:
            where.append(f"{column} = %s")  # column names are constants; values are bound
            args.append(value)
    if not include_sleeping and not command:
        where.append("COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')")
    args.append(clamp(limit, 1, 1000))
    rows = s.all(
        f"""SELECT ID AS id, USER AS user, HOST AS host, DB AS db, COMMAND AS command,
                   TIME AS time_seconds, STATE AS state, LEFT(INFO, {QUERY_TEXT_MAX}) AS query
            FROM {table}
            WHERE {" AND ".join(where)}
            ORDER BY TIME DESC
            LIMIT %s""",
        args,
    )
    return {"count": len(rows), "sessions": _rd_rows(s, rows, "query")}


# Strip only the trailing ":port" so IPv6 hosts such as "::1:49164" keep their address.
_CLIENT_HOST = (
    "IF(HOST LIKE '%:%', "
    "LEFT(HOST, CHAR_LENGTH(HOST) - CHAR_LENGTH(SUBSTRING_INDEX(HOST, ':', -1)) - 1), HOST)"
)


def connection_summary(s: Session, limit: int | None = None) -> dict[str, Any]:
    """Sessions grouped by user, host, db and command. ``limit`` (1..1000) caps the groups and
    adds ``truncated``; None returns every group."""
    args: list[Any] | None = None
    bound = ""
    host = _CLIENT_HOST
    if limit is not None:
        limit = clamp(limit, 1, 1000)
        bound, args = "LIMIT %s", [limit + 1]  # one extra row tells whether groups were cut
        host = host.replace("%", "%%")  # pymysql %-formats the statement once args are bound
    by = s.all(
        f"""SELECT USER AS user, {host} AS client_host, DB AS db,
                  COMMAND AS command, COUNT(*) AS sessions, MAX(TIME) AS max_time_seconds
           FROM {_processlist_table(s)}
           GROUP BY USER, {host}, DB, COMMAND
           ORDER BY sessions DESC {bound}""",
        args,
    )
    status = s.status(["Threads_connected", "Threads_running", "Max_used_connections"])
    max_conn = _num(s.variables(["max_connections"]).get("max_connections"))
    connected = _num(status.get("Threads_connected"))
    result: dict[str, Any] = {
        "threads_connected": int(connected),
        "threads_running": int(_num(status.get("Threads_running"))),
        "max_used_connections": int(_num(status.get("Max_used_connections"))),
        "max_connections": int(max_conn),
        "utilization_pct": round(connected / max_conn * 100, 1) if max_conn else None,
        "by_user_host_db_command": by[:limit],
    }
    if limit is not None:
        result["truncated"] = len(by) > limit
    return result


# ---------------------------------------------------------------------------
# DDL progress

DDL_LONG_SECONDS = 3600
DDL_BLOCKED_CRITICAL = 5
_DDL_START = re.compile(
    r"(?:ALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE"
    r"|CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:ONLINE|OFFLINE)\s+)?"
    r"(?:UNIQUE\s+|FULLTEXT\s+|SPATIAL\s+)?INDEX"
    r"|DROP\s+INDEX|OPTIMIZE\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLE)\b",
    re.I,
)
_DDL_LEADING = re.compile(r"(?:\s+|/\*(?!!|M!).*?\*/|--[ \t][^\n]*|#[^\n]*)*", re.S)
_IDENT = r"(?:`[^`]+`|[\w$]+)"
_DDL_TABLE = re.compile(
    rf"(?:ALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE(?:\s+IF\s+EXISTS\b)?"
    rf"|OPTIMIZE\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLE|\bON)\s+({_IDENT}(?:\s*\.\s*{_IDENT})?)",
    re.I,
)
_MDL_STATE = "waiting for table metadata lock"


def _ddl_unquote(part: str) -> str:
    part = part.strip()
    return part[1:-1] if part.startswith("`") and part.endswith("`") else part


def is_ddl_statement(sql: str | None) -> bool:
    """True for ALTER TABLE, CREATE/DROP INDEX and OPTIMIZE TABLE text. Pure."""
    if not sql:
        return False
    return _DDL_START.match(_DDL_LEADING.sub("", sql, count=1)) is not None


def ddl_target(sql: str | None) -> tuple[str | None, str | None]:
    """(schema, table) a DDL statement names, either may be None. Pure."""
    if not sql:
        return None, None
    m = _DDL_TABLE.search(_DDL_LEADING.sub("", sql, count=1))
    if m is None:
        return None, None
    parts = re.findall(_IDENT, m.group(1))
    if len(parts) == 2:
        return _ddl_unquote(parts[0]), _ddl_unquote(parts[1])
    return None, _ddl_unquote(parts[0])


def ddl_progress_fields(
    completed: Any, estimated: Any, elapsed: Any
) -> tuple[float | None, int | None]:
    """(percent done, naive ETA seconds) from stage work units and elapsed time. Pure.

    The ETA assumes the rest runs at the average speed so far; stages that restart their
    counters make it unreliable, hence "naive".
    """
    done, total, secs = _num(completed), _num(estimated), _num(elapsed)
    if total <= 0 or done < 0:
        return None, None
    pct = round(min(100.0, 100.0 * done / total), 1)
    if done <= 0 or secs <= 0:
        return pct, None
    return pct, int(secs * (total - done) / done)


def _ddl_mdl_pending(s: Session) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Pending metadata lock requests (the lock_waits query); (None, reason) when unreadable."""
    try:
        if not _perf_schema_on(s):
            return None, "performance_schema is OFF"
        rows = s.all(_MDL_WAITS, [1000])
        # MariaDB and 5.7 ship the instrument off, which leaves metadata_locks empty
        if not rows and (s.info.is_mariadb or not s.info.at_least(8, 0, 0)):
            enabled = s.scalar(
                "SELECT ENABLED FROM performance_schema.setup_instruments "
                "WHERE NAME = 'wait/lock/metadata/sql/mdl'"
            )
            if enabled != "YES":
                return None, "instrument wait/lock/metadata/sql/mdl is disabled"
        return rows, None
    except pymysql.err.MySQLError as exc:
        return None, f"metadata_locks not readable: {exc.args[-1] if exc.args else exc}"


def _ddl_stage_rows(s: Session, skipped: list[dict[str, str]]) -> dict[int, dict[str, Any]]:
    """stage/innodb/alter% progress by pid (MySQL; instruments must be enabled)."""
    try:
        rows = s.all(
            f"""SELECT t.PROCESSLIST_ID AS pid, sg.EVENT_NAME AS stage,
                       sg.WORK_COMPLETED AS work_completed, sg.WORK_ESTIMATED AS work_estimated,
                       t.PROCESSLIST_TIME AS elapsed_seconds,
                       LEFT(st.SQL_TEXT, {QUERY_TEXT_MAX}) AS statement
                FROM performance_schema.events_stages_current sg
                JOIN performance_schema.threads t ON t.THREAD_ID = sg.THREAD_ID
                LEFT JOIN performance_schema.events_statements_current st
                  ON st.THREAD_ID = sg.THREAD_ID AND st.EVENT_ID = sg.NESTING_EVENT_ID
                WHERE sg.EVENT_NAME LIKE 'stage/innodb/alter%'
                ORDER BY t.PROCESSLIST_TIME DESC LIMIT 50"""
        )
    except pymysql.err.MySQLError as exc:
        skipped.append(
            {
                "check": "ddl_progress.stages",
                "reason": "events_stages_current not readable: "
                f"{exc.args[-1] if exc.args else exc}",
            }
        )
        return {}
    return {int(r["pid"]): r for r in rows if r.get("pid") is not None}


def _ddl_disabled_instruments(s: Session) -> str | None:
    """Reason text when the stage instruments or consumer are off (read only, never changed)."""
    off: list[str] = []
    try:
        ins = s.all(
            "SELECT NAME, ENABLED FROM performance_schema.setup_instruments "
            "WHERE NAME LIKE 'stage/innodb/alter%'"
        )
        if not ins:
            off.append("no stage/innodb/alter% instruments exist on this server")
        elif any(str(r.get("ENABLED")).upper() != "YES" for r in ins):
            n = sum(str(r.get("ENABLED")).upper() != "YES" for r in ins)
            off.append(f"{n} of {len(ins)} stage/innodb/alter% instruments are disabled")
        con = s.all(
            "SELECT NAME, ENABLED FROM performance_schema.setup_consumers "
            "WHERE NAME = 'events_stages_current'"
        )
        if any(str(r.get("ENABLED")).upper() != "YES" for r in con):
            off.append("consumer events_stages_current is disabled")
    except pymysql.err.MySQLError as exc:
        return f"setup tables not readable: {exc.args[-1] if exc.args else exc}"
    if not off:
        return None
    return (
        "; ".join(off) + ". Progress percent is unavailable; enable them with UPDATE on "
        "performance_schema.setup_instruments / setup_consumers if you want it "
        "(this tool does not change settings)"
    )


def ddl_progress(s: Session) -> dict[str, Any]:
    """Running ALTER/CREATE INDEX/OPTIMIZE: stage progress, elapsed, naive ETA and the sessions
    queued behind the DDL's metadata lock. Read only; advice is text, nothing is killed."""
    skipped: list[dict[str, str]] = []
    mariadb = s.info.is_mariadb
    extra = ", STAGE AS stage_no, MAX_STAGE AS max_stage, PROGRESS AS progress" if mariadb else ""
    table = "information_schema.PROCESSLIST" if mariadb else _processlist_table(s)
    rows = s.all(
        f"""SELECT ID AS pid, USER AS user, TIME AS time, STATE AS state,
                   LEFT(INFO, {QUERY_TEXT_MAX}) AS info{extra}
            FROM {table} WHERE COMMAND <> 'Sleep' AND INFO IS NOT NULL
            ORDER BY TIME DESC LIMIT 2000"""
    )
    running = [r for r in rows if is_ddl_statement(r.get("info"))]
    stages: dict[int, dict[str, Any]] = {}
    source = "processlist"
    if mariadb:
        source = "information_schema.PROCESSLIST (STAGE, MAX_STAGE, PROGRESS)"
    elif running:
        if _perf_schema_on(s):
            stages = _ddl_stage_rows(s, skipped)
            source = "performance_schema.events_stages_current"
            if any(int(r["pid"]) not in stages for r in running):
                why = _ddl_disabled_instruments(s)
                if why:
                    skipped.append({"check": "ddl_progress.instruments", "reason": why})
        else:
            skipped.append(
                {
                    "check": "ddl_progress.stages",
                    "reason": "performance_schema is OFF; showing processlist state only",
                }
            )
    pending: list[dict[str, Any]] | None = None
    mdl_reason: str | None = None
    if running:
        pending, mdl_reason = _ddl_mdl_pending(s)
        if pending is not None:
            # PROCESSLIST_ID is NULL when the lock owner has no client connection.
            pending = [
                m for m in pending if m.get("lock_status") == "PENDING" and m.get("pid") is not None
            ]
        else:
            skipped.append({"check": "ddl_progress.metadata_locks", "reason": str(mdl_reason)})
    ddl: list[dict[str, Any]] = []
    for r in running:
        pid = int(r["pid"])
        elapsed = int(_num(r.get("time")))
        stage_row = stages.get(pid)
        stage: str | None = None
        pct: float | None = None
        eta: int | None = None
        if mariadb:
            if _num(r.get("max_stage")) > 0:
                stage = f"{int(_num(r.get('stage_no')))}/{int(_num(r.get('max_stage')))}"
                pct = round(_num(r.get("progress")), 1)
                if pct > 0:
                    eta = int(elapsed * (100 - pct) / pct)
            else:
                stage = r.get("state") or None
        elif stage_row is not None:
            stage = stage_row.get("stage")
            pct, eta = ddl_progress_fields(
                stage_row.get("work_completed"), stage_row.get("work_estimated"), elapsed
            )
        else:
            stage = r.get("state") or None
        schema, tbl = ddl_target(r.get("info"))
        blocked: list[int] = []
        if pending is not None:
            for m in pending:
                if int(m["pid"]) == pid:
                    continue
                if tbl is not None and m.get("object_name") == tbl:
                    if schema is None or m.get("object_schema") == schema:
                        blocked.append(int(m["pid"]))
            if tbl is None:
                mine = {
                    (m.get("object_schema"), m.get("object_name"))
                    for m in pending
                    if int(m["pid"]) == pid
                }
                blocked = [
                    int(m["pid"])
                    for m in pending
                    if (m.get("object_schema"), m.get("object_name")) in mine
                    and int(m["pid"]) != pid
                ]
        else:  # no metadata_locks: count sessions in the MDL wait state that name the table
            for o in rows:
                if int(o["pid"]) == pid or str(o.get("state") or "").lower() != _MDL_STATE:
                    continue
                if tbl is not None and re.search(
                    rf"(?<![\w$]){re.escape(tbl)}(?![\w$])", str(o.get("info") or ""), re.I
                ):
                    blocked.append(int(o["pid"]))
        blocked = sorted(set(blocked))
        entry: dict[str, Any] = {
            "pid": pid,
            "user": r.get("user"),
            "statement": _rd(s, r.get("info")),
            "schema": schema,
            "table": tbl,
            "stage": stage,
            "percent_done": pct,
            "elapsed_seconds": elapsed,
            "eta_seconds": eta,
            "eta_note": "naive: assumes the remaining work runs at the average speed so far",
            "blocked_sessions": len(blocked),
            "blocked_pids": blocked[:50],
        }
        if blocked:
            entry["advice"] = (
                f"{len(blocked)} session(s) wait for the metadata lock on "
                f"{tbl or 'the table'} behind this DDL. If the DDL itself waits for a lock, find "
                "the older open transaction that holds it in lock_waits and ask its owner to "
                "commit or roll back; otherwise let the DDL finish or schedule the change in a "
                "quieter window. Nothing is killed by this tool."
            )
        ddl.append(entry)
    return {
        "available": True,
        "source": source,
        "running_ddl": len(ddl),
        "ddl": ddl,
        "skipped_checks": skipped,
    }


# ---------------------------------------------------------------------------
# session_detail: one thread, drill-down (fixed SELECTs, pid is always a bind parameter)

SESSION_HISTORY_ROWS = 10
SESSION_MEMORY_TOP = 5
_CONNECT_ATTRS = ("program_name", "_client_name", "_client_version", "_os", "_pid")

_STMT_COLUMNS = f"""EVENT_NAME AS event_name, CURRENT_SCHEMA AS current_schema,
       LEFT(SQL_TEXT, {QUERY_TEXT_MAX}) AS query, TIMER_WAIT AS timer_wait,
       ROWS_EXAMINED AS rows_examined, ROWS_SENT AS rows_sent, ROWS_AFFECTED AS rows_affected,
       NO_INDEX_USED AS no_index_used, NO_GOOD_INDEX_USED AS no_good_index_used,
       CREATED_TMP_TABLES AS tmp_tables, CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
       ERRORS AS errors"""


def _stmt_row(r: dict[str, Any], redact: bool = True) -> dict[str, Any]:
    r = dict(r)
    if redact and isinstance(r.get("query"), str):
        r["query"] = redact_sql(r["query"])
    timer = r.pop("timer_wait", None)
    r["timer_ms"] = None if timer is None else round(_ms(timer), 3)
    return r


def _consumer_enabled(s: Session, name: str) -> bool:
    value = s.scalar(
        "SELECT ENABLED FROM performance_schema.setup_consumers WHERE NAME = %s", [name]
    )
    return bool(value == "YES")


def _session_section(
    s: Session,
    label: str,
    sql: str,
    args: list[Any],
    shape: Callable[[list[dict[str, Any]]], Any],
    consumer: str | None = None,
) -> Any:
    try:
        if consumer and not _consumer_enabled(s, consumer):
            return _unavailable(f"consumer {consumer} is disabled")
        return shape(s.all(sql, args))
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"{label} not readable: {exc.args[-1]}")


def session_detail(s: Session, pid: int) -> dict[str, Any]:
    """Everything the server knows about one thread. Read-only; never issues KILL."""
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        raise ValueError("pid must be a positive integer (see processlist)")
    rows = s.all(
        f"SELECT ID AS pid, USER AS user, HOST AS host, DB AS db, COMMAND AS command, "
        f"TIME AS time, STATE AS state, LEFT(INFO, {QUERY_TEXT_MAX}) AS query "
        f"FROM {_processlist_table(s)} WHERE ID = %s",
        [pid],
    )
    if not rows:
        return {"found": False, "pid": pid}
    redact = bool(getattr(s, "redact_sql", True))
    _rd_rows(s, rows, "query")
    out: dict[str, Any] = {"found": True, "pid": pid, "processlist": rows[0]}

    trx_sql = (
        "SELECT trx_id, trx_state AS state, trx_started AS started, "
        "TIMESTAMPDIFF(SECOND, trx_started, NOW()) AS age_seconds, "
        "trx_rows_locked AS rows_locked, trx_rows_modified AS rows_modified, "
        "trx_tables_locked AS tables_locked, trx_isolation_level AS isolation_level, "
        "trx_requested_lock_id AS waiting_for_lock "
        "FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id = %s"
    )
    out["transaction"] = _session_section(
        s, "INNODB_TRX", trx_sql, [pid], lambda r: {"open": True, **r[0]} if r else {"open": False}
    )

    own_trx = "(SELECT trx_id FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id = %s)"
    if s.info.lock_waits_source == "performance_schema":
        out["locks_held"] = _session_section(
            s,
            "data_locks",
            "SELECT OBJECT_SCHEMA AS object_schema, OBJECT_NAME AS object_name, "
            "INDEX_NAME AS index_name, LOCK_TYPE AS lock_type, LOCK_MODE AS lock_mode, "
            "LOCK_STATUS AS lock_status, COUNT(*) AS count "
            "FROM performance_schema.data_locks "
            f"WHERE ENGINE_TRANSACTION_ID IN {own_trx} "
            "GROUP BY OBJECT_SCHEMA, OBJECT_NAME, INDEX_NAME, LOCK_TYPE, LOCK_MODE, LOCK_STATUS "
            "ORDER BY count DESC LIMIT 100",
            [pid],
            lambda r: {"locks": r},
        )
    else:
        section = _session_section(
            s,
            "INNODB_LOCKS",
            "SELECT lock_table AS object_name, lock_index AS index_name, lock_type AS lock_type, "
            "lock_mode AS lock_mode, COUNT(*) AS count FROM information_schema.INNODB_LOCKS "
            f"WHERE lock_trx_id IN {own_trx} "
            "GROUP BY lock_table, lock_index, lock_type, lock_mode ORDER BY count DESC LIMIT 100",
            [pid],
            lambda r: {
                "locks": r,
                "note": "INNODB_LOCKS lists only locks involved in a wait on this server version",
            },
        )
        out["locks_held"] = section

    if not _perf_schema_on(s):
        for key in (
            "thread_id",
            "statement_current",
            "statements_history",
            "wait_current",
            "metadata_locks",
            "memory",
            "connect_attrs",
        ):
            out[key] = _unavailable("performance_schema is OFF")
        return out

    thread_rows = s.all(
        "SELECT THREAD_ID AS thread_id FROM performance_schema.threads WHERE PROCESSLIST_ID = %s",
        [pid],
    )
    if not thread_rows:
        for key in (
            "statement_current",
            "statements_history",
            "wait_current",
            "metadata_locks",
            "memory",
        ):
            out[key] = _unavailable("no performance_schema thread for this pid (not instrumented)")
        out["thread_id"] = None
    else:
        tid = int(thread_rows[0]["thread_id"])
        out["thread_id"] = tid
        out["statement_current"] = _session_section(
            s,
            "events_statements_current",
            f"SELECT {_STMT_COLUMNS} FROM performance_schema.events_statements_current "
            "WHERE THREAD_ID = %s ORDER BY EVENT_ID DESC LIMIT 1",
            [tid],
            lambda r: _stmt_row(r[0], redact) if r else None,
            "events_statements_current",
        )
        out["statements_history"] = _session_section(
            s,
            "events_statements_history",
            f"SELECT {_STMT_COLUMNS} FROM performance_schema.events_statements_history "
            f"WHERE THREAD_ID = %s ORDER BY EVENT_ID DESC LIMIT {SESSION_HISTORY_ROWS}",
            [tid],
            lambda r: [_stmt_row(x, redact) for x in r],
            "events_statements_history",
        )
        out["wait_current"] = _session_section(
            s,
            "events_waits_current",
            "SELECT EVENT_NAME AS event_name, OBJECT_SCHEMA AS object_schema, "
            "OBJECT_NAME AS object_name, INDEX_NAME AS index_name, OPERATION AS operation, "
            "TIMER_WAIT AS timer_wait FROM performance_schema.events_waits_current "
            "WHERE THREAD_ID = %s ORDER BY EVENT_ID DESC LIMIT 1",
            [tid],
            lambda r: _stmt_row(r[0], redact) if r else None,
            "events_waits_current",
        )
        out["metadata_locks"] = _session_mdl(s, tid)
        out["memory"] = _session_section(
            s,
            "memory_summary_by_thread_by_event_name",
            "SELECT EVENT_NAME AS event_name, "
            "CURRENT_NUMBER_OF_BYTES_USED AS bytes "
            "FROM performance_schema.memory_summary_by_thread_by_event_name "
            "WHERE THREAD_ID = %s AND CURRENT_NUMBER_OF_BYTES_USED > 0 "
            f"ORDER BY CURRENT_NUMBER_OF_BYTES_USED DESC LIMIT {SESSION_MEMORY_TOP}",
            [tid],
            lambda r: {
                "top_events": [{**x, "size": fmt_bytes(x["bytes"])} for x in r],
            },
        )
    marks = ",".join(["%s"] * len(_CONNECT_ATTRS))
    out["connect_attrs"] = _session_section(
        s,
        "session_connect_attrs",
        "SELECT ATTR_NAME AS name, ATTR_VALUE AS value "
        "FROM performance_schema.session_connect_attrs "
        f"WHERE PROCESSLIST_ID = %s AND ATTR_NAME IN ({marks})",
        [pid, *_CONNECT_ATTRS],
        lambda r: {x["name"]: x["value"] for x in r},
    )
    return out


def _session_mdl(s: Session, tid: int) -> Any:
    def shape(rows: list[dict[str, Any]]) -> Any:
        if not rows and (s.info.flavor == "mariadb" or not s.info.at_least(8, 0, 0)):
            enabled = s.scalar(
                "SELECT ENABLED FROM performance_schema.setup_instruments "
                "WHERE NAME = 'wait/lock/metadata/sql/mdl'"
            )
            if enabled != "YES":
                return _unavailable("instrument wait/lock/metadata/sql/mdl is disabled")
        return {
            "granted": [r for r in rows if r["lock_status"] == "GRANTED"],
            "pending": [r for r in rows if r["lock_status"] == "PENDING"],
        }

    return _session_section(
        s,
        "metadata_locks",
        "SELECT OBJECT_TYPE AS object_type, OBJECT_SCHEMA AS object_schema, "
        "OBJECT_NAME AS object_name, LOCK_TYPE AS lock_type, LOCK_DURATION AS lock_duration, "
        "LOCK_STATUS AS lock_status FROM performance_schema.metadata_locks "
        "WHERE OWNER_THREAD_ID = %s AND OBJECT_TYPE <> 'TABLESPACE' "
        "ORDER BY OBJECT_SCHEMA, OBJECT_NAME LIMIT 100",
        [tid],
        shape,
    )


# ---------------------------------------------------------------------------
# performance_schema readiness: which consumers and instruments are off, and what that costs

# consumer -> tools that lose data when it is disabled
READINESS_CONSUMER_TOOLS: dict[str, tuple[str, ...]] = {
    "global_instrumentation": (
        "top_queries",
        "query_review",
        "io_hotspots",
        "memory_usage",
        "lock_waits",
        "account_workload",
    ),
    "thread_instrumentation": ("processlist", "session_detail", "memory_usage", "account_workload"),
    "statements_digest": (
        "top_queries",
        "query_review",
        "explain_digest",
        "digest_detail",
        "workload_sample",
    ),
    "events_statements_current": ("session_detail", "ddl_progress"),
    "events_statements_history": ("session_detail", "explain_digest"),
    "events_statements_history_long": ("explain_digest", "digest_detail"),
    "events_waits_current": ("session_detail",),
    "events_stages_current": ("ddl_progress",),
    "events_transactions_current": ("innodb_metrics", "session_detail"),
    "events_transactions_history": ("session_detail",),
    "events_transactions_history_long": ("innodb_metrics",),
}
# instrument group -> (description, tools that lose data when it is off)
READINESS_INSTRUMENT_GROUPS: dict[str, tuple[str, tuple[str, ...]]] = {
    "statement": (
        "statement/%",
        ("top_queries", "query_review", "account_workload", "digest_detail", "workload_sample"),
    ),
    "wait_io": ("wait/io/table/% and wait/io/file/%", ("io_hotspots", "index_advice")),
    "metadata_locks": (
        "wait/lock/metadata/sql/mdl",
        ("lock_waits", "session_detail", "ddl_progress"),
    ),
    "memory": ("memory/%", ("memory_usage",)),
    "transaction": ("transaction", ("innodb_metrics",)),
    "stage_alter": ("stage/innodb/alter%", ("ddl_progress",)),
}
_READINESS_INSTRUMENTS_SQL = """SELECT CASE
         WHEN NAME LIKE 'statement/%' THEN 'statement'
         WHEN NAME LIKE 'wait/io/table/%' OR NAME LIKE 'wait/io/file/%' THEN 'wait_io'
         WHEN NAME = 'wait/lock/metadata/sql/mdl' THEN 'metadata_locks'
         WHEN NAME LIKE 'memory/%' THEN 'memory'
         WHEN NAME = 'transaction' THEN 'transaction'
         WHEN NAME LIKE 'stage/innodb/alter%' THEN 'stage_alter'
       END AS grp, COUNT(*) AS total, SUM(ENABLED = 'YES') AS enabled
       FROM performance_schema.setup_instruments
       WHERE NAME LIKE 'statement/%' OR NAME LIKE 'wait/io/table/%' OR NAME LIKE 'wait/io/file/%'
          OR NAME = 'wait/lock/metadata/sql/mdl' OR NAME LIKE 'memory/%' OR NAME = 'transaction'
          OR NAME LIKE 'stage/innodb/alter%'
       GROUP BY grp"""
_READINESS_DIGEST_SQL = """SELECT COUNT(*) AS digest_rows,
       COALESCE(SUM(CASE WHEN DIGEST IS NULL THEN COUNT_STAR END), 0) AS overflow_count,
       COALESCE(SUM(COUNT_STAR), 0) AS total_count
       FROM performance_schema.events_statements_summary_by_digest"""
_READINESS_TRUNCATED_SQL = (
    "SELECT COUNT(*) AS n FROM performance_schema.events_statements_summary_by_digest "
    "WHERE DIGEST_TEXT IS NOT NULL AND LENGTH(DIGEST_TEXT) >= %s"
)
# digest text is cut a few bytes short of performance_schema_max_digest_length
DIGEST_TRUNCATION_SLACK = 8
_READINESS_VARS = (
    "performance_schema_max_digest_length",
    "performance_schema_digests_size",
    "performance_schema_max_sql_text_length",
)


def _all_perf_schema_tools() -> list[str]:
    names: set[str] = set()
    for consumer_tools in READINESS_CONSUMER_TOOLS.values():
        names.update(consumer_tools)
    for _, group_tools in READINESS_INSTRUMENT_GROUPS.values():
        names.update(group_tools)
    return sorted(names)


def _msg(exc: Exception) -> str:
    return str(exc.args[-1]) if exc.args else str(exc)


def _opt_int(variables: dict[str, Any], name: str) -> int | None:
    return int(_num(variables[name])) if name in variables else None


def perf_schema_readiness(s: Session) -> dict[str, Any]:
    """Instrumentation and consumer coverage: performance_schema ON/OFF, disabled consumers and
    key instrument groups with the tools that lose data because of each, digest text truncation
    and overflow, and the Performance_schema_*_lost counters. Read only; settings are never
    changed and no statement that changes them is produced."""
    on = _perf_schema_on(s)
    result: dict[str, Any] = {"available": True, "performance_schema": on}
    if not on:
        result["note"] = (
            "performance_schema is OFF; every tool that reads it reports unavailable. "
            "The server config needs performance_schema = ON and a restart."
        )
        result["degraded_tools"] = {
            t: ["performance_schema is OFF"] for t in _all_perf_schema_tools()
        }
        return result
    skipped: list[dict[str, str]] = []
    degraded: dict[str, list[str]] = {}

    def degrade(names: tuple[str, ...], why: str) -> None:
        for t in names:
            degraded.setdefault(t, []).append(why)

    try:
        rows = s.all("SELECT NAME, ENABLED FROM performance_schema.setup_consumers")
        present = {str(r["NAME"]).lower(): str(r["ENABLED"]).upper() == "YES" for r in rows}
        disabled = []
        for name, consumer_tools in READINESS_CONSUMER_TOOLS.items():
            if name in present and not present[name]:
                disabled.append({"name": name, "needed_by": list(consumer_tools)})
                degrade(consumer_tools, f"consumer {name} is disabled")
        result["consumers"] = {
            "checked": len([n for n in READINESS_CONSUMER_TOOLS if n in present]),
            "disabled": disabled,
        }
    except pymysql.err.MySQLError as exc:
        skipped.append({"check": "consumers", "reason": f"setup_consumers: {_msg(exc)}"})
    try:
        groups = []
        for r in s.all(_READINESS_INSTRUMENTS_SQL):
            grp = str(r.get("grp"))
            if grp not in READINESS_INSTRUMENT_GROUPS:
                continue
            label, group_tools = READINESS_INSTRUMENT_GROUPS[grp]
            total, enabled = int(_num(r.get("total"))), int(_num(r.get("enabled")))
            off = total - enabled
            # memory/% has mixed defaults (5.7 enables few); only "none enabled" counts as off
            bad = enabled == 0 if grp == "memory" else off > 0
            groups.append(
                {
                    "group": grp,
                    "instruments": label,
                    "total": total,
                    "enabled": enabled,
                    "disabled": off,
                    "needed_by": list(group_tools),
                    "ok": not bad,
                }
            )
            if bad:
                degrade(group_tools, f"{off} of {total} {label} instruments are disabled")
        groups.sort(key=lambda g: str(g["group"]))
        result["instruments"] = {"groups": groups}
    except pymysql.err.MySQLError as exc:
        skipped.append({"check": "instruments", "reason": f"setup_instruments: {_msg(exc)}"})
    variables: dict[str, Any] = {}
    try:
        for r in s.all("SHOW GLOBAL VARIABLES LIKE 'performance_schema%'"):
            if str(r.get("Variable_name")).lower() in _READINESS_VARS:
                variables[str(r["Variable_name"]).lower()] = r.get("Value")
    except pymysql.err.MySQLError as exc:
        skipped.append({"check": "variables", "reason": _msg(exc)})
    max_len = _opt_int(variables, "performance_schema_max_digest_length")
    digest: dict[str, Any] = {
        "max_digest_length": max_len,
        "digests_size": _opt_int(variables, "performance_schema_digests_size"),
    }
    try:
        row = s.one(_READINESS_DIGEST_SQL) or {}
        total_count = int(_num(row.get("total_count")))
        overflow = int(_num(row.get("overflow_count")))
        digest["digest_rows"] = int(_num(row.get("digest_rows")))
        digest["overflow_count"] = overflow
        digest["overflow_pct"] = round(100.0 * overflow / total_count, 1) if total_count else 0.0
        if max_len:
            t = s.one(_READINESS_TRUNCATED_SQL, [max(1, max_len - DIGEST_TRUNCATION_SLACK)]) or {}
            digest["truncated_digests"] = int(_num(t.get("n")))
        if overflow:
            degrade(
                ("top_queries", "query_review"),
                "digest table is full; new statements are counted under a NULL digest",
            )
    except pymysql.err.MySQLError as exc:
        skipped.append(
            {"check": "digest", "reason": f"events_statements_summary_by_digest: {_msg(exc)}"}
        )
    result["digest"] = digest
    try:
        lost: dict[str, int] = {}
        for r in s.all("SHOW GLOBAL STATUS LIKE 'Performance_schema%lost'"):
            name = str(r.get("Variable_name", ""))
            if name.startswith("Performance_schema") and name.endswith("_lost"):
                value = int(_num(r.get("Value")))
                if value > 0:
                    lost[name] = value
        result["lost_counters"] = dict(sorted(lost.items()))
    except pymysql.err.MySQLError as exc:
        skipped.append({"check": "lost_counters", "reason": _msg(exc)})
    result["degraded_tools"] = dict(sorted(degraded.items()))
    if skipped:
        result["skipped_checks"] = skipped
    return result
