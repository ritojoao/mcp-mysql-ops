"""Read-only operational queries. Each function takes a Session and returns JSON-able data.

The MCP layer (server.py) only wires these to tools; keeping them plain makes
them easy to test against a real server.
"""

from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Callable, Sequence
from datetime import datetime
from typing import Any

import pymysql

from . import advisor
from .collectors._common import (
    _ACCESS_DENIED as _ACCESS_DENIED,
    _IN_LIST_RE as _IN_LIST_RE,
    _NUMBER_RE as _NUMBER_RE,
    _WORD_RE as _WORD_RE,
    QUERY_TEXT_MAX as QUERY_TEXT_MAX,
    REDACTED_UNPARSEABLE as REDACTED_UNPARSEABLE,
    _deadlock_count as _deadlock_count,
    _mask_sql as _mask_sql,
    _num as _num,
    _perf_schema_on as _perf_schema_on,
    _processlist_table as _processlist_table,
    _quote_end as _quote_end,
    _rd as _rd,
    _rd_rows as _rd_rows,
    _record as _record,
    _unavailable as _unavailable,
    clamp as clamp,
    fmt_bytes as fmt_bytes,
    redact_sql as redact_sql,
)
from .collectors.clients import client_activity as client_activity
from .collectors.histograms import (
    histograms_by_column as histograms_by_column,
    parse_timestamp as parse_timestamp,
    read_histograms as read_histograms,
)
from .collectors.innodb import (
    _DASHES as _DASHES,
    _DL_CONFLICT as _DL_CONFLICT,
    _DL_HEAP as _DL_HEAP,
    _DL_HOLDS as _DL_HOLDS,
    _DL_REC_LOCK as _DL_REC_LOCK,
    _DL_STRUCTS as _DL_STRUCTS,
    _DL_TABLE_LOCK as _DL_TABLE_LOCK,
    _DL_TABLES_IN_USE as _DL_TABLES_IN_USE,
    _DL_THREAD as _DL_THREAD,
    _DL_TRX as _DL_TRX,
    _DL_TS as _DL_TS,
    _DL_TX_HEAD as _DL_TX_HEAD,
    _DL_VICTIM as _DL_VICTIM,
    _DL_WAITS as _DL_WAITS,
    _INNODB_METRIC_SUBSYSTEMS as _INNODB_METRIC_SUBSYSTEMS,
    _INNODB_STATUS_NAMES as _INNODB_STATUS_NAMES,
    _INNODB_VARIABLE_NAMES as _INNODB_VARIABLE_NAMES,
    _IPV4 as _IPV4,
    _IS_LOCK_WAITS as _IS_LOCK_WAITS,
    _LOG_LSN_FIELDS as _LOG_LSN_FIELDS,
    _LOG_LSN_RE as _LOG_LSN_RE,
    _LOG_PENDING_RE as _LOG_PENDING_RE,
    _MDL_WAITS as _MDL_WAITS,
    _PS_LOCK_WAITS as _PS_LOCK_WAITS,
    DEADLOCK_QUERY_MAX as DEADLOCK_QUERY_MAX,
    DEADLOCK_RAW_MAX as DEADLOCK_RAW_MAX,
    DEADLOCK_RECORD_MAX as DEADLOCK_RECORD_MAX,
    _blocking_tree as _blocking_tree,
    _fill_deadlock_tx as _fill_deadlock_tx,
    _history_list_length as _history_list_length,
    _new_deadlock_tx as _new_deadlock_tx,
    _no_record as _no_record,
    _parse_lock_line as _parse_lock_line,
    _server_now as _server_now,
    _split_thread_tail as _split_thread_tail,
    _unquote_ident as _unquote_ident,
    deadlock_age_seconds as deadlock_age_seconds,
    deadlock_analysis as deadlock_analysis,
    innodb_metrics as innodb_metrics,
    innodb_status as innodb_status,
    lock_waits as lock_waits,
    long_transactions as long_transactions,
    parse_deadlock as parse_deadlock,
    parse_innodb_log_section as parse_innodb_log_section,
    parse_innodb_status as parse_innodb_status,
    redact_deadlock as redact_deadlock,
    summarize_innodb as summarize_innodb,
)
from .collectors.replication import (
    applier_status as applier_status,
    binlog_files as binlog_files,
    cluster_status as cluster_status,
    gtid_count as gtid_count,
    gtid_status as gtid_status,
    normalize_replica_row as normalize_replica_row,
    parse_gtid_set as parse_gtid_set,
    parse_mariadb_gtid_pos as parse_mariadb_gtid_pos,
    replication_status as replication_status,
    summarize_binlog_files as summarize_binlog_files,
)
from .db import Session

SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
_SYS_PLACEHOLDERS = ",".join(["%s"] * len(SYSTEM_SCHEMAS))


# ---------------------------------------------------------------------------
# Server


SERVER_INFO_VARS = (
    "hostname",
    "port",
    "server_id",
    "server_uuid",
    "version",
    "version_comment",
    "read_only",
    "super_read_only",
    "innodb_read_only",
    "log_bin",
    "binlog_format",
    "gtid_mode",
    "gtid_strict_mode",
    "performance_schema",
    "innodb_buffer_pool_size",
    "max_connections",
    "character_set_server",
    "collation_server",
    "time_zone",
    "system_time_zone",
)


def server_info(s: Session) -> dict[str, Any]:
    variables = s.variables(SERVER_INFO_VARS)
    status = s.status(["Uptime"])
    sys_schema = s.scalar(
        "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = 'sys'"
    )
    sizes = (
        s.one(
            f"""SELECT COUNT(DISTINCT TABLE_SCHEMA) AS schema_count,
                   COUNT(*) AS table_count,
                   COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS total_bytes
            FROM information_schema.TABLES
            WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})""",
            SYSTEM_SCHEMAS,
        )
        or {}
    )
    uptime = int(_num(status.get("Uptime")))
    return {
        "flavor": s.info.flavor,
        "version": s.info.version_str,
        "version_raw": s.info.raw,
        "uptime_seconds": uptime,
        "uptime_human": _human_duration(uptime),
        "user_data": {
            "schemas": sizes.get("schema_count"),
            "tables": sizes.get("table_count"),
            "total_bytes": sizes.get("total_bytes"),
            "total_size": fmt_bytes(sizes.get("total_bytes")),
        },
        "sys_schema_installed": bool(sys_schema),
        "compat": {
            "replica_status": s.info.replica_status_sql()[0],
            "binlog_status": s.info.binlog_status_sql()[0],
            "lock_waits_source": s.info.lock_waits_source,
        },
        "variables": variables,
    }


def _human_duration(seconds: int) -> str:
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, _ = divmod(rem, 60)
    return f"{days}d {hours}h {minutes}m"


def summarize_status(
    status: dict[str, Any], variables: dict[str, Any], deadlocks: int | None = None
) -> dict[str, Any]:
    """Turn raw SHOW GLOBAL STATUS counters into ratios plus findings. Pure function.

    deadlocks: value for servers without the Innodb_deadlocks status counter (MySQL reads it
    from INNODB_METRICS); ignored when the counter is present.
    """

    def g(k: str) -> float:
        return _num(status.get(k))

    uptime = max(g("Uptime"), 1.0)
    max_conn = _num(variables.get("max_connections"), 0)
    reads = g("Innodb_buffer_pool_reads")
    read_requests = g("Innodb_buffer_pool_read_requests")
    hit_ratio = (1 - reads / read_requests) * 100 if read_requests else None
    tmp_tables = g("Created_tmp_tables")
    tmp_disk_pct = g("Created_tmp_disk_tables") / tmp_tables * 100 if tmp_tables else 0.0
    pages_total = g("Innodb_buffer_pool_pages_total")
    dirty_pct = g("Innodb_buffer_pool_pages_dirty") / pages_total * 100 if pages_total else 0.0
    conn_pct = g("Max_used_connections") / max_conn * 100 if max_conn else None

    summary = {
        "uptime_seconds": int(uptime),
        "connections": {
            "threads_connected": int(g("Threads_connected")),
            "threads_running": int(g("Threads_running")),
            "max_used_connections": int(g("Max_used_connections")),
            "max_connections": int(max_conn) if max_conn else None,
            "peak_utilization_pct": round(conn_pct, 1) if conn_pct is not None else None,
            "aborted_clients": int(g("Aborted_clients")),
            "aborted_connects": int(g("Aborted_connects")),
            "threads_created": int(g("Threads_created")),
        },
        "throughput": {
            "questions": int(g("Questions")),
            "qps_avg": round(g("Questions") / uptime, 2),
            "com_select": int(g("Com_select")),
            "com_insert": int(g("Com_insert")),
            "com_update": int(g("Com_update")),
            "com_delete": int(g("Com_delete")),
            "slow_queries": int(g("Slow_queries")),
        },
        "innodb": {
            "buffer_pool_hit_ratio_pct": round(hit_ratio, 3) if hit_ratio is not None else None,
            "buffer_pool_pages_total": int(pages_total),
            "buffer_pool_pages_free": int(g("Innodb_buffer_pool_pages_free")),
            "buffer_pool_dirty_pct": round(dirty_pct, 2),
            "row_lock_waits": int(g("Innodb_row_lock_waits")),
            "row_lock_time_avg_ms": int(g("Innodb_row_lock_time_avg")),
            "deadlocks": int(g("Innodb_deadlocks")) if "Innodb_deadlocks" in status else deadlocks,
        },
        "temp_and_sorts": {
            "created_tmp_tables": int(tmp_tables),
            "created_tmp_disk_tables": int(g("Created_tmp_disk_tables")),
            "tmp_disk_pct": round(tmp_disk_pct, 2),
            "select_full_join": int(g("Select_full_join")),
            "sort_merge_passes": int(g("Sort_merge_passes")),
        },
        "table_cache": {
            "open_tables": int(g("Open_tables")),
            "opened_tables": int(g("Opened_tables")),
            "table_open_cache": int(_num(variables.get("table_open_cache"))) or None,
            "table_open_cache_overflows": int(g("Table_open_cache_overflows")),
        },
    }

    findings = [f["detail"] for f in advisor.status_findings(status, variables)]
    summary["findings"] = findings
    return summary


def server_status(s: Session, pattern: str | None = None) -> dict[str, Any]:
    status = s.status()
    variables = s.variables(["max_connections", "table_open_cache"])
    result = summarize_status(status, variables, deadlocks=_deadlock_count(s, status))
    if pattern:
        rows = s.all("SHOW GLOBAL STATUS LIKE %s", [pattern])
        result["matching_counters"] = {r["Variable_name"]: r["Value"] for r in rows}
    return result


SAMPLE_COUNTERS = (
    "Questions",
    "Queries",
    "Com_select",
    "Com_insert",
    "Com_update",
    "Com_delete",
    "Com_commit",
    "Com_rollback",
    "Innodb_rows_read",
    "Innodb_rows_inserted",
    "Innodb_rows_updated",
    "Innodb_rows_deleted",
    "Innodb_buffer_pool_reads",
    "Innodb_buffer_pool_read_requests",
    "Innodb_data_fsyncs",
    "Innodb_os_log_written",
    "Created_tmp_disk_tables",
    "Select_full_join",
    "Select_scan",
    "Sort_merge_passes",
    "Aborted_connects",
    "Bytes_sent",
    "Bytes_received",
    "Innodb_row_lock_waits",
)
SAMPLE_GAUGES = ("Threads_running", "Threads_connected")


def compute_status_rates(
    before: dict[str, Any], after: dict[str, Any], elapsed: float
) -> dict[str, Any]:
    """Per-second rates between two SHOW GLOBAL STATUS snapshots. Pure.

    A counter that went backwards (FLUSH STATUS, restart) has rate None and is listed in
    ``counter_resets``; it is never reported as a negative rate.
    """
    elapsed = elapsed if elapsed > 0 else 1.0
    restarted = _num(after.get("Uptime")) < _num(before.get("Uptime"))
    rates: dict[str, float | None] = {}
    deltas: dict[str, float | None] = {}
    resets: list[str] = []
    for name in SAMPLE_COUNTERS:
        if name not in before or name not in after:
            continue
        try:
            first, second = float(before[name]), float(after[name])
        except (TypeError, ValueError):
            continue
        if restarted or second < first:
            rates[name], deltas[name] = None, None
            resets.append(name)
        else:
            deltas[name] = second - first
            rates[name] = round((second - first) / elapsed, 2)
    reads, requests = (
        deltas.get("Innodb_buffer_pool_reads"),
        deltas.get("Innodb_buffer_pool_read_requests"),
    )
    miss = round(reads / requests * 100, 3) if reads is not None and requests else None
    return {
        "rates_per_second": rates,
        "counter_resets": resets,
        "server_restarted": restarted,
        "buffer_pool": {
            "miss_ratio_pct": miss,
            "read_requests_in_interval": int(requests) if requests is not None else None,
        },
        "gauges": {name: int(_num(after[name])) for name in SAMPLE_GAUGES if name in after},
    }


def status_sample(
    s: Session,
    interval_seconds: int = 10,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Two SHOW GLOBAL STATUS snapshots ``interval_seconds`` apart, as per-second rates.

    sleep and clock are injectable so tests run instantly.
    """
    interval = clamp(interval_seconds, 1, 30)
    before = s.status()
    started = clock()
    sleep(interval)
    after = s.status()
    elapsed = clock() - started
    result = compute_status_rates(before, after, elapsed if elapsed > 0 else float(interval))
    return {
        "interval_seconds": interval,
        "elapsed_seconds": round(elapsed if elapsed > 0 else float(interval), 2),
        **result,
        "findings": advisor.status_sample_findings(result),
    }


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


def connection_summary(s: Session) -> dict[str, Any]:
    by = s.all(
        f"""SELECT USER AS user, SUBSTRING_INDEX(HOST, ':', 1) AS client_host, DB AS db,
                  COMMAND AS command, COUNT(*) AS sessions, MAX(TIME) AS max_time_seconds
           FROM {_processlist_table(s)}
           GROUP BY USER, SUBSTRING_INDEX(HOST, ':', 1), DB, COMMAND
           ORDER BY sessions DESC"""
    )
    status = s.status(["Threads_connected", "Threads_running", "Max_used_connections"])
    max_conn = _num(s.variables(["max_connections"]).get("max_connections"))
    connected = _num(status.get("Threads_connected"))
    return {
        "threads_connected": int(connected),
        "threads_running": int(_num(status.get("Threads_running"))),
        "max_used_connections": int(_num(status.get("Max_used_connections"))),
        "max_connections": int(max_conn),
        "utilization_pct": round(connected / max_conn * 100, 1) if max_conn else None,
        "by_user_host_db_command": by,
    }


# ---------------------------------------------------------------------------
# DDL progress

DDL_LONG_SECONDS = 3600
DDL_BLOCKED_CRITICAL = 5
_DDL_START = re.compile(
    r"(?:ALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE|CREATE\s+(?:UNIQUE\s+|FULLTEXT\s+|SPATIAL\s+)?INDEX"
    r"|DROP\s+INDEX|OPTIMIZE\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLE)\b",
    re.I,
)
_DDL_LEADING = re.compile(r"(?:\s+|/\*(?!!|M!).*?\*/|--[ \t][^\n]*|#[^\n]*)*", re.S)
_IDENT = r"(?:`[^`]+`|[\w$]+)"
_DDL_TABLE = re.compile(
    rf"(?:ALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE|OPTIMIZE\s+(?:NO_WRITE_TO_BINLOG\s+|LOCAL\s+)?TABLE"
    rf"|\bON)\s+({_IDENT}(?:\s*\.\s*{_IDENT})?)",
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
        return s.all(_MDL_WAITS, [1000]), None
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
            pending = [m for m in pending if m.get("lock_status") == "PENDING"]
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
# Queries

TOP_QUERY_ORDER = {
    "total_latency": "SUM_TIMER_WAIT",
    "avg_latency": "AVG_TIMER_WAIT",
    "max_latency": "MAX_TIMER_WAIT",
    "exec_count": "COUNT_STAR",
    "rows_examined": "SUM_ROWS_EXAMINED",
    "no_index_used": "SUM_NO_INDEX_USED",
    "tmp_disk_tables": "SUM_CREATED_TMP_DISK_TABLES",
    "errors": "SUM_ERRORS",
}


def top_queries(
    s: Session, order_by: str = "total_latency", limit: int = 10, schema: str | None = None
) -> dict[str, Any]:
    if order_by not in TOP_QUERY_ORDER:
        raise ValueError(f"order_by must be one of {sorted(TOP_QUERY_ORDER)}")
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    where = ["DIGEST_TEXT IS NOT NULL"]
    args: list[Any] = []
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 200))
    has_q = _has_digest_quantiles(s)
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                   COUNT_STAR AS exec_count,
                   ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                   ROUND(AVG_TIMER_WAIT / 1e12, 6) AS avg_latency_s,
                   ROUND(MAX_TIMER_WAIT / 1e12, 6) AS max_latency_s,
                   ROUND(SUM_LOCK_TIME / 1e12, 6) AS lock_latency_s,
                   SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                   SUM_ROWS_AFFECTED AS rows_affected, SUM_NO_INDEX_USED AS no_index_used,
                   SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
                   SUM_SORT_MERGE_PASSES AS sort_merge_passes, SUM_ERRORS AS errors,
                   FIRST_SEEN AS first_seen,
                   LAST_SEEN AS last_seen{_QUANTILE_SELECT if has_q else ""}
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY {TOP_QUERY_ORDER[order_by]} DESC
            LIMIT %s""",
        args,
    )
    for r in rows:
        ex, sent = _num(r.get("rows_examined")), _num(r.get("rows_sent"))
        r["rows_examined_per_sent"] = round(ex / sent, 1) if sent else None
    result: dict[str, Any] = {"available": True, "order_by": order_by, "queries": rows}
    if not has_q:
        result["quantiles_note"] = QUANTILES_NOTE
    return result


QUANTILES_NOTE = (
    "p95_ms / p99_ms are absent: QUANTILE_95 / QUANTILE_99 exist only on MySQL 8.0+ "
    "(not MariaDB or 5.7)."
)
_QUANTILE_SELECT = """,
                   ROUND(QUANTILE_95 / 1e9, 3) AS p95_ms, ROUND(QUANTILE_99 / 1e9, 3) AS p99_ms"""


def _has_digest_quantiles(s: Session) -> bool:
    """QUANTILE_95/99 columns of the digest summary exist on MySQL 8.0+ only."""
    return not s.info.is_mariadb and s.info.at_least(8, 0, 0)


_DIGEST_COUNTERS = ("calls", "timer_ps", "rows_examined", "rows_sent", "no_index_used", "tmp_disk")


def _digest_key(row: dict[str, Any]) -> tuple[Any, Any]:
    return (row.get("schema"), row.get("digest"))


def compute_digest_deltas(
    first: Sequence[dict[str, Any]], second: Sequence[dict[str, Any]], elapsed: float
) -> dict[str, Any]:
    """Per-digest activity between two snapshots of the digest summary. Pure.

    Rows carry ``schema``, ``digest``, ``query``, ``calls``, ``timer_ps`` (SUM_TIMER_WAIT),
    ``rows_examined``, ``rows_sent``, ``no_index_used``, ``tmp_disk`` and optionally ``p95_ps`` /
    ``p99_ps``. A digest only in ``second`` counts from zero; a digest whose counters went down
    (the table was truncated in between) is listed in ``reset_digests`` and dropped; a digest with
    no new calls is left out. Rates are ``None`` when ``elapsed`` is not positive. Result is
    sorted by the delta of ``timer_ps``, highest first.
    """
    before = {_digest_key(r): r for r in first}
    digests: list[dict[str, Any]] = []
    resets: list[dict[str, Any]] = []
    new = 0

    def rate(v: float) -> float | None:
        return round(v / elapsed, 3) if elapsed > 0 else None

    for row in second:
        key = _digest_key(row)
        prev = before.get(key)
        if prev is None:
            new += 1
            base = {c: 0.0 for c in _DIGEST_COUNTERS}
        else:
            base = {c: _num(prev.get(c)) for c in _DIGEST_COUNTERS}
        cur = {c: _num(row.get(c)) for c in _DIGEST_COUNTERS}
        if any(cur[c] < base[c] for c in _DIGEST_COUNTERS):
            resets.append(
                {
                    "digest": row.get("digest"),
                    "schema": row.get("schema"),
                    "reason": "counters decreased between snapshots (digest table truncated)",
                }
            )
            continue
        d = {c: cur[c] - base[c] for c in _DIGEST_COUNTERS}
        if d["calls"] <= 0:
            continue
        out: dict[str, Any] = {
            "schema": row.get("schema"),
            "digest": row.get("digest"),
            "query": row.get("query"),
            "calls": int(d["calls"]),
            "calls_per_s": rate(d["calls"]),
            "avg_latency_ms": round(d["timer_ps"] / d["calls"] / 1e9, 3),
            "total_latency_ms": round(d["timer_ps"] / 1e9, 3),
            "rows_examined_per_s": rate(d["rows_examined"]),
            "rows_sent_per_s": rate(d["rows_sent"]),
            "no_index_used_delta": int(d["no_index_used"]),
            "tmp_disk_tables_delta": int(d["tmp_disk"]),
            "_timer": d["timer_ps"],
        }
        if row.get("p95_ps") is not None:
            out["p95_ms"] = round(_num(row["p95_ps"]) / 1e9, 3)
            out["p99_ms"] = round(_num(row.get("p99_ps")) / 1e9, 3)
        digests.append(out)
    digests.sort(key=lambda r: r["_timer"], reverse=True)
    for r in digests:
        del r["_timer"]
    return {"digests": digests, "reset_digests": resets, "new_digests": new}


def workload_sample(
    s: Session,
    interval_seconds: int = 10,
    limit: int = 20,
    schema: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Digest activity during a short window (two snapshots), ranked by latency added.

    sleep and clock are injectable so tests run instantly.
    """
    interval = clamp(interval_seconds, 1, 60)
    limit = clamp(limit, 1, 200)
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    has_q = _has_digest_quantiles(s)
    where = "DIGEST_TEXT IS NOT NULL"
    args: list[Any] = []
    if schema:
        where += " AND SCHEMA_NAME = %s"
        args.append(schema)
    quant = ", QUANTILE_95 AS p95_ps, QUANTILE_99 AS p99_ps" if has_q else ""
    sql = f"""SELECT SCHEMA_NAME AS `schema`, DIGEST AS digest,
                     LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                     COUNT_STAR AS calls, SUM_TIMER_WAIT AS timer_ps,
                     SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                     SUM_NO_INDEX_USED AS no_index_used,
                     SUM_CREATED_TMP_DISK_TABLES AS tmp_disk{quant}
              FROM performance_schema.events_statements_summary_by_digest
              WHERE {where} LIMIT 20000"""
    first = s.all(sql, args)
    started = clock()
    sleep(interval)
    second = s.all(sql, args)
    elapsed = clock() - started
    if elapsed <= 0:
        elapsed = float(interval)
    result = compute_digest_deltas(first, second, elapsed)
    ranked = result["digests"]
    for r in ranked:
        r["query"] = _rd(s, r["query"])
    out: dict[str, Any] = {
        "available": True,
        "interval_seconds": interval,
        "elapsed_seconds": round(elapsed, 2),
        "digests_active": len(ranked),
        "new_digests": result["new_digests"],
        "reset_digests": result["reset_digests"],
        "digests": ranked[:limit],
    }
    if has_q:
        out["quantiles_note"] = (
            "p95_ms / p99_ms are cumulative since the digest was created or truncated, "
            "not limited to this window."
        )
    else:
        out["quantiles_note"] = QUANTILES_NOTE
    return out


# ---------------------------------------------------------------------------
# Storage


def table_sizes(
    s: Session, schema: str | None = None, limit: int = 20, fresh_stats: bool = False
) -> dict[str, Any]:
    if fresh_stats and s.info.has_stats_expiry:
        s.try_set("SET SESSION information_schema_stats_expiry = 0")
    where = ["TABLE_TYPE = 'BASE TABLE'", f"TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})"]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("TABLE_SCHEMA = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 1000))
    rows = s.all(
        f"""SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, ENGINE AS engine,
                   ROW_FORMAT AS row_format, TABLE_ROWS AS rows_estimate,
                   DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes,
                   DATA_FREE AS free_bytes, DATA_LENGTH + INDEX_LENGTH AS total_bytes,
                   UPDATE_TIME AS update_time
            FROM information_schema.TABLES
            WHERE {" AND ".join(where)}
            ORDER BY total_bytes DESC
            LIMIT %s""",
        args,
    )
    for r in rows:
        r["total_size"] = fmt_bytes(r["total_bytes"])
        total = _num(r["total_bytes"]) + _num(r["free_bytes"])
        r["free_pct"] = round(_num(r["free_bytes"]) / total * 100, 1) if total else 0.0
    note = None
    if s.info.has_stats_expiry and not fresh_stats:
        note = (
            "MySQL 8 caches these statistics (information_schema_stats_expiry); "
            "pass fresh_stats=true for current values."
        )
    return {"tables": rows, "note": note}


def index_sizes(s: Session, schema: str | None = None, limit: int = 30) -> dict[str, Any]:
    where = ["s.stat_name = 'size'", f"s.database_name NOT IN ({_SYS_PLACEHOLDERS})"]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("s.database_name = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 1000))
    try:
        rows = s.all(
            f"""SELECT s.database_name AS table_schema, s.table_name, s.index_name,
                       s.stat_value AS pages, s.stat_value * @@innodb_page_size AS size_bytes
                FROM mysql.innodb_index_stats s
                WHERE {" AND ".join(where)}
                ORDER BY size_bytes DESC
                LIMIT %s""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"mysql.innodb_index_stats not readable: {exc.args[-1]}")
    for r in rows:
        r["size"] = fmt_bytes(r["size_bytes"])
    return {"available": True, "indexes": rows, "note": "Sizes come from persistent InnoDB stats."}


_PS_TO_MS = 1e9  # performance_schema timers are picoseconds
_IO_MISSING = (1054, 1146, 1109)  # unknown column / table / database: not present on this server


def _ms(value: Any) -> float:
    return round(_num(value) / _PS_TO_MS, 3)


def _io_section(s: Session, sql: str, args: list[Any], shape: Any) -> dict[str, Any]:
    """Run one fixed SELECT; privilege or schema gaps become an unavailable section."""
    try:
        rows = s.all(sql, args)
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else None
        if code in (*_ACCESS_DENIED, *_IO_MISSING):
            return _unavailable(str(exc.args[-1]) if exc.args else str(exc))
        raise
    return {"available": True, "rows": [shape(r) for r in rows]}


def _table_io_row(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "table_schema": r["table_schema"],
        "table_name": r["table_name"],
        "read_latency_ms": _ms(r.get("sum_timer_read")),
        "write_latency_ms": _ms(r.get("sum_timer_write")),
        "total_latency_ms": _ms(r.get("sum_timer_wait")),
        "rows_fetched": int(_num(r.get("count_fetch"))),
        "rows_inserted": int(_num(r.get("count_insert"))),
        "rows_updated": int(_num(r.get("count_update"))),
        "rows_deleted": int(_num(r.get("count_delete"))),
    }


def _file_row(r: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {k: r[k] for k in ("file_name", "event_name") if k in r}
    out.update(
        {
            "count_read": int(_num(r.get("count_read"))),
            "count_write": int(_num(r.get("count_write"))),
            "bytes_read": int(_num(r.get("bytes_read"))),
            "bytes_written": int(_num(r.get("bytes_written"))),
            "read_latency_ms": _ms(r.get("sum_timer_read")),
            "write_latency_ms": _ms(r.get("sum_timer_write")),
            "total_latency_ms": _ms(r.get("sum_timer_wait")),
        }
    )
    return out


def _wait_row(r: dict[str, Any]) -> dict[str, Any]:
    count = _num(r.get("count_star"))
    total = _num(r.get("sum_timer_wait"))
    return {
        "event_name": r["event_name"],
        "count": int(count),
        "total_latency_ms": _ms(total),
        "avg_latency_ms": round(total / count / _PS_TO_MS, 3) if count else 0.0,
        "max_latency_ms": _ms(r.get("max_timer_wait")),
    }


_FILE_COLUMNS = """COUNT_READ AS count_read, COUNT_WRITE AS count_write,
           SUM_NUMBER_OF_BYTES_READ AS bytes_read, SUM_NUMBER_OF_BYTES_WRITE AS bytes_written,
           SUM_TIMER_READ AS sum_timer_read, SUM_TIMER_WRITE AS sum_timer_write,
           SUM_TIMER_WAIT AS sum_timer_wait"""


def io_hotspots(s: Session, schema: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Hot tables, busiest files and top non-idle waits from performance_schema summaries.

    Fixed SELECTs only. ``schema`` (bound parameter) filters the table section. Counters are
    cumulative since server start or the last TRUNCATE of the summary tables.
    """
    limit = clamp(limit, 1, 200)
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF (set performance_schema = ON and restart)")

    where = [
        "OBJECT_TYPE = 'TABLE'",
        f"OBJECT_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})",
        "COUNT_STAR > 0",
    ]
    targs: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("OBJECT_SCHEMA = %s")
        targs.append(schema)
    targs.append(limit)
    tables = _io_section(
        s,
        f"""SELECT OBJECT_SCHEMA AS table_schema, OBJECT_NAME AS table_name,
                   COUNT_FETCH AS count_fetch, COUNT_INSERT AS count_insert,
                   COUNT_UPDATE AS count_update, COUNT_DELETE AS count_delete,
                   SUM_TIMER_READ AS sum_timer_read, SUM_TIMER_WRITE AS sum_timer_write,
                   SUM_TIMER_WAIT AS sum_timer_wait
            FROM performance_schema.table_io_waits_summary_by_table
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        targs,
        _table_io_row,
    )
    by_event = _io_section(
        s,
        f"""SELECT EVENT_NAME AS event_name, {_FILE_COLUMNS}
            FROM performance_schema.file_summary_by_event_name
            WHERE COUNT_STAR > 0 ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _file_row,
    )
    by_instance = _io_section(
        s,
        f"""SELECT FILE_NAME AS file_name, EVENT_NAME AS event_name, {_FILE_COLUMNS}
            FROM performance_schema.file_summary_by_instance
            WHERE COUNT_STAR > 0
            ORDER BY (SUM_NUMBER_OF_BYTES_READ + SUM_NUMBER_OF_BYTES_WRITE) DESC,
                     SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _file_row,
    )
    waits = _io_section(
        s,
        """SELECT EVENT_NAME AS event_name, COUNT_STAR AS count_star,
                  SUM_TIMER_WAIT AS sum_timer_wait, MAX_TIMER_WAIT AS max_timer_wait
           FROM performance_schema.events_waits_summary_global_by_event_name
           WHERE COUNT_STAR > 0 AND EVENT_NAME NOT LIKE 'idle%%'
           ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _wait_row,
    )

    diagnostics: dict[str, Any] = {"hints": []}
    try:
        inst = s.one(
            """SELECT COUNT(*) AS total, SUM(ENABLED = 'YES') AS enabled
               FROM performance_schema.setup_instruments WHERE NAME LIKE 'wait/%%'""",
            [],
        )
        total, enabled = (
            int(_num((inst or {}).get("total"))),
            int(_num((inst or {}).get("enabled"))),
        )
        diagnostics["wait_instruments"] = {"total": total, "enabled": enabled}
        consumers = s.all(
            """SELECT NAME AS name FROM performance_schema.setup_consumers
               WHERE ENABLED = 'NO' AND NAME IN ('global_instrumentation', 'thread_instrumentation')
               ORDER BY NAME""",
            [],
        )
        diagnostics["consumers_disabled"] = [c["name"] for c in consumers]
        if enabled == 0:
            diagnostics["hints"].append(
                "No wait/% instruments are enabled; waits and file I/O stay empty. Enable them in "
                "performance_schema.setup_instruments (or --performance-schema-instrument)."
            )
        elif enabled < total:
            diagnostics["hints"].append(
                f"{total - enabled} of {total} wait/% instruments are disabled; "
                "some waits are not counted."
            )
        if diagnostics["consumers_disabled"]:
            diagnostics["hints"].append(
                "Consumers off: "
                + ", ".join(diagnostics["consumers_disabled"])
                + "; wait summaries are not collected."
            )
    except pymysql.err.MySQLError as exc:
        diagnostics["setup"] = _unavailable(str(exc.args[-1]) if exc.args else str(exc))

    return {
        "available": True,
        "schema": schema,
        "limit": limit,
        "table_io": tables,
        "file_io": {"by_event": by_event, "by_instance": by_instance},
        "waits": waits,
        "diagnostics": diagnostics,
        "note": "Latencies in ms; counters are cumulative since startup. The file sections are not "
        "filtered by schema.",
    }


def unused_indexes(s: Session, schema: str | None = None, limit: int = 50) -> dict[str, Any]:
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    where = [
        "u.INDEX_NAME IS NOT NULL",
        "u.INDEX_NAME <> 'PRIMARY'",
        "u.COUNT_READ = 0",
        "st.NON_UNIQUE = 1",  # UNIQUE indexes enforce constraints; never suggest dropping them
        f"u.OBJECT_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("u.OBJECT_SCHEMA = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 1000))
    rows = s.all(
        f"""SELECT u.OBJECT_SCHEMA AS table_schema, u.OBJECT_NAME AS table_name,
                   u.INDEX_NAME AS index_name, u.COUNT_WRITE AS writes_since_start
            FROM performance_schema.table_io_waits_summary_by_index_usage u
            JOIN information_schema.STATISTICS st
              ON st.TABLE_SCHEMA = u.OBJECT_SCHEMA AND st.TABLE_NAME = u.OBJECT_NAME
             AND st.INDEX_NAME = u.INDEX_NAME AND st.SEQ_IN_INDEX = 1
            WHERE {" AND ".join(where)}
            ORDER BY u.OBJECT_SCHEMA, u.OBJECT_NAME, u.INDEX_NAME
            LIMIT %s""",
        args,
    )
    uptime = int(_num(s.status(["Uptime"]).get("Uptime")))
    for row in rows:
        advisor.with_safer_step(s.info, row)
    result: dict[str, Any] = {
        "available": True,
        "indexes": rows,
        "observed_for_seconds": uptime,
        "note": "Non-unique indexes never read since server start (writes still cost). UNIQUE "
        "indexes are never listed because they enforce constraints. Counters reset on "
        "restart; an index used only by monthly jobs can look unused.",
    }
    removal_note = advisor.index_removal_advice(s.info)[1]
    if removal_note and rows:
        result["safer_step_note"] = removal_note
    return result


# ---------------------------------------------------------------------------
# Configuration and accounts

KEY_VARIABLES = (
    "innodb_buffer_pool_size",
    "innodb_buffer_pool_instances",
    "innodb_log_file_size",
    "innodb_redo_log_capacity",
    "innodb_flush_log_at_trx_commit",
    "innodb_flush_method",
    "innodb_io_capacity",
    "innodb_io_capacity_max",
    "innodb_file_per_table",
    "innodb_lock_wait_timeout",
    "innodb_deadlock_detect",
    "innodb_print_all_deadlocks",
    "transaction_isolation",
    "tx_isolation",
    "max_connections",
    "max_user_connections",
    "thread_cache_size",
    "table_open_cache",
    "table_definition_cache",
    "open_files_limit",
    "tmp_table_size",
    "max_heap_table_size",
    "sort_buffer_size",
    "join_buffer_size",
    "max_allowed_packet",
    "wait_timeout",
    "interactive_timeout",
    "lock_wait_timeout",
    "long_query_time",
    "slow_query_log",
    "log_bin",
    "binlog_format",
    "binlog_row_image",
    "sync_binlog",
    "binlog_expire_logs_seconds",
    "expire_logs_days",
    "gtid_mode",
    "read_only",
    "super_read_only",
    "relay_log_recovery",
    "log_replica_updates",
    "log_slave_updates",
    "replica_parallel_workers",
    "slave_parallel_workers",
    "replica_preserve_commit_order",
    "slave_preserve_commit_order",
    "sql_mode",
    "performance_schema",
    "default_authentication_plugin",
    "require_secure_transport",
)


def variables(s: Session, pattern: str | None = None, limit: int = 200) -> dict[str, Any]:
    if pattern:
        rows = s.all("SHOW GLOBAL VARIABLES LIKE %s", [pattern])
        rows = rows[: clamp(limit, 1, 2000)]
        return {"pattern": pattern, "variables": {r["Variable_name"]: r["Value"] for r in rows}}
    return {"pattern": None, "variables": s.variables(KEY_VARIABLES)}


_SECRET_COLUMNS = {"password", "authentication_string", "user_attributes", "priv"}


def users(s: Session) -> dict[str, Any]:
    cols = [
        r["c"]
        for r in s.all(
            """SELECT COLUMN_NAME AS c FROM information_schema.COLUMNS
               WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'user'
               ORDER BY ORDINAL_POSITION"""
        )
    ]
    if not cols:
        return _unavailable("cannot read mysql.user columns (needs SELECT on mysql.user)")
    shown = [
        c
        for c in cols
        if c.lower() not in _SECRET_COLUMNS
        and (
            c in ("User", "Host", "plugin", "account_locked", "password_expired", "is_role")
            or c in ("password_last_changed", "password_lifetime", "max_connections", "ssl_type")
            or c in ("Super_priv", "Grant_priv", "File_priv", "Shutdown_priv", "Process_priv")
            or c in ("Repl_slave_priv", "Create_user_priv")
        )
    ]
    # every *_priv flag is read to tell "all global privileges"; none is echoed unless in `shown`
    privs = [c for c in cols if c.endswith("_priv") and c not in shown]
    keep = shown + privs
    select = ", ".join(f"`{c}`" for c in keep)
    empty_pw = (
        "(authentication_string = '' AND plugin IN "
        "('', 'mysql_native_password', 'caching_sha2_password', 'sha256_password'))"
        if "authentication_string" in cols
        else "0"
    )
    if "Password" in cols and "authentication_string" in cols:
        empty_pw = (
            "(COALESCE(authentication_string, '') = '' AND COALESCE(Password, '') = '' "
            "AND plugin IN ('', 'mysql_native_password'))"
        )
    try:
        rows = s.all(
            f"SELECT {select}, {empty_pw} AS empty_password FROM mysql.user ORDER BY User, Host"
        )
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"mysql.user not readable: {exc.args[-1]}")
    own_privs = {
        (r.get("User"), r.get("Host")): _priv_state(r, [c for c in cols if c.endswith("_priv")])
        for r in rows
    }
    roles = _role_expansion(s, cols)
    lazy: dict[str, Any] = {}

    def secure_transport() -> bool | None:  # read once, only if an account needs it
        if "tls" not in lazy:
            lazy["tls"] = _secure_transport(s)
        return lazy["tls"]  # type: ignore[no-any-return]

    def default_lifetime() -> int | None:
        if "life" not in lazy:
            lazy["life"] = _default_password_lifetime(s)
        return lazy["life"]  # type: ignore[no-any-return]

    accounts = []
    for r in rows:
        acct = (r.get("User"), r.get("Host"))
        priv_state = own_privs[acct]
        for c in privs:
            r.pop(c, None)
        flags = []
        if r.get("plugin") == "mysql_native_password":
            flags.append("native_password")
        via = roles["by_account"].get(acct, [])
        inherited = {"superuser": False, "grant": False}
        for ru in via:
            st = own_privs.get(ru)
            if st:
                inherited["superuser"] |= st["superuser"]
                inherited["grant"] |= st["grant"]
        locked = r.get("account_locked") == "Y" or r.get("is_role") == "Y"
        remote = str(r.get("Host")) not in LOCAL_HOSTS
        if not locked and remote and (priv_state["superuser"] or inherited["superuser"]):
            flags.append("remote_superuser")
        if not locked and remote and r.get("ssl_type") == "" and secure_transport() is False:
            flags.append("remote_without_tls")
        if (
            not locked
            and "password_lifetime" in r
            and r["password_lifetime"] is None
            and default_lifetime() == 0
        ):
            flags.append("password_never_expires")
        defaults = roles.get("default_roles") or set()
        acct_defaults = [f"'{ru}'@'{rh}'" for u, h, ru, rh in sorted(defaults) if (u, h) == acct]
        if acct_defaults:
            r["default_roles"] = acct_defaults
        if via:
            r["roles"] = [f"'{u}'@'{h}'" for u, h in via]
            r["superuser_via_role"] = inherited["superuser"]
        if r.get("User") == "":
            flags.append("anonymous_user")
        if r.get("Host") == "%":
            flags.append("any_host")
        if int(_num(r.get("empty_password"))):
            flags.append("empty_password")
        if r.get("Super_priv") == "Y":
            flags.append("super_privilege")
        if r.get("Grant_priv") == "Y":
            flags.append("grant_option")
        if r.get("File_priv") == "Y":
            flags.append("file_privilege")
        r["empty_password"] = bool(int(_num(r.get("empty_password"))))
        r["flags"] = flags
        accounts.append(r)
    risky = [a for a in accounts if set(a["flags"]) & {"anonymous_user", "empty_password"}]
    out = {"count": len(accounts), "risky_count": len(risky), "accounts": accounts}
    out.update(
        {
            k: v
            for k, v in (
                ("require_secure_transport", lazy.get("tls")),
                ("default_password_lifetime", lazy.get("life")),
            )
            if k in lazy
        }
    )
    out["role_edges"] = roles["edges"]
    if roles.get("error"):
        out["roles_error"] = roles["error"]
    return out


LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
ROLE_EXPANSION_LIMIT = 20000  # role_edges rows read


def _priv_state(row: dict[str, Any], priv_cols: Sequence[str]) -> dict[str, bool]:
    """Superuser (SUPER, GRANT or every global privilege) and grant-option state of a row."""
    flags = {c: row.get(c) == "Y" for c in priv_cols if c in row}
    everything = bool(flags) and all(flags.values())
    return {
        "superuser": bool(flags.get("Super_priv") or flags.get("Grant_priv") or everything),
        "grant": bool(flags.get("Grant_priv")),
    }


def expand_roles(
    edges: Sequence[tuple[tuple[str, str], tuple[str, str]]],
) -> dict[tuple[str, str], list[tuple[str, str]]]:
    """Transitive role closure from (role, grantee) edges; cycle-safe (pure).

    Returns ``{account: [role, ...]}`` with every role the account holds directly or through
    other roles, sorted, never including the account itself.
    """
    direct: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for role, grantee in edges:
        direct.setdefault(grantee, []).append(role)
    out: dict[tuple[str, str], list[tuple[str, str]]] = {}
    for account in direct:
        seen: set[tuple[str, str]] = set()
        stack = list(direct[account])
        while stack:
            role = stack.pop()
            if role in seen:
                continue
            seen.add(role)
            stack.extend(direct.get(role, []))
        seen.discard(account)
        out[account] = sorted(seen)
    return out


def _role_expansion(s: Session, cols: Sequence[str]) -> dict[str, Any]:
    empty: dict[str, Any] = {"by_account": {}, "edges": 0}
    if s.info.is_mariadb or not s.info.at_least(8, 0, 0) or "is_role" not in cols:
        return empty
    try:
        rows = s.all(
            "SELECT FROM_USER, FROM_HOST, TO_USER, TO_HOST FROM mysql.role_edges "
            f"LIMIT {ROLE_EXPANSION_LIMIT}"
        )
    except pymysql.err.MySQLError as exc:
        return {**empty, "error": f"mysql.role_edges not readable: {exc.args[-1]}"}
    edges = [((r["FROM_USER"], r["FROM_HOST"]), (r["TO_USER"], r["TO_HOST"])) for r in rows]
    result: dict[str, Any] = {"by_account": expand_roles(edges), "edges": len(edges)}
    try:
        defaults = s.all(
            "SELECT USER, HOST, DEFAULT_ROLE_USER, DEFAULT_ROLE_HOST FROM mysql.default_roles"
        )
        result["default_roles"] = {
            (r["USER"], r["HOST"], r["DEFAULT_ROLE_USER"], r["DEFAULT_ROLE_HOST"]) for r in defaults
        }
    except pymysql.err.MySQLError as exc:
        result["error"] = f"mysql.default_roles not readable: {exc.args[-1]}"
    return result


def _secure_transport(s: Session) -> bool | None:
    if s.info.is_mariadb:
        return None
    try:
        v = s.variables(["require_secure_transport"]).get("require_secure_transport")
    except pymysql.err.MySQLError:
        return None
    return None if v is None else str(v).upper() in ("ON", "1")


def _default_password_lifetime(s: Session) -> int | None:
    try:
        v = s.variables(["default_password_lifetime"]).get("default_password_lifetime")
    except pymysql.err.MySQLError:
        return None
    return None if v is None else int(_num(v))


# ---------------------------------------------------------------------------
# Error log, memory, workload review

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
        {"available": True, **total_sec["rows"][0]} if total_sec.get("available") else total_sec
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


_REVIEW_FETCH = 1000


def query_review(s: Session, schema: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Ranked workload findings per statement digest (rules in advisor.review_digests)."""
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    limit = clamp(limit, 1, 200)
    where = [
        "DIGEST_TEXT IS NOT NULL",
        f"(SCHEMA_NAME IS NULL OR SCHEMA_NAME NOT IN ({_SYS_PLACEHOLDERS}))",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(_REVIEW_FETCH)
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                   COUNT_STAR AS exec_count,
                   ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                   ROUND(AVG_TIMER_WAIT / 1e12, 6) AS avg_latency_s,
                   ROUND(MAX_TIMER_WAIT / 1e12, 6) AS max_latency_s,
                   ROUND(SUM_LOCK_TIME / 1e12, 6) AS lock_latency_s,
                   SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                   SUM_ROWS_AFFECTED AS rows_affected, SUM_NO_INDEX_USED AS no_index_used,
                   SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
                   SUM_SORT_MERGE_PASSES AS sort_merge_passes, SUM_ERRORS AS errors,
                   FIRST_SEEN AS first_seen, LAST_SEEN AS last_seen
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC
            LIMIT %s""",
        args,
    )
    findings = advisor.review_digests(rows, limit)
    return {
        "available": True,
        "digests_examined": len(rows),
        "note": "Computed over the heaviest digests by total latency since the last reset.",
        "thresholds": advisor.query_review_thresholds(),
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# Advisors: config_review, health_check, schema_review, explain_digest


def _user_data_bytes(s: Session) -> int | None:
    value = s.scalar(
        f"""SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0)
            FROM information_schema.TABLES
            WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})""",
        SYSTEM_SCHEMAS,
    )
    return int(_num(value)) if value is not None else None


def detect_role(
    s: Session, variables: dict[str, Any]
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Replica if SHOW REPLICA STATUS returns rows; source if log_bin is ON and SHOW REPLICAS is
    not empty. Unreadable parts stay None and come back as skipped_checks entries."""
    role: dict[str, Any] = {"replica": None, "source": None}
    skipped: list[dict[str, str]] = []
    try:
        _, rows = s.first_supported(s.info.replica_status_sql())
        role["replica"] = bool(rows)
    except pymysql.err.MySQLError as exc:
        skipped.append(advisor._skipped("config_review.replica_role", exc.args[-1]))
    if "log_bin" in variables and not advisor._is_on(variables["log_bin"]):
        role["source"] = False
    elif "log_bin" in variables:
        try:
            _, rows = s.first_supported(s.info.replica_hosts_sql())
            role["source"] = bool(rows)
        except pymysql.err.MySQLError as exc:
            skipped.append(advisor._skipped("config_review.source_role", exc.args[-1]))
    return role, skipped


_CONFIG_STATUS = ("Uptime", "Com_insert", "Com_update", "Com_delete", "Com_replace")


def config_review(s: Session) -> dict[str, Any]:
    variables = s.variables(advisor.CONFIG_VARIABLES)
    status = s.status(_CONFIG_STATUS)
    role, skipped = detect_role(s, variables)
    findings, checked = advisor.run_config_rules(
        variables, status, s.info, _user_data_bytes(s), role
    )
    return {
        "role": {
            "replica": role["replica"],
            "source": role["source"],
            "standalone": role["replica"] is False and role["source"] is False,
        },
        "findings": advisor.sort_findings(findings),
        "counts_by_severity": advisor.counts_by_severity(findings),
        "checked_rules": checked,
        "skipped_checks": skipped,
    }


# ---------------------------------------------------------------------------
# Account privileges, performance_schema readiness, session safety

_READ_ONLY_VARS = ("transaction_read_only", "tx_read_only")


def _instrumentation_state(
    s: Session, result: dict[str, Any], errors: dict[str, str]
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    try:
        names = list(advisor.CONSUMER_NEEDS)
        marks = ",".join(["%s"] * len(names))
        rows = s.all(
            f"SELECT NAME, ENABLED FROM performance_schema.setup_consumers WHERE NAME IN ({marks})",
            names,
        )
        out["consumers_disabled"] = [
            {"name": r["NAME"], "needed_by": list(advisor.CONSUMER_NEEDS[r["NAME"]])}
            for r in rows
            if str(r["ENABLED"]).upper() != "YES"
        ]
        names = list(advisor.INSTRUMENT_NEEDS)
        marks = ",".join(["%s"] * len(names))
        rows = s.all(
            "SELECT NAME, ENABLED FROM performance_schema.setup_instruments "
            f"WHERE NAME IN ({marks})",
            names,
        )
        out["instruments_disabled"] = [
            {"name": r["NAME"], "needed_by": list(advisor.INSTRUMENT_NEEDS[r["NAME"]])}
            for r in rows
            if str(r["ENABLED"]).upper() != "YES"
        ]
        mem = s.one(
            "SELECT COUNT(*) AS total, SUM(ENABLED = 'YES') AS enabled "
            "FROM performance_schema.setup_instruments WHERE NAME LIKE 'memory/%'"
        )
        if mem and mem.get("total"):
            out["memory_instruments"] = {
                "total": int(mem["total"]),
                "enabled": int(mem.get("enabled") or 0),
            }
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "instrumentation", exc)
    return out


def access_check(s: Session) -> dict[str, Any]:
    """What this account may do: excess and missing grants, instrumentation, session safety."""
    errors: dict[str, str] = {}
    result: dict[str, Any] = {"user": s.scalar("SELECT CURRENT_USER()")}

    parsed: dict[str, Any] = {"grants": [], "roles": []}
    try:
        lines = [str(next(iter(r.values()))) for r in s.all("SHOW GRANTS") if r]
        result["grant_statements"] = lines
        parsed = advisor.parse_grants(lines)
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "grants", exc)
    result["roles"] = parsed["roles"]
    if parsed["roles"]:
        result["roles_note"] = "privileges granted through roles are not expanded"
    assessment = advisor.assess_grants(parsed["grants"], s.info)
    result["excess_privileges"] = assessment["excess"]
    result["missing_grants"] = assessment["missing"]

    instr: dict[str, Any] = {}
    try:
        instr["performance_schema"] = str(s.scalar("SELECT @@performance_schema")) in ("1", "ON")
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "performance_schema", exc)
    if instr.get("performance_schema"):
        instr.update(_instrumentation_state(s, result, errors))

    session: dict[str, Any] = {}
    for var in _READ_ONLY_VARS:
        try:
            value = s.scalar(f"SELECT @@session.{var}")
        except pymysql.err.MySQLError:
            continue
        session["read_only_transaction"] = str(value) in ("1", "ON")
        break
    timeout_var = "max_statement_time" if s.info.is_mariadb else "max_execution_time"
    try:
        session["statement_timeout"] = s.scalar(f"SELECT @@session.{timeout_var}")
        session["statement_timeout_variable"] = timeout_var
    except pymysql.err.MySQLError:
        session["statement_timeout"] = None
    instr["session"] = session
    result["performance_schema"] = {k: v for k, v in instr.items() if k != "session"}
    result["session"] = session
    result["findings"] = advisor.grant_findings(assessment) + advisor.instrumentation_findings(
        instr
    )
    if errors:
        result["errors"] = errors
    return result


# ---------------------------------------------------------------------------
# Upgrade readiness


def _upgrade_sql_lists(words: Sequence[str]) -> tuple[str, list[str]]:
    return ",".join(["%s"] * len(words)), list(words)


def upgrade_check(s: Session, target: str | None = None) -> dict[str, Any]:
    """Read-only readiness report for 5.7 -> 8.0, 8.0 -> 8.4 and 8.4 -> 9.0 (cumulative).

    Fixed SELECTs over information_schema, mysql.user and global variables; each check is
    isolated and lands in ``skipped_checks`` when the account cannot run it. Raises ValueError
    for an unknown target or one that is not newer than the server.
    """
    if target is not None and target not in advisor.UPGRADE_TARGETS:
        raise ValueError(
            f"unknown target {target!r}; valid targets: {', '.join(advisor.UPGRADE_TARGETS)}"
        )
    server = {"flavor": s.info.flavor, "version": s.info.version_str}
    if s.info.is_mariadb:
        reason = (
            "MariaDB is not upgraded to a MySQL release; the MySQL 5.7/8.0/8.4 rules do not apply"
        )
        return {
            "server": server,
            "target": target,
            "unsupported_target": True,
            "reason": reason,
            "path": [],
            "findings": [],
            "counts_by_severity": advisor.counts_by_severity([]),
            "skipped_checks": [{"check": "all", "reason": reason}],
        }
    path = advisor.upgrade_path(s.info.version, target)
    target = path[-1][1]
    steps = set(path)
    skipped: list[dict[str, str]] = []
    findings: list[dict[str, Any]] = []

    def guarded(name: str, fn: Any) -> None:
        try:
            fn()
        except pymysql.err.MySQLError as exc:
            skipped.append({"check": name, "reason": str(exc.args[-1]) if exc.args else str(exc)})

    guarded("variables", lambda: _upgrade_variables(s, path, findings, skipped))
    guarded("native_password_accounts", lambda: _upgrade_native(s, target, findings))
    guarded("utf8mb3", lambda: _upgrade_utf8mb3(s, findings))
    guarded("column_types", lambda: _upgrade_column_types(s, findings))
    guarded("reserved_words", lambda: _upgrade_reserved(s, path, findings))
    if ("5.7", "8.0") in steps:
        guarded("partitioned_tables", lambda: _upgrade_partitions(s, findings))
        skipped.append(
            {
                "check": "old_temporal_columns",
                "reason": "pre-5.6.4 temporal formats are not visible in information_schema; "
                "run mysqlcheck --check-upgrade or MySQL Shell util.checkForServerUpgrade",
            }
        )
    findings.sort(key=lambda f: advisor.SEVERITIES.index(f["severity"]))
    return {
        "server": server,
        "target": target,
        "path": [f"{a}->{b}" for a, b in path],
        "findings": findings,
        "counts_by_severity": advisor.counts_by_severity(findings),
        "skipped_checks": skipped,
    }


def _upgrade_variables(
    s: Session,
    path: Sequence[tuple[str, str]],
    findings: list[dict[str, Any]],
    skipped: list[dict[str, str]],
) -> None:
    rules: dict[str, tuple[str, str, str]] = {}  # name -> (kind, default, note)
    for step in path:
        for name, kind, default, note in advisor.UPGRADE_VARIABLES.get(step, ()):
            if name not in rules or kind == "removed":
                rules[name] = (kind, default, note)
    modes = [m for step in path for m in advisor.UPGRADE_REMOVED_SQL_MODES.get(step, ())]
    names = [*rules, "sql_mode"]
    values = s.variables(names)
    set_by_user: set[str] | None = None
    if s.info.at_least(8, 0, 0):
        marks, args = _upgrade_sql_lists(list(rules))
        try:
            rows = s.all(
                "SELECT VARIABLE_NAME, VARIABLE_SOURCE FROM performance_schema.variables_info "
                f"WHERE VARIABLE_NAME IN ({marks}) AND VARIABLE_SOURCE <> 'COMPILED'",
                args,
            )
            set_by_user = {str(r["VARIABLE_NAME"]).lower() for r in rows}
        except pymysql.err.MySQLError as exc:
            skipped.append(
                {
                    "check": "variables_info",
                    "reason": f"{exc.args[-1]}; comparing with documented defaults instead",
                }
            )
    hits: dict[str, list[dict[str, Any]]] = {"removed": [], "deprecated": []}
    for name, (kind, default, note) in rules.items():
        if name not in values:
            continue
        value = values[name]
        if set_by_user is not None:
            changed = name in set_by_user
        elif name in advisor.UPGRADE_SOURCE_ONLY:
            continue
        else:
            changed = str(value).lower() != default.lower()
        if changed:
            hits[kind].append({"variable": name, "value": value, "note": note})
    if hits["removed"]:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_removed_variables",
                "critical",
                f"{len(hits['removed'])} variable(s) removed in the target and set to a "
                "non-default value",
                hits["removed"],
                "Remove them from my.cnf (and SET PERSIST state) before the upgrade; the new "
                "server refuses to start with an unknown option.",
            )
        )
    if hits["deprecated"]:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_deprecated_variables",
                "info",
                f"{len(hits['deprecated'])} deprecated variable(s) set to a non-default value",
                hits["deprecated"],
                "Still accepted by the target; move to the replacement named in each note.",
            )
        )
    sql_mode = {m.strip().upper() for m in str(values.get("sql_mode") or "").split(",")}
    bad = [m for m in modes if m in sql_mode]
    if bad:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_removed_sql_mode",
                "critical",
                "Global sql_mode contains modes removed in the target",
                bad,
                "Remove these modes from sql_mode in my.cnf; the new server rejects them.",
            )
        )


def _upgrade_native(s: Session, target: str, findings: list[dict[str, Any]]) -> None:
    severity = advisor.UPGRADE_NATIVE_PASSWORD_SEVERITY.get(target)
    if severity is None:
        return
    rows = s.all(
        "SELECT User, Host FROM mysql.user WHERE plugin = 'mysql_native_password' "
        "AND User NOT IN ('mysql.sys', 'mysql.session', 'mysql.infoschema') "
        "ORDER BY User, Host LIMIT 200"
    )
    if not rows:
        return
    state = "disabled by default in 8.4" if target == "8.4" else "removed in 9.0"
    findings.append(
        advisor.upgrade_finding(
            "upgrade_native_password",
            severity,
            f"{len(rows)} account(s) use mysql_native_password, {state}",
            [f"'{r['User']}'@'{r['Host']}'" for r in rows[:50]],
            "ALTER USER ... IDENTIFIED WITH caching_sha2_password BY '...' after checking that "
            "client libraries support it; this server never changes accounts.",
        )
    )


def _upgrade_utf8mb3(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    cols = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, COUNT(DISTINCT TABLE_NAME) AS tables_n, "
        "COUNT(*) AS columns_n FROM information_schema.COLUMNS "
        f"WHERE CHARACTER_SET_NAME IN ('utf8', 'utf8mb3') AND TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA ORDER BY columns_n DESC LIMIT 50",
        args,
    )
    tabs = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, COUNT(*) AS tables_n "
        "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
        f"AND TABLE_COLLATION REGEXP '^utf8(mb3)?_' AND TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA ORDER BY tables_n DESC LIMIT 50",
        args,
    )
    if cols or tabs:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_utf8mb3",
                "info",
                "utf8mb3 columns or tables (deprecated; utf8mb4 is the default from 8.0)",
                {"columns_by_schema": cols, "tables_by_schema": tabs},
                "Plan a conversion to utf8mb4 (check index key lengths and the new "
                "utf8mb4_0900_ai_ci default collation first); utf8mb3 still works after "
                "the upgrade.",
            )
        )


def _upgrade_column_types(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    rows = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, "
        "SUM(LOCATE('zerofill', COLUMN_TYPE) > 0) AS zerofill_n, "
        "SUM(COLUMN_TYPE REGEXP '^(float|double|real)[(][0-9]+,[0-9]+[)]') AS float_md_n, "
        "SUM(COLUMN_TYPE REGEXP '^(tinyint|smallint|mediumint|int|bigint)[(][0-9]+[)]' "
        "AND COLUMN_TYPE <> 'tinyint(1)') AS display_width_n "
        f"FROM information_schema.COLUMNS WHERE TABLE_SCHEMA NOT IN ({marks}) "
        "GROUP BY TABLE_SCHEMA "
        "HAVING zerofill_n + float_md_n + display_width_n > 0 LIMIT 50",
        args,
    )
    if rows:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_deprecated_column_types",
                "info",
                "Columns using ZEROFILL, FLOAT(M,D) or integer display width (deprecated)",
                rows,
                "They still work in 8.0 and 8.4; drop the attribute or use LPAD/ROUND in the "
                "query at a convenient time.",
            )
        )


def _upgrade_reserved(
    s: Session, path: Sequence[tuple[str, str]], findings: list[dict[str, Any]]
) -> None:
    words = sorted({w for step in path for w in advisor.UPGRADE_RESERVED_WORDS.get(step, ())})
    if not words:
        return
    marks, args = _upgrade_sql_lists(words)
    sys_marks, sys_args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    cols = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, COLUMN_NAME AS name "
        f"FROM information_schema.COLUMNS WHERE UPPER(COLUMN_NAME) IN ({marks}) "
        f"AND TABLE_SCHEMA NOT IN ({sys_marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 200",
        args + sys_args,
    )
    tabs = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS name "
        f"FROM information_schema.TABLES WHERE UPPER(TABLE_NAME) IN ({marks}) "
        f"AND TABLE_SCHEMA NOT IN ({sys_marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 200",
        args + sys_args,
    )
    if cols or tabs:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_reserved_words",
                "warning",
                "Identifiers that become reserved words in the target",
                {"columns": cols, "tables": tabs},
                "Queries that use these names unquoted fail to parse after the upgrade; quote "
                "them with backticks in application SQL, views, routines and triggers, or rename.",
            )
        )


def _upgrade_partitions(s: Session, findings: list[dict[str, Any]]) -> None:
    marks, args = _upgrade_sql_lists(SYSTEM_SCHEMAS)
    rows = s.all(
        "SELECT TABLE_SCHEMA AS schema_name, TABLE_NAME AS table_name, ENGINE AS engine "
        "FROM information_schema.TABLES WHERE TABLE_TYPE = 'BASE TABLE' "
        "AND LOCATE('partitioned', CREATE_OPTIONS) > 0 AND ENGINE <> 'InnoDB' "
        f"AND TABLE_SCHEMA NOT IN ({marks}) ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 200",
        args,
    )
    if rows:
        findings.append(
            advisor.upgrade_finding(
                "upgrade_non_innodb_partitions",
                "critical",
                f"{len(rows)} partitioned table(s) use an engine without native partitioning",
                rows,
                "MySQL 8.0 supports partitioning only in InnoDB; ALTER TABLE ... ENGINE=InnoDB "
                "or remove the partitioning before the upgrade.",
            )
        )


DEFAULT_HEALTH_BUDGET_SECONDS = 20.0
BUDGET_SKIP_REASON = "time budget exhausted"


def health_budget_seconds() -> float:
    """MYSQL_HEALTH_BUDGET_SECONDS (default 20; 0 or negative disables the budget)."""
    raw = os.environ.get("MYSQL_HEALTH_BUDGET_SECONDS", "").strip()
    try:
        return float(raw) if raw else DEFAULT_HEALTH_BUDGET_SECONDS
    except ValueError:
        return DEFAULT_HEALTH_BUDGET_SECONDS


def health_check(
    s: Session,
    budget_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """One ranked report across status, configuration, replication, transactions, locks, accounts.

    Each sub-check is isolated: a missing privilege or view lands in ``skipped_checks``. Sections
    run cheapest and most valuable first; once ``budget_seconds`` (MYSQL_HEALTH_BUDGET_SECONDS)
    is spent no further section starts, each is listed in ``skipped_checks`` and
    ``budget_exhausted`` is true. ``timings`` maps each section to its ``elapsed_ms``.
    """
    skipped: list[dict[str, str]] = []
    timings: dict[str, dict[str, int]] = {}
    budget = health_budget_seconds() if budget_seconds is None else budget_seconds
    started = clock()
    exhausted = False

    def gather(name: str, fn: Any, as_input: bool = True) -> Any:
        nonlocal exhausted
        t0 = clock()
        if budget > 0 and t0 - started >= budget:
            exhausted = True
            skipped.append({"check": name, "reason": BUDGET_SKIP_REASON})
            return None
        try:
            return fn()
        except pymysql.err.MySQLError as exc:
            msg = str(exc.args[-1]) if exc.args else str(exc)
            if as_input and exc.args and exc.args[0] in _ACCESS_DENIED:
                return _unavailable(msg)  # evaluate_health files it under skipped_checks
            skipped.append({"check": name, "reason": msg})
            return None
        finally:
            timings[name] = {"elapsed_ms": int(round((clock() - t0) * 1000))}

    status = gather("status", s.status, as_input=False)
    variables = gather(
        "variables",
        lambda: s.variables(
            tuple(advisor.CONFIG_VARIABLES) + ("table_open_cache", "innodb_max_dirty_pages_pct")
        ),
        as_input=False,
    )
    uptime = int(_num((status or {}).get("Uptime")))
    inputs: dict[str, Any] = {
        "info": s.info,
        "server": {
            "flavor": s.info.flavor,
            "version": s.info.version_str,
            "uptime_seconds": uptime,
            "uptime": _human_duration(uptime),
        },
        "status": status,
        "variables": variables,
    }
    # cheapest and most valuable first; scans of big catalogs and digest tables last
    inputs["replication"] = gather("replication", lambda: replication_status(s))
    inputs["innodb"] = gather(
        "innodb",
        lambda: innodb_metrics(s, status, variables) if status and variables else None,
        as_input=False,
    )
    inputs["long_transactions"] = gather("long_transactions", lambda: long_transactions(s, 300, 20))
    inputs["lock_waits"] = gather("lock_waits", lambda: lock_waits(s, 20))
    inputs["ddl"] = gather("ddl_progress", lambda: ddl_progress(s))
    inputs["deadlock"] = gather("deadlock", lambda: deadlock_analysis(s))
    inputs["cluster"] = gather("cluster", lambda: cluster_status(s))
    inputs["users"] = gather("users", lambda: users(s))
    inputs["access"] = gather("access", lambda: access_check(s))
    inputs["user_data_bytes"] = gather(
        "user_data_size", lambda: _user_data_bytes(s), as_input=False
    )
    inputs["error_log"] = gather(
        "error_log",
        lambda: error_log(s, advisor.ERROR_LOG_WINDOW_MINUTES, "Error", limit=200),
    )
    inputs["query_review"] = gather("query_review", lambda: query_review(s, limit=5))
    inputs["clients"] = gather("clients", lambda: client_activity(s, 20))
    inputs["skipped_checks"] = skipped
    report = advisor.evaluate_health(inputs)
    report["timings"] = timings
    report["budget_exhausted"] = exhausted
    report["budget_seconds"] = budget if budget > 0 else None
    return report


def schema_review(s: Session, schema: str | None = None, limit: int = 200) -> dict[str, Any]:
    """Design problems visible in information_schema alone (no performance_schema needed)."""
    limit = clamp(limit, 1, 1000)
    if s.info.has_stats_expiry:
        s.try_set("SET SESSION information_schema_stats_expiry = 0")  # fresh AUTO_INCREMENT
    flt_t, flt_c = "", ""
    sch_args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        flt_t, flt_c = " AND t.TABLE_SCHEMA = %s", " AND c.TABLE_SCHEMA = %s"
        sch_args.append(schema)
    tables = s.all(
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                   t.ENGINE AS ENGINE, t.TABLE_COLLATION AS TABLE_COLLATION,
                   t.TABLE_ROWS AS TABLE_ROWS, t.DATA_LENGTH AS DATA_LENGTH,
                   t.INDEX_LENGTH AS INDEX_LENGTH, t.DATA_FREE AS DATA_FREE
            FROM information_schema.TABLES t
            WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME LIMIT 20000""",
        sch_args,
    )
    pk_less = s.all(
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME, t.ENGINE AS ENGINE
            FROM information_schema.TABLES t
            WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
              AND NOT EXISTS (
                  SELECT 1 FROM information_schema.TABLE_CONSTRAINTS k
                  WHERE k.TABLE_SCHEMA = t.TABLE_SCHEMA AND k.TABLE_NAME = t.TABLE_NAME
                    AND k.CONSTRAINT_TYPE = 'PRIMARY KEY')
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME LIMIT 20000""",
        sch_args,
    )
    stats = s.all(
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                   t.INDEX_NAME AS INDEX_NAME, t.NON_UNIQUE AS NON_UNIQUE,
                   t.SEQ_IN_INDEX AS SEQ_IN_INDEX, t.COLUMN_NAME AS COLUMN_NAME,
                   t.SUB_PART AS SUB_PART, t.INDEX_TYPE AS INDEX_TYPE, t.NULLABLE AS NULLABLE
            FROM information_schema.STATISTICS t
            WHERE t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME, t.INDEX_NAME, t.SEQ_IN_INDEX LIMIT 100000""",
        sch_args,
    )
    autoinc = s.all(
        f"""SELECT c.TABLE_SCHEMA AS TABLE_SCHEMA, c.TABLE_NAME AS TABLE_NAME,
                   c.COLUMN_NAME AS COLUMN_NAME, c.COLUMN_TYPE AS COLUMN_TYPE,
                   t.AUTO_INCREMENT AS AUTO_INCREMENT
            FROM information_schema.COLUMNS c
            JOIN information_schema.TABLES t
              ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
            WHERE c.EXTRA LIKE '%%auto_increment%%' AND t.AUTO_INCREMENT IS NOT NULL
              AND c.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_c}
            LIMIT 20000""",
        sch_args,
    )
    report = advisor.review_schema(tables, pk_less, stats, autoinc, limit, s.info)
    report.update(_storage_report(s, tables, schema, limit))
    report["partitions"] = _partition_report(s, flt_t, sch_args, limit)
    skipped: list[dict[str, str]] = []
    report["stale_histograms"] = _stale_histogram_report(s, schema, limit, skipped)
    return {"schema": schema, "tables_checked": len(tables), "skipped_checks": skipped, **report}


def _stale_histogram_report(
    s: Session, schema: str | None, limit: int, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    """Histograms older than advisor.HISTOGRAM_STALE_DAYS (info only). Fail-soft."""
    hist = read_histograms(s, schema)
    if not hist.get("available"):
        reason = str(hist.get("reason"))
        skipped.append({"check": "histograms", "reason": reason})
        return {"available": False, "reason": reason, "count": 0, "items": []}
    rows = hist["histograms"]
    now = _server_now(s) if any(h.get("last_updated") for h in rows) else None
    items = advisor.stale_histograms(rows, now, parse=parse_timestamp)
    return {
        "available": True,
        "threshold_days": advisor.HISTOGRAM_STALE_DAYS,
        "histograms": len(rows),
        "count": len(items),
        "items": items[:limit],
    }


def _partition_report(s: Session, flt_t: str, sch_args: list[Any], limit: int) -> dict[str, Any]:
    try:
        rows = s.all(
            f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                       t.PARTITION_NAME AS PARTITION_NAME, t.SUBPARTITION_NAME AS SUBPARTITION_NAME,
                       t.PARTITION_METHOD AS PARTITION_METHOD,
                       t.PARTITION_ORDINAL_POSITION AS PARTITION_ORDINAL_POSITION,
                       t.PARTITION_DESCRIPTION AS PARTITION_DESCRIPTION, t.TABLE_ROWS AS TABLE_ROWS
                FROM information_schema.PARTITIONS t
                WHERE t.PARTITION_NAME IS NOT NULL
                  AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
                ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME, t.PARTITION_ORDINAL_POSITION
                LIMIT 50000""",
            sch_args,
        )
    except pymysql.err.MySQLError as exc:
        return {"available": False, "reason": f"information_schema.PARTITIONS: {exc.args[-1]}"}
    return advisor.review_partitions(rows, limit)


def _file_per_table_names(
    s: Session, tables: list[dict[str, Any]]
) -> tuple[set[str] | None, str | None]:
    """(names that own a tablespace file or None, note). None means assume file-per-table."""
    if not any(advisor._to_float(t.get("DATA_FREE")) for t in tables):
        return None, None  # nothing to attribute, skip the catalog query
    modern = not s.info.is_mariadb and s.info.at_least(8, 0, 0)
    catalog = "INNODB_TABLESPACES" if modern else "INNODB_SYS_TABLESPACES"
    try:
        rows = s.all(f"SELECT NAME FROM information_schema.{catalog} WHERE SPACE_TYPE = 'Single'")
        return {str(r["NAME"]) for r in rows}, None
    except pymysql.err.MySQLError as exc:
        why = f"information_schema.{catalog} unreadable ({exc.args[-1] if exc.args else exc})"
    value = s.variables(["innodb_file_per_table"]).get("innodb_file_per_table")
    if advisor._is_on(value):
        return None, f"{why}; assumed file-per-table because innodb_file_per_table=ON"
    return set(), f"{why}; innodb_file_per_table is not ON, so fragmentation was not assessed"


def _storage_report(
    s: Session, tables: list[dict[str, Any]], schema: str | None, limit: int
) -> dict[str, Any]:
    names, note = _file_per_table_names(s, tables)
    stats: list[dict[str, Any]] | None = None
    reason: str | None = None
    where = f"database_name NOT IN ({_SYS_PLACEHOLDERS})"
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where += " AND database_name = %s"
        args.append(schema)
    try:
        stats = s.all(
            f"""SELECT database_name, table_name, last_update, n_rows
                FROM mysql.innodb_table_stats WHERE {where} LIMIT 50000""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        if not (exc.args and exc.args[0] in (*_ACCESS_DENIED, 1146)):
            raise
        reason = (
            f"mysql.innodb_table_stats is not readable by this account ({exc.args[-1]}); "
            "see access_check"
        )
    persistent = advisor._is_on(
        s.variables(["innodb_stats_persistent"]).get("innodb_stats_persistent")
    )
    return advisor.review_storage(
        tables, names, note, stats, reason, persistent, _server_now(s), limit
    )


_DIGEST_RE = re.compile(r"^[0-9a-f]{32,64}$")
_BLOCKED_WORDS = (
    (re.compile(r"\binto\b"), "contains INTO (OUTFILE/DUMPFILE/variable)"),
    (re.compile(r"\bfor\s+(update|share)\b"), "contains FOR UPDATE/FOR SHARE"),
    (re.compile(r"\block\s+in\s+share\s+mode\b"), "contains LOCK IN SHARE MODE"),
)
_WRITE_WORDS = re.compile(r"\b(insert|update|delete|replace)\b")


def is_explainable(sql: str | None, max_len: int | None = None) -> tuple[bool, str]:
    """Safety gate for explain_digest. Returns (ok, reason). Pure.

    Accepts one complete SELECT (or WITH ... SELECT) and nothing that writes, locks or
    exports. ``max_len`` is the smallest of the performance_schema text limits; a sample that
    reaches it was cut off.
    """
    if not sql or not sql.strip():
        return False, "empty statement text"
    text = sql.strip()
    if text.endswith("..."):
        return False, "sample text is truncated (ends with '...')"
    if max_len and len(text.encode("utf-8", errors="replace")) >= max_len:
        return False, f"sample text is truncated (length reaches the {max_len} byte limit)"
    masked, error = _mask_sql(text)
    if error or masked is None:
        return False, error or "cannot parse statement"
    low = masked.lower().strip()
    if ";" in low:
        return False, "contains ';' (only a single statement is allowed)"
    if "@" in low:
        return False, "contains '@' (user variable or system variable)"
    m = re.match(r"[\s(]*(select|with)\b", low)
    if not m:
        return False, "only SELECT or WITH ... SELECT statements can be explained"
    if m.group(1) == "with" and (_WRITE_WORDS.search(low) or not re.search(r"\bselect\b", low)):
        return False, "WITH statement is not a plain SELECT"
    for pattern, reason in _BLOCKED_WORDS:
        if pattern.search(low):
            return False, reason
    return True, "ok"


def summarize_plan(plan: Any) -> dict[str, Any]:
    """Access types, full scans, filesort/temporary flags and row estimate from EXPLAIN JSON."""
    tables: list[dict[str, Any]] = []
    flags = {"filesort": False, "temporary": False}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "table_name" in node and "access_type" in node:
                rows = node.get("rows_examined_per_scan", node.get("rows"))
                tables.append(
                    {
                        "table": node["table_name"],
                        "access_type": node["access_type"],
                        "key": node.get("key"),
                        "rows": int(_num(rows)) if rows is not None else None,
                        "filtered": node.get("filtered"),
                    }
                )
            if node.get("using_filesort") is True or "filesort" in node:
                flags["filesort"] = True
            if node.get("using_temporary_table") is True or "temporary_table" in node:
                flags["temporary"] = True
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(plan)
    return {
        "tables": tables,
        "full_scans": [t["table"] for t in tables if str(t["access_type"]).upper() == "ALL"],
        "full_index_scans": [
            t["table"] for t in tables if str(t["access_type"]).lower() == "index"
        ],
        "uses_filesort": flags["filesort"],
        "uses_temporary_table": flags["temporary"],
        "rows_estimate": sum(t["rows"] or 0 for t in tables),
    }


_HISTORY_TABLES = ("events_statements_history_long", "events_statements_history")


def _find_digest_sample(s: Session, digest: str) -> tuple[str | None, str, str] | None:
    """(schema, sql, source) of a captured statement for the digest, or None."""
    if not s.info.is_mariadb and s.info.at_least(8, 0, 0):
        try:
            row = s.one(
                """SELECT SCHEMA_NAME AS schema_name, QUERY_SAMPLE_TEXT AS sample
                   FROM performance_schema.events_statements_summary_by_digest
                   WHERE DIGEST = %s AND QUERY_SAMPLE_TEXT IS NOT NULL
                   ORDER BY LAST_SEEN DESC LIMIT 1""",
                [digest],
            )
        except pymysql.err.MySQLError:
            row = None
        if row and row.get("sample"):
            return row.get("schema_name"), row["sample"], "events_statements_summary_by_digest"
    for table in _HISTORY_TABLES:
        try:
            row = s.one(
                f"""SELECT CURRENT_SCHEMA AS schema_name, SQL_TEXT AS sample
                    FROM performance_schema.{table}
                    WHERE DIGEST = %s AND SQL_TEXT IS NOT NULL
                    ORDER BY TIMER_START DESC LIMIT 1""",
                [digest],
            )
        except pymysql.err.MySQLError:
            continue
        if row and row.get("sample"):
            return row.get("schema_name"), row["sample"], table
    return None


def _redact_plan(node: Any) -> Any:
    """EXPLAIN JSON copy whose condition strings (they embed constants) are redacted."""
    if isinstance(node, dict):
        return {
            k: redact_sql(v) if isinstance(v, str) and "condition" in k else _redact_plan(v)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_redact_plan(v) for v in node]
    return node


def explain_digest(s: Session, digest: str) -> dict[str, Any]:
    """EXPLAIN FORMAT=JSON of a statement captured by performance_schema, never of caller SQL."""
    if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
        raise ValueError("digest must be 32-64 lowercase hex characters (see top_queries)")
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    found = _find_digest_sample(s, digest)
    if found is None:
        return _unavailable(
            "no captured statement for this digest. Enable the consumer "
            "events_statements_history_long (or events_statements_history) in "
            "performance_schema.setup_consumers and run the statement again."
        )
    schema, sample, source = found
    text_row = s.one(
        "SELECT LEFT(DIGEST_TEXT, %s) AS t "
        "FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST = %s LIMIT 1",
        [QUERY_TEXT_MAX, digest],
    )
    redacted = (text_row or {}).get("t")
    limits = s.variables(
        [
            "performance_schema_max_sql_text_length",
            "max_digest_length",
            "performance_schema_max_digest_length",
        ]
    )
    positive = [int(_num(v)) for v in limits.values() if _num(v) > 0]
    ok, reason = is_explainable(sample, min(positive) if positive else 1024)
    base = {"digest": digest, "schema": schema, "sample_redacted": redacted}
    if not ok:
        return {
            "available": False,
            "reason": f"captured statement cannot be explained safely: {reason}",
            **base,
        }
    try:
        if schema:
            s.conn.select_db(schema)  # COM_INIT_DB: not SQL text
        row = s.one("EXPLAIN FORMAT=JSON " + sample.strip())
    except pymysql.err.MySQLError as exc:
        return {
            "available": False,
            "reason": _rd(s, f"EXPLAIN failed: {exc.args[-1] if exc.args else exc}"),
            **base,
        }
    raw = next(iter(row.values())) if row else None
    try:
        plan = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return {
            "available": False,
            "reason": "server returned an EXPLAIN result that is not JSON",
            **base,
        }
    return {
        "available": True,
        **base,
        "sample_source": source,
        "plan": _redact_plan(plan) if getattr(s, "redact_sql", True) else plan,
        "summary": summarize_plan(plan),
    }


# ---------------------------------------------------------------------------
# index_advice

INDEX_ADVICE_DEFAULT = 10
INDEX_ADVICE_MAX = 25


def _table_indexes(s: Session, schema: str, table: str) -> dict[str, dict[str, Any]]:
    rows = s.all(
        """SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME,
                  SUB_PART, NULLABLE, INDEX_TYPE
           FROM information_schema.STATISTICS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s""",
        [schema, table],
    )
    return advisor._index_groups(rows).get((schema, table), {})


def _histogram_cache(
    s: Session, cache: dict[tuple[str, str], dict[str, Any]], schema: str, table: str
) -> dict[str, Any]:
    key = (schema, table)
    if key not in cache:
        cache[key] = read_histograms(s, schema, table)
    return cache[key]


def _histogram_skips(cache: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, str]]:
    reasons = {str(r.get("reason")) for r in cache.values() if not r.get("available")}
    return [{"check": "histograms", "reason": reason} for reason in sorted(reasons)]


def index_advice(
    s: Session, limit: int = INDEX_ADVICE_DEFAULT, schema: str | None = None
) -> dict[str, Any]:
    """Candidate indexes for full-scan digests, from the EXPLAIN JSON of captured samples.

    Each digest goes through explain_digest unchanged (captured, complete, single SELECT;
    never caller SQL, never EXPLAIN ANALYZE). The output is advisory: no DDL is executed.
    """
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    limit = clamp(limit, 1, INDEX_ADVICE_MAX)
    where = [
        "DIGEST_TEXT IS NOT NULL",
        "(SUM_NO_INDEX_USED > 0 OR SUM_NO_GOOD_INDEX_USED > 0)",
        "(DIGEST_TEXT LIKE 'SELECT %%' OR DIGEST_TEXT LIKE 'WITH %%')",
        f"(SCHEMA_NAME IS NULL OR SCHEMA_NAME NOT IN ({_SYS_PLACEHOLDERS}))",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(limit)
    digests = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query, COUNT_STAR AS exec_count
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC
            LIMIT %s""",
        args,
    )
    advice: list[dict[str, Any]] = []
    already: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    cache: dict[tuple[str, str], dict[str, Any]] = {}
    for d in digests:
        digest = d["digest"]
        if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
            continue
        result = explain_digest(s, digest)
        if not result.get("available"):
            skipped.append({"digest": digest, "reason": result.get("reason", "not explainable")})
            continue
        found = advisor.index_advice_for_plan(
            digest,
            result.get("schema") or d.get("db"),
            result.get("sample_redacted") or d.get("query"),
            result["plan"],
            lambda sch, tbl: _table_indexes(s, sch, tbl),
            lambda sch, tbl: histograms_by_column(_histogram_cache(s, cache, sch, tbl)),
        )
        for item in found["advice"]:
            item["exec_count"] = d.get("exec_count")
        advice += found["advice"]
        already += found["already_indexed"]
        skipped += found["skipped"]
    return {
        "available": True,
        "digests_examined": len(digests),
        "advice": advice,
        "already_indexed": already,
        "skipped": skipped,
        "skipped_checks": _histogram_skips(cache),
        "note": "Advisory only. Verify each suggestion with EXPLAIN after creating the index; "
        "this server never creates indexes.",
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
    r["timer_ms"] = round(_ms(r.pop("timer_wait", None)), 3)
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
# table_detail: everything the catalogs know about one table

TABLE_DIGEST_SCAN = 5000  # digests read (by total time) before matching the table name in Python
TABLE_DIGEST_TOP = 5


def _guarded(label: str, fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"{label} not readable: {exc.args[-1] if exc.args else exc}")


def _table_indexes_detail(s: Session, schema: str, table: str, rows: int | None) -> dict[str, Any]:
    stats = s.all(
        """SELECT INDEX_NAME AS index_name, NON_UNIQUE AS non_unique, SEQ_IN_INDEX AS seq,
                  COLUMN_NAME AS column_name, SUB_PART AS sub_part, INDEX_TYPE AS index_type,
                  CARDINALITY AS cardinality
           FROM information_schema.STATISTICS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
           ORDER BY INDEX_NAME, SEQ_IN_INDEX LIMIT 2000""",
        [schema, table],
    )
    sizes: dict[str, int] = {}
    size_note: str | None = None
    try:
        page = int(_num(s.variables(["innodb_page_size"]).get("innodb_page_size")) or 16384)
        for r in s.all(
            """SELECT index_name, stat_value FROM mysql.innodb_index_stats
               WHERE database_name = %s AND table_name = %s AND stat_name = 'size'""",
            [schema, table],
        ):
            sizes[str(r["index_name"])] = int(_num(r["stat_value"])) * page
    except pymysql.err.MySQLError as exc:
        size_note = f"mysql.innodb_index_stats not readable: {exc.args[-1] if exc.args else exc}"
    usage: dict[str, dict[str, Any]] = {}
    usage_note: str | None = None
    if _perf_schema_on(s):
        try:
            for r in s.all(
                """SELECT INDEX_NAME AS index_name, COUNT_READ AS reads, COUNT_WRITE AS writes
                   FROM performance_schema.table_io_waits_summary_by_index_usage
                   WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s AND INDEX_NAME IS NOT NULL""",
                [schema, table],
            ):
                usage[str(r["index_name"])] = r
        except pymysql.err.MySQLError as exc:
            usage_note = f"index usage not readable: {exc.args[-1] if exc.args else exc}"
    else:
        usage_note = "performance_schema is OFF"
    grouped: dict[str, dict[str, Any]] = {}
    for r in stats:
        name = str(r["index_name"])
        g = grouped.setdefault(
            name,
            {
                "name": name,
                "unique": not int(_num(r["non_unique"])),
                "type": r["index_type"],
                "columns": [],
                "cardinality": None,
            },
        )
        col = str(r["column_name"]) if r["column_name"] is not None else "(expression)"
        g["columns"].append(col + (f"({r['sub_part']})" if r["sub_part"] else ""))
        g["cardinality"] = r["cardinality"]  # last column carries the whole-key cardinality
    uptime = int(_num(s.status(["Uptime"]).get("Uptime"))) if usage else None
    out: list[dict[str, Any]] = []
    for name, g in grouped.items():
        card = advisor._to_float(g["cardinality"])
        g["selectivity"] = round(card / rows, 4) if card is not None and rows else None
        if name in sizes:
            g["size_bytes"] = sizes[name]
        if name in usage:
            reads, writes = usage[name]["reads"], usage[name]["writes"]
            g["reads"], g["writes"] = reads, writes
            # same rule as unused_indexes: never UNIQUE, never PRIMARY
            g["unused_candidate"] = name != "PRIMARY" and not g["unique"] and int(_num(reads)) == 0
            if g["unused_candidate"]:
                step = advisor.safer_step(s.info, schema, table, name)
                if step:
                    g["safer_step"] = step
        out.append(g)
    result: dict[str, Any] = {"available": True, "indexes": out, "observed_for_seconds": uptime}
    notes = [n for n in (size_note, usage_note) if n]
    if notes:
        result["notes"] = notes
    result["_stats"] = stats
    return result


def _fk_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    cols = (
        "CONSTRAINT_NAME AS name, TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, "
        "COLUMN_NAME AS column_name, REFERENCED_TABLE_SCHEMA AS referenced_schema, "
        "REFERENCED_TABLE_NAME AS referenced_table, REFERENCED_COLUMN_NAME AS referenced_column"
    )
    outgoing = s.all(
        f"""SELECT {cols} FROM information_schema.KEY_COLUMN_USAGE
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND REFERENCED_TABLE_NAME IS NOT NULL
            ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION LIMIT 500""",
        [schema, table],
    )
    incoming = s.all(
        f"""SELECT {cols} FROM information_schema.KEY_COLUMN_USAGE
            WHERE REFERENCED_TABLE_SCHEMA = %s AND REFERENCED_TABLE_NAME = %s
            ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION LIMIT 500""",
        [schema, table],
    )
    return {"outgoing": outgoing, "incoming": incoming}


def _partitions_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    rows = s.all(
        """SELECT TABLE_SCHEMA, TABLE_NAME, PARTITION_NAME, SUBPARTITION_NAME, PARTITION_METHOD,
                  PARTITION_EXPRESSION, PARTITION_ORDINAL_POSITION, PARTITION_DESCRIPTION,
                  TABLE_ROWS
           FROM information_schema.PARTITIONS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND PARTITION_NAME IS NOT NULL
           ORDER BY PARTITION_ORDINAL_POSITION LIMIT 8192""",
        [schema, table],
    )
    if not rows:
        return {"partitioned": False}
    names = {r["PARTITION_NAME"] for r in rows}
    return {
        "partitioned": True,
        "method": rows[0]["PARTITION_METHOD"],
        "expression": rows[0].get("PARTITION_EXPRESSION"),
        "partitions": len(names),
        "findings": advisor.partition_items(rows),
    }


def _table_digests(s: Session, schema: str, table: str) -> dict[str, Any]:
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query, DIGEST_TEXT AS full_text,
                   COUNT_STAR AS exec_count, SUM_TIMER_WAIT AS total_wait,
                   SUM_ROWS_EXAMINED AS rows_examined
            FROM performance_schema.events_statements_summary_by_digest
            WHERE DIGEST_TEXT IS NOT NULL AND SCHEMA_NAME = %s
            ORDER BY SUM_TIMER_WAIT DESC LIMIT {TABLE_DIGEST_SCAN}""",
        [schema],
    )
    needle = f"`{table}`".lower()
    top: list[dict[str, Any]] = []
    for r in rows:
        if needle in str(r.get("full_text") or "").lower():
            top.append(
                {
                    "db": r["db"],
                    "digest": r["digest"],
                    "query": r["query"],
                    "exec_count": r["exec_count"],
                    "total_time_ms": _ms(r["total_wait"]),
                    "rows_examined": r["rows_examined"],
                }
            )
            if len(top) == TABLE_DIGEST_TOP:
                break
    return {"available": True, "digests": top, "scanned": len(rows)}


def table_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    """One table in depth. Names are only ever bind parameters, after being found in
    information_schema.TABLES. Read-only."""
    for label, value in (("schema", schema), ("table", table)):
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValueError(f"{label} must be a non-empty string")
    head = s.all(
        """SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, TABLE_TYPE AS table_type,
                  ENGINE AS engine, ROW_FORMAT AS row_format, TABLE_COLLATION AS collation,
                  TABLE_ROWS AS table_rows, DATA_LENGTH AS data_length,
                  INDEX_LENGTH AS index_length, DATA_FREE AS data_free,
                  AUTO_INCREMENT AS auto_increment, CREATE_TIME AS create_time,
                  UPDATE_TIME AS update_time
           FROM information_schema.TABLES
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s""",
        [schema, table],
    )
    if not head:
        return {"found": False, "schema": schema, "table": table}
    t = head[0]
    schema, table = str(t["table_schema"]), str(t["table_name"])  # canonical spelling
    data, index, free = (int(_num(t[k])) for k in ("data_length", "index_length", "data_free"))
    total = data + index + free
    rows = int(_num(t["table_rows"])) if t["table_rows"] is not None else None
    out: dict[str, Any] = {
        "found": True,
        "schema": schema,
        "table": table,
        "table_type": t["table_type"],
        "engine": t["engine"],
        "row_format": t["row_format"],
        "collation": t["collation"],
        "rows_estimate": rows,
        "data_bytes": data,
        "index_bytes": index,
        "free_bytes": free,
        "data_size": fmt_bytes(data),
        "index_size": fmt_bytes(index),
        "fragmentation_pct": round(free / total * 100, 1) if total else 0.0,
        "created": t["create_time"],
        "updated": t["update_time"],
    }
    cols = s.all(
        """SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type, IS_NULLABLE AS nullable,
                  COLUMN_KEY AS `key`, EXTRA AS extra, CHARACTER_SET_NAME AS charset,
                  COLLATION_NAME AS collation
           FROM information_schema.COLUMNS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
           ORDER BY ORDINAL_POSITION LIMIT 2000""",
        [schema, table],
    )
    for c in cols:
        if "auto_increment" in str(c["extra"] or "").lower():
            pct = advisor.auto_increment_usage_pct(str(c["type"]), t["auto_increment"])
            c["auto_increment_next"] = t["auto_increment"]
            c["auto_increment_usage_pct"] = round(pct, 2) if pct is not None else None
    skipped: list[dict[str, str]] = []
    hist = read_histograms(s, schema, table)
    if hist.get("available"):
        by_col = histograms_by_column(hist)
        for c in cols:
            h = by_col.get(str(c["name"]).lower())
            if h:
                c["histogram"] = {
                    k: h[k] for k in ("histogram_type", "buckets", "last_updated", "sampling_rate")
                }
        out["histograms"] = {
            "available": True,
            "count": len(hist["histograms"]),
            "items": hist["histograms"],
        }
    else:
        out["histograms"] = hist
        skipped.append({"check": "histograms", "reason": str(hist.get("reason"))})
    out["skipped_checks"] = skipped
    out["columns"] = cols
    idx = _table_indexes_detail(s, schema, table, rows)
    stats = idx.pop("_stats")
    out["indexes"] = idx
    out["foreign_keys"] = _guarded("foreign keys", lambda: _fk_detail(s, schema, table))
    out["triggers"] = _guarded(
        "triggers",
        lambda: {
            "available": True,
            "count": int(
                _num(
                    s.scalar(
                        "SELECT COUNT(*) FROM information_schema.TRIGGERS "
                        "WHERE EVENT_OBJECT_SCHEMA = %s AND EVENT_OBJECT_TABLE = %s",
                        [schema, table],
                    )
                )
            ),
        },
    )
    out["partitions"] = _guarded("partitions", lambda: _partitions_detail(s, schema, table))

    def stats_age() -> dict[str, Any]:
        r = s.all(
            """SELECT last_update, n_rows FROM mysql.innodb_table_stats
               WHERE database_name = %s AND table_name = %s""",
            [schema, table],
        )
        if not r:
            return {"available": True, "present": False}
        age = None
        now = _server_now(s)
        try:
            last = r[0]["last_update"]
            last = last if isinstance(last, datetime) else datetime.fromisoformat(str(last))
            age = (now - last).total_seconds() / 86400 if now else None
        except ValueError:
            pass
        return {
            "available": True,
            "present": True,
            "last_update": r[0]["last_update"],
            "age_days": round(age, 1) if age is not None else None,
            "n_rows": r[0]["n_rows"],
        }

    out["innodb_stats"] = _guarded("mysql.innodb_table_stats", stats_age)
    if _perf_schema_on(s):
        out["io"] = _guarded(
            "table I/O summary",
            lambda: {
                "available": True,
                **(
                    s.all(
                        """SELECT COUNT_STAR AS operations, COUNT_FETCH AS fetches,
                                  COUNT_INSERT AS inserts, COUNT_UPDATE AS updates,
                                  COUNT_DELETE AS deletes, SUM_TIMER_WAIT AS timer_wait
                           FROM performance_schema.table_io_waits_summary_by_table
                           WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s""",
                        [schema, table],
                    )
                    or [{}]
                )[0],
            },
        )
        out["lock_waits"] = _guarded(
            "table lock wait summary",
            lambda: {
                "available": True,
                **(
                    s.all(
                        """SELECT COUNT_STAR AS operations, COUNT_READ AS reads,
                                  COUNT_WRITE AS writes, SUM_TIMER_READ AS timer_read,
                                  SUM_TIMER_WRITE AS timer_write
                           FROM performance_schema.table_lock_waits_summary_by_table
                           WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s""",
                        [schema, table],
                    )
                    or [{}]
                )[0],
            },
        )
        out["top_digests"] = _guarded("statement digests", lambda: _table_digests(s, schema, table))
    else:
        for key in ("io", "lock_waits", "top_digests"):
            out[key] = _unavailable("performance_schema is OFF")
    has_pk = any(r["index_name"] == "PRIMARY" for r in stats)
    s_rows = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "INDEX_NAME": r["index_name"],
            "NON_UNIQUE": r["non_unique"],
            "SEQ_IN_INDEX": r["seq"],
            "COLUMN_NAME": r["column_name"],
            "SUB_PART": r["sub_part"],
            "INDEX_TYPE": r["index_type"],
            "NULLABLE": "",
        }
        for r in stats
    ]
    autoinc = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "COLUMN_NAME": c["name"],
            "COLUMN_TYPE": c["type"],
            "AUTO_INCREMENT": t["auto_increment"],
        }
        for c in cols
        if "auto_increment" in str(c["extra"] or "").lower() and t["auto_increment"] is not None
    ]
    base = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "ENGINE": t["engine"],
            "TABLE_COLLATION": t["collation"],
        }
    ]
    report = advisor.review_schema(base, [] if has_pk else [base[0]], s_rows, autoinc, 50, s.info)
    out["findings"] = {k: v["items"] for k, v in report.items() if v.get("items")}
    return out
