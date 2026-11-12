"""Read-only operational queries. Each function takes a Session and returns JSON-able data.

The MCP layer (server.py) only wires these to tools; keeping them plain makes
them easy to test against a real server.
"""

from __future__ import annotations

import re
from typing import Any

import pymysql

from .compat import normalize_replication_key
from .db import Session

SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
_SYS_PLACEHOLDERS = ",".join(["%s"] * len(SYSTEM_SCHEMAS))

QUERY_TEXT_MAX = 2000


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, int(value)))


def fmt_bytes(n: Any) -> str | None:
    if n is None:
        return None
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return None  # pragma: no cover


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _perf_schema_on(s: Session) -> bool:
    return str(s.scalar("SELECT @@performance_schema")) in ("1", "ON")


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason}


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
    sizes = s.one(
        f"""SELECT COUNT(DISTINCT TABLE_SCHEMA) AS schema_count,
                   COUNT(*) AS table_count,
                   COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0) AS total_bytes
            FROM information_schema.TABLES
            WHERE TABLE_TYPE = 'BASE TABLE' AND TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})""",
        SYSTEM_SCHEMAS,
    ) or {}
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


def summarize_status(status: dict[str, Any], variables: dict[str, Any]) -> dict[str, Any]:
    """Turn raw SHOW GLOBAL STATUS counters into ratios plus findings. Pure function."""
    g = lambda k: _num(status.get(k))  # noqa: E731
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
    aborted_connects_pct = (
        g("Aborted_connects") / g("Connections") * 100 if g("Connections") else 0.0
    )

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
            "deadlocks": int(g("Innodb_deadlocks")) if "Innodb_deadlocks" in status else None,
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

    findings: list[str] = []
    if conn_pct is not None and conn_pct >= 85:
        findings.append(f"Peak connections reached {conn_pct:.0f}% of max_connections.")
    if hit_ratio is not None and read_requests > 10_000 and hit_ratio < 99:
        findings.append(f"InnoDB buffer pool hit ratio is {hit_ratio:.2f}% (< 99%).")
    if tmp_tables > 100 and tmp_disk_pct > 25:
        findings.append(f"{tmp_disk_pct:.0f}% of implicit temp tables went to disk.")
    if aborted_connects_pct > 5 and g("Connections") > 100:
        findings.append(f"{aborted_connects_pct:.1f}% of connection attempts were aborted.")
    if g("Select_full_join") > 0:
        findings.append(f"Select_full_join = {int(g('Select_full_join'))} (joins without usable index).")
    if dirty_pct > 75:
        findings.append(f"{dirty_pct:.0f}% of buffer pool pages are dirty.")
    summary["findings"] = findings
    return summary


def server_status(s: Session, pattern: str | None = None) -> dict[str, Any]:
    status = s.status()
    variables = s.variables(["max_connections", "table_open_cache"])
    result = summarize_status(status, variables)
    if pattern:
        rows = s.all("SHOW GLOBAL STATUS LIKE %s", [pattern])
        result["matching_counters"] = {r["Variable_name"]: r["Value"] for r in rows}
    return result


# ---------------------------------------------------------------------------
# Sessions and transactions


def processlist(
    s: Session, include_sleeping: bool = False, min_time_seconds: int = 0, limit: int = 50
) -> dict[str, Any]:
    where = ["ID <> CONNECTION_ID()", "TIME >= %s"]
    args: list[Any] = [int(min_time_seconds)]
    if not include_sleeping:
        where.append("COMMAND NOT IN ('Sleep', 'Daemon', 'Binlog Dump', 'Binlog Dump GTID')")
    args.append(clamp(limit, 1, 1000))
    rows = s.all(
        f"""SELECT ID AS id, USER AS user, HOST AS host, DB AS db, COMMAND AS command,
                   TIME AS time_seconds, STATE AS state, LEFT(INFO, {QUERY_TEXT_MAX}) AS query
            FROM information_schema.PROCESSLIST
            WHERE {' AND '.join(where)}
            ORDER BY TIME DESC
            LIMIT %s""",
        args,
    )
    return {"count": len(rows), "sessions": rows}


def connection_summary(s: Session) -> dict[str, Any]:
    by = s.all(
        """SELECT USER AS user, SUBSTRING_INDEX(HOST, ':', 1) AS client_host, DB AS db,
                  COMMAND AS command, COUNT(*) AS sessions, MAX(TIME) AS max_time_seconds
           FROM information_schema.PROCESSLIST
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


def long_transactions(s: Session, min_seconds: int = 60, limit: int = 50) -> dict[str, Any]:
    rows = s.all(
        f"""SELECT t.trx_id, t.trx_mysql_thread_id AS pid, t.trx_state AS state,
                   t.trx_started AS started,
                   TIMESTAMPDIFF(SECOND, t.trx_started, NOW()) AS age_seconds,
                   t.trx_rows_locked AS rows_locked, t.trx_rows_modified AS rows_modified,
                   t.trx_tables_locked AS tables_locked, t.trx_isolation_level AS isolation_level,
                   p.USER AS user, p.HOST AS host, p.DB AS db, p.COMMAND AS command,
                   LEFT(t.trx_query, {QUERY_TEXT_MAX}) AS query
            FROM information_schema.INNODB_TRX t
            LEFT JOIN information_schema.PROCESSLIST p ON p.ID = t.trx_mysql_thread_id
            WHERE t.trx_started <= NOW() - INTERVAL %s SECOND
            ORDER BY t.trx_started
            LIMIT %s""",
        [int(min_seconds), clamp(limit, 1, 1000)],
    )
    hll = None
    try:
        hll = _history_list_length(s)
    except pymysql.err.MySQLError:
        pass
    return {"count": len(rows), "history_list_length": hll, "transactions": rows}


# ---------------------------------------------------------------------------
# Locks

_PS_LOCK_WAITS = f"""
SELECT w.REQUESTING_ENGINE_TRANSACTION_ID AS waiting_trx_id,
       rt.trx_mysql_thread_id AS waiting_pid,
       TIMESTAMPDIFF(SECOND, rt.trx_wait_started, NOW()) AS wait_seconds,
       LEFT(rt.trx_query, {QUERY_TEXT_MAX}) AS waiting_query,
       w.BLOCKING_ENGINE_TRANSACTION_ID AS blocking_trx_id,
       bt.trx_mysql_thread_id AS blocking_pid,
       LEFT(bt.trx_query, {QUERY_TEXT_MAX}) AS blocking_query,
       rl.OBJECT_SCHEMA AS object_schema, rl.OBJECT_NAME AS object_name,
       rl.INDEX_NAME AS index_name, rl.LOCK_TYPE AS lock_type,
       rl.LOCK_MODE AS waiting_lock_mode, bl.LOCK_MODE AS blocking_lock_mode
FROM performance_schema.data_lock_waits w
JOIN information_schema.INNODB_TRX rt ON rt.trx_id = w.REQUESTING_ENGINE_TRANSACTION_ID
JOIN information_schema.INNODB_TRX bt ON bt.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID
JOIN performance_schema.data_locks rl ON rl.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID
JOIN performance_schema.data_locks bl ON bl.ENGINE_LOCK_ID = w.BLOCKING_ENGINE_LOCK_ID
ORDER BY wait_seconds DESC
LIMIT %s
"""

_IS_LOCK_WAITS = f"""
SELECT r.trx_id AS waiting_trx_id, r.trx_mysql_thread_id AS waiting_pid,
       TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_seconds,
       LEFT(r.trx_query, {QUERY_TEXT_MAX}) AS waiting_query,
       b.trx_id AS blocking_trx_id, b.trx_mysql_thread_id AS blocking_pid,
       LEFT(b.trx_query, {QUERY_TEXT_MAX}) AS blocking_query,
       rl.lock_table AS object_name, rl.lock_index AS index_name, rl.lock_type AS lock_type,
       rl.lock_mode AS waiting_lock_mode, bl.lock_mode AS blocking_lock_mode
FROM information_schema.INNODB_LOCK_WAITS w
JOIN information_schema.INNODB_TRX r ON r.trx_id = w.requesting_trx_id
JOIN information_schema.INNODB_TRX b ON b.trx_id = w.blocking_trx_id
JOIN information_schema.INNODB_LOCKS rl ON rl.lock_id = w.requested_lock_id
JOIN information_schema.INNODB_LOCKS bl ON bl.lock_id = w.blocking_lock_id
ORDER BY wait_seconds DESC
LIMIT %s
"""

_MDL_WAITS = f"""
SELECT ml.OBJECT_SCHEMA AS object_schema, ml.OBJECT_NAME AS object_name,
       ml.LOCK_TYPE AS lock_type, ml.LOCK_DURATION AS lock_duration,
       ml.LOCK_STATUS AS lock_status, t.PROCESSLIST_ID AS pid,
       t.PROCESSLIST_TIME AS time_seconds, LEFT(t.PROCESSLIST_INFO, {QUERY_TEXT_MAX}) AS query
FROM performance_schema.metadata_locks ml
JOIN performance_schema.threads t ON t.THREAD_ID = ml.OWNER_THREAD_ID
WHERE ml.OBJECT_TYPE = 'TABLE'
  AND EXISTS (SELECT 1 FROM performance_schema.metadata_locks p
              WHERE p.OBJECT_TYPE = 'TABLE' AND p.LOCK_STATUS = 'PENDING'
                AND p.OBJECT_SCHEMA = ml.OBJECT_SCHEMA AND p.OBJECT_NAME = ml.OBJECT_NAME)
ORDER BY ml.OBJECT_SCHEMA, ml.OBJECT_NAME, ml.LOCK_STATUS, t.PROCESSLIST_TIME DESC
LIMIT %s
"""


def lock_waits(s: Session, limit: int = 50) -> dict[str, Any]:
    limit = clamp(limit, 1, 1000)
    source = s.info.lock_waits_source
    sql = _PS_LOCK_WAITS if source == "performance_schema" else _IS_LOCK_WAITS
    row_waits: Any
    try:
        row_waits = s.all(sql, [limit])
    except pymysql.err.MySQLError as exc:
        row_waits = _unavailable(f"{source} lock views not readable: {exc.args[-1]}")

    mdl: Any
    if not _perf_schema_on(s):
        mdl = _unavailable("performance_schema is OFF")
    else:
        try:
            mdl = s.all(_MDL_WAITS, [limit])
        except pymysql.err.MySQLError as exc:
            mdl = _unavailable(f"metadata_locks not readable: {exc.args[-1]}")
        else:
            if not mdl and (s.info.flavor == "mariadb" or not s.info.at_least(8, 0, 0)):
                enabled = s.scalar(
                    "SELECT ENABLED FROM performance_schema.setup_instruments "
                    "WHERE NAME = 'wait/lock/metadata/sql/mdl'"
                )
                if enabled != "YES":
                    mdl = _unavailable("instrument wait/lock/metadata/sql/mdl is disabled")
    return {
        "row_lock_source": source,
        "row_lock_waits": row_waits,
        "metadata_lock_waits": mdl,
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
            WHERE {' AND '.join(where)}
            ORDER BY {TOP_QUERY_ORDER[order_by]} DESC
            LIMIT %s""",
        args,
    )
    for r in rows:
        ex, sent = _num(r.get("rows_examined")), _num(r.get("rows_sent"))
        r["rows_examined_per_sent"] = round(ex / sent, 1) if sent else None
    return {"available": True, "order_by": order_by, "queries": rows}


# ---------------------------------------------------------------------------
# Replication


REPLICA_SUMMARY_KEYS = (
    "Channel_Name",
    "Connection_name",
    "Source_Host",
    "Source_Port",
    "Replica_IO_Running",
    "Replica_SQL_Running",
    "Seconds_Behind_Source",
    "Last_IO_Errno",
    "Last_IO_Error",
    "Last_SQL_Errno",
    "Last_SQL_Error",
    "Source_Log_File",
    "Read_Source_Log_Pos",
    "Relay_Source_Log_File",
    "Exec_Source_Log_Pos",
    "Auto_Position",
    "Using_Gtid",
    "Retrieved_Gtid_Set",
    "Executed_Gtid_Set",
    "Gtid_IO_Pos",
    "SQL_Delay",
    "Replica_SQL_Running_State",
)


def normalize_replica_row(row: dict[str, Any]) -> dict[str, Any]:
    full = {normalize_replication_key(k): v for k, v in row.items()}
    summary = {k: full[k] for k in REPLICA_SUMMARY_KEYS if k in full}
    io = full.get("Replica_IO_Running")
    sql = full.get("Replica_SQL_Running")
    lag = full.get("Seconds_Behind_Source")
    if io == "Yes" and sql == "Yes":
        health = "running"
    elif io == "Connecting":
        health = "connecting"
    else:
        health = "broken"
    summary["health"] = health
    summary["lag_seconds"] = int(lag) if lag not in (None, "") else None
    return {"summary": summary, "raw": full}


_ACCESS_DENIED = {1044, 1142, 1227}


def _record(result: dict[str, Any], errors: dict[str, str], key: str, exc: Exception) -> None:
    """Missing privilege means 'not visible to this account', not a failure."""
    msg = str(exc.args[-1]) if exc.args else str(exc)
    if exc.args and exc.args[0] in _ACCESS_DENIED:
        result[key] = _unavailable(msg)
    else:
        errors[key] = msg


def replication_status(s: Session, include_raw: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"flavor": s.info.flavor, "version": s.info.version_str}
    errors: dict[str, str] = {}

    try:
        used, rows = s.first_supported(s.info.replica_status_sql())
        channels = [normalize_replica_row(r) for r in rows]
        result["replica"] = {
            "statement": used,
            "is_replica": bool(channels),
            "channels": [c if include_raw else c["summary"] for c in channels],
        }
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "replica", exc)

    try:
        used, rows = s.first_supported(s.info.binlog_status_sql())
        result["binlog"] = {"statement": used, "status": rows[0] if rows else None}
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "binlog", exc)

    try:
        used, rows = s.first_supported(s.info.replica_hosts_sql())
        result["connected_replicas"] = {
            "statement": used,
            "replicas": [{normalize_replication_key(k): v for k, v in r.items()} for r in rows],
        }
    except pymysql.err.MySQLError as exc:
        # SHOW REPLICAS needs REPLICATION SLAVE, which a monitor account should not hold.
        _record(result, errors, "connected_replicas", exc)

    result["variables"] = s.variables(
        [
            "server_id",
            "read_only",
            "super_read_only",
            "log_bin",
            "binlog_format",
            "gtid_mode",
            "gtid_strict_mode",
            "gtid_executed",
            "gtid_current_pos",
            "sync_binlog",
            "innodb_flush_log_at_trx_commit",
            "rpl_semi_sync_source_enabled",
            "rpl_semi_sync_master_enabled",
        ]
    )
    if errors:
        result["errors"] = errors
    return result


# ---------------------------------------------------------------------------
# InnoDB

_DASHES = re.compile(r"^-{3,}$")


def parse_innodb_status(text: str) -> dict[str, str]:
    """Split SHOW ENGINE INNODB STATUS output into {SECTION: body}.

    A header is a line framed by lines made only of dashes. Lines such as
    ``---TRANSACTION 123`` belong to section bodies.
    """
    lines = text.splitlines()
    headers: list[tuple[int, str]] = []
    i = 1
    while i < len(lines) - 1:
        title = lines[i].strip()
        if (
            title
            and not title.startswith("-")
            and title == title.upper()
            and _DASHES.match(lines[i - 1].strip())
            and _DASHES.match(lines[i + 1].strip())
        ):
            headers.append((i, title))
            i += 2  # closing dash line cannot open the next header
            continue
        i += 1
    sections: dict[str, str] = {}
    for n, (idx, title) in enumerate(headers):
        end = headers[n + 1][0] - 1 if n + 1 < len(headers) else len(lines)
        body = "\n".join(lines[idx + 2 : end]).strip()
        body = re.sub(r"\n-{3,}\nEND OF INNODB MONITOR OUTPUT.*", "", body, flags=re.S).strip()
        sections[title] = body
    return sections


def _history_list_length(s: Session) -> int | None:
    row = s.one("SHOW ENGINE INNODB STATUS")
    if not row:
        return None
    m = re.search(r"History list length (\d+)", row.get("Status", ""))
    return int(m.group(1)) if m else None


def innodb_status(s: Session, sections: list[str] | None = None) -> dict[str, Any]:
    row = s.one("SHOW ENGINE INNODB STATUS")
    text = (row or {}).get("Status", "") or ""
    parsed = parse_innodb_status(text)
    hll = re.search(r"History list length (\d+)", text)
    result: dict[str, Any] = {
        "sections_available": list(parsed),
        "history_list_length": int(hll.group(1)) if hll else None,
        "has_latest_deadlock": "LATEST DETECTED DEADLOCK" in parsed,
        "has_latest_foreign_key_error": "LATEST FOREIGN KEY ERROR" in parsed,
    }
    if sections:
        wanted = {w.strip().upper() for w in sections}
        result["sections"] = {k: v for k, v in parsed.items() if k.upper() in wanted}
    else:
        result["sections"] = parsed
    return result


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
            WHERE {' AND '.join(where)}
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
                WHERE {' AND '.join(where)}
                ORDER BY size_bytes DESC
                LIMIT %s""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"mysql.innodb_index_stats not readable: {exc.args[-1]}")
    for r in rows:
        r["size"] = fmt_bytes(r["size_bytes"])
    return {"available": True, "indexes": rows, "note": "Sizes come from persistent InnoDB stats."}


def unused_indexes(s: Session, schema: str | None = None, limit: int = 50) -> dict[str, Any]:
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    where = [
        "u.INDEX_NAME IS NOT NULL",
        "u.INDEX_NAME <> 'PRIMARY'",
        "u.COUNT_READ = 0",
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
            WHERE {' AND '.join(where)}
            ORDER BY u.OBJECT_SCHEMA, u.OBJECT_NAME, u.INDEX_NAME
            LIMIT %s""",
        args,
    )
    uptime = int(_num(s.status(["Uptime"]).get("Uptime")))
    return {
        "available": True,
        "indexes": rows,
        "observed_for_seconds": uptime,
        "note": "Indexes never read since server start (writes still cost). Counters reset on "
        "restart; an index used only by monthly jobs can look unused.",
    }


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
    keep = [
        c
        for c in cols
        if c.lower() not in _SECRET_COLUMNS
        and (
            c in ("User", "Host", "plugin", "account_locked", "password_expired", "is_role")
            or c in ("password_last_changed", "password_lifetime", "max_connections")
            or c in ("Super_priv", "Grant_priv", "File_priv", "Shutdown_priv", "Process_priv")
            or c in ("Repl_slave_priv", "Create_user_priv")
        )
    ]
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
    accounts = []
    for r in rows:
        flags = []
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
    return {"count": len(accounts), "risky_count": len(risky), "accounts": accounts}
