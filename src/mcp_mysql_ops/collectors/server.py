"""Server identity, status counters, rates and variables."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

from .. import advisor
from ..compat import PLATFORM_VARIABLES, detect_platform, support_status
from ..db import Session
from ._common import _SYS_PLACEHOLDERS, SYSTEM_SCHEMAS, _deadlock_count, _num, clamp, fmt_bytes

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
    *PLATFORM_VARIABLES,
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
        "support_status": support_status(s.info),
        "uptime_seconds": uptime,
        "uptime_human": _human_duration(uptime),
        "user_data": {
            "schemas": sizes.get("schema_count"),
            "tables": sizes.get("table_count"),
            "total_bytes": sizes.get("total_bytes"),
            "total_size": fmt_bytes(sizes.get("total_bytes")),
        },
        "platform": detect_platform(variables),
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
    status: dict[str, Any],
    variables: dict[str, Any],
    deadlocks: int | None = None,
    info: Any = None,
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

    findings = [f["detail"] for f in advisor.status_findings(status, variables, info)]
    summary["findings"] = findings
    saturation = advisor.conn_saturation_summary(status, variables)
    saturation["findings"] = [
        {k: f[k] for k in ("id", "severity", "title", "detail", "recommendation")}
        for f in advisor.conn_saturation_findings(status, variables, info)
    ]
    summary["connection_saturation"] = saturation
    return summary


def server_status(s: Session, pattern: str | None = None) -> dict[str, Any]:
    status = s.status()
    variables = s.variables(
        [
            "max_connections",
            "table_open_cache",
            "thread_cache_size",
            "thread_handling",
            "innodb_thread_concurrency",
        ]
    )
    result = summarize_status(status, variables, deadlocks=_deadlock_count(s, status), info=s.info)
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
# Storage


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


def variables(s: Session, pattern: str | None = None, limit: int = 2000) -> dict[str, Any]:
    if pattern:
        rows = s.all("SHOW GLOBAL VARIABLES LIKE %s", [pattern])
        total, limit = len(rows), clamp(limit, 1, 2000)
        out: dict[str, Any] = {
            "pattern": pattern,
            "variables": {r["Variable_name"]: r["Value"] for r in rows[:limit]},
        }
        if total > limit:
            out.update(truncated=True, total=total)
        return out
    return {"pattern": None, "variables": s.variables(KEY_VARIABLES)}
