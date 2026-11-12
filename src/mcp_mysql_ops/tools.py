"""Read-only operational queries. Each function takes a Session and returns JSON-able data.

The MCP layer (server.py) only wires these to tools; keeping them plain makes
them easy to test against a real server.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from typing import Any

import pymysql

from . import advisor, changes, findings_config
from .budget import response_budget_kb
from .collectors._common import (
    _ACCESS_DENIED as _ACCESS_DENIED,
    _IN_LIST_RE as _IN_LIST_RE,
    _NUMBER_RE as _NUMBER_RE,
    _PS_TO_MS as _PS_TO_MS,
    _SYS_PLACEHOLDERS as _SYS_PLACEHOLDERS,
    _WORD_RE as _WORD_RE,
    QUERY_TEXT_MAX as QUERY_TEXT_MAX,
    REDACTED_UNPARSEABLE as REDACTED_UNPARSEABLE,
    SYSTEM_SCHEMAS as SYSTEM_SCHEMAS,
    _deadlock_count as _deadlock_count,
    _mask_sql as _mask_sql,
    _ms as _ms,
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
from .collectors.activity import (
    _CONNECT_ATTRS as _CONNECT_ATTRS,
    _DDL_LEADING as _DDL_LEADING,
    _DDL_START as _DDL_START,
    _DDL_TABLE as _DDL_TABLE,
    _IDENT as _IDENT,
    _MDL_STATE as _MDL_STATE,
    _STMT_COLUMNS as _STMT_COLUMNS,
    DDL_BLOCKED_CRITICAL as DDL_BLOCKED_CRITICAL,
    DDL_LONG_SECONDS as DDL_LONG_SECONDS,
    SESSION_HISTORY_ROWS as SESSION_HISTORY_ROWS,
    SESSION_MEMORY_TOP as SESSION_MEMORY_TOP,
    _consumer_enabled as _consumer_enabled,
    _ddl_disabled_instruments as _ddl_disabled_instruments,
    _ddl_mdl_pending as _ddl_mdl_pending,
    _ddl_stage_rows as _ddl_stage_rows,
    _ddl_unquote as _ddl_unquote,
    _session_mdl as _session_mdl,
    _session_section as _session_section,
    _stmt_row as _stmt_row,
    connection_summary as connection_summary,
    ddl_progress as ddl_progress,
    ddl_progress_fields as ddl_progress_fields,
    ddl_target as ddl_target,
    is_ddl_statement as is_ddl_statement,
    perf_schema_readiness as perf_schema_readiness,
    processlist as processlist,
    session_detail as session_detail,
)
from .collectors.backup import backup_signals as backup_signals
from .collectors.clients import (
    account_workload as account_workload,
    client_activity as client_activity,
)
from .collectors.ddl_advice import ddl_advice as ddl_advice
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
from .collectors.plugins import plugin_review as plugin_review
from .collectors.queries import (
    _BLOCKED_WORDS as _BLOCKED_WORDS,
    _DIGEST_COUNTERS as _DIGEST_COUNTERS,
    _DIGEST_RE as _DIGEST_RE,
    _FILE_COLUMNS as _FILE_COLUMNS,
    _HISTORY_TABLES as _HISTORY_TABLES,
    _IO_MISSING as _IO_MISSING,
    _QUANTILE_SELECT as _QUANTILE_SELECT,
    _REVIEW_FETCH as _REVIEW_FETCH,
    _WRITE_WORDS as _WRITE_WORDS,
    INDEX_ADVICE_DEFAULT as INDEX_ADVICE_DEFAULT,
    INDEX_ADVICE_MAX as INDEX_ADVICE_MAX,
    QUANTILES_NOTE as QUANTILES_NOTE,
    TOP_QUERY_ORDER as TOP_QUERY_ORDER,
    _digest_key as _digest_key,
    _file_row as _file_row,
    _find_digest_sample as _find_digest_sample,
    _has_digest_quantiles as _has_digest_quantiles,
    _histogram_cache as _histogram_cache,
    _histogram_skips as _histogram_skips,
    _io_section as _io_section,
    _redact_plan as _redact_plan,
    _table_indexes as _table_indexes,
    _table_io_row as _table_io_row,
    _wait_row as _wait_row,
    compute_digest_deltas as compute_digest_deltas,
    digest_detail as digest_detail,
    explain_digest as explain_digest,
    index_advice as index_advice,
    io_hotspots as io_hotspots,
    is_explainable as is_explainable,
    query_review as query_review,
    slow_log as slow_log,
    summarize_plan as summarize_plan,
    top_queries as top_queries,
    workload_sample as workload_sample,
)
from .collectors.replication import (
    applier_status as applier_status,
    binlog_events as binlog_events,
    binlog_files as binlog_files,
    binlog_status_row as binlog_status_row,
    cluster_status as cluster_status,
    filter_values as filter_values,
    gtid_count as gtid_count,
    gtid_status as gtid_status,
    normalize_replica_row as normalize_replica_row,
    parse_gtid_set as parse_gtid_set,
    parse_mariadb_gtid_pos as parse_mariadb_gtid_pos,
    replication_status as replication_status,
    summarize_binlog_files as summarize_binlog_files,
)
from .collectors.roles import (
    MAX_USING_ROLES,
    ROLE_EXPANSION_LIMIT as ROLE_EXPANSION_LIMIT,
    default_roles_of,
    expand_roles as expand_roles,
    quote_account,
    quote_ident,
    read_role_graph,
    roles_reachable,
    split_current_user,
)
from .collectors.schema import (
    _guarded as _guarded,
    _partition_report as _partition_report,
    _partitions_detail as _partitions_detail,
    _stale_histogram_report as _stale_histogram_report,
    _storage_report as _storage_report,
    capacity_overview as capacity_overview,
    column_collation_report as column_collation_report,
    encrypted_tables_report as encrypted_tables_report,
    engine_review as engine_review,
    fk_type_mismatch_report as fk_type_mismatch_report,
    index_sizes as index_sizes,
    schema_review as schema_review,
    stored_objects_report as stored_objects_report,
    table_detail as table_detail,
    table_sizes as table_sizes,
    unused_indexes as unused_indexes,
)
from .collectors.session_defaults import time_zone_tables_report as time_zone_tables_report
from .collectors.upgrade import (
    _upgrade_column_types as _upgrade_column_types,
    _upgrade_native as _upgrade_native,
    _upgrade_partitions as _upgrade_partitions,
    _upgrade_reserved as _upgrade_reserved,
    _upgrade_sql_lists as _upgrade_sql_lists,
    _upgrade_utf8mb3 as _upgrade_utf8mb3,
    _upgrade_variables as _upgrade_variables,
    upgrade_check as upgrade_check,
)
from .compat import PLATFORM_VARIABLES, detect_platform, support_status
from .db import Session
from .report import render_health_markdown
from .rules._core import apply_suppressions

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


def _priv_state(row: dict[str, Any], priv_cols: Sequence[str]) -> dict[str, bool]:
    """Superuser (SUPER, GRANT or every global privilege) and grant-option state of a row."""
    flags = {c: row.get(c) == "Y" for c in priv_cols if c in row}
    everything = bool(flags) and all(flags.values())
    return {
        "superuser": bool(flags.get("Super_priv") or flags.get("Grant_priv") or everything),
        "grant": bool(flags.get("Grant_priv")),
    }


def _role_expansion(s: Session, cols: Sequence[str]) -> dict[str, Any]:
    empty: dict[str, Any] = {"by_account": {}, "edges": 0}
    if s.info.is_mariadb or not s.info.at_least(8, 0, 0) or "is_role" not in cols:
        return empty
    graph = read_role_graph(s)
    if graph["edges"] is None:
        return {**empty, "error": graph["error"]}
    edges = graph["edges"]
    result: dict[str, Any] = {"by_account": expand_roles(edges), "edges": len(edges)}
    if graph["defaults"] is not None:
        result["default_roles"] = graph["defaults"]
    if graph["error"]:
        result["error"] = graph["error"]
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
    s: Session,
    variables: dict[str, Any],
    replica_rows: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Replica if SHOW REPLICA STATUS returns rows; source if log_bin is ON and SHOW REPLICAS is
    not empty. Unreadable parts stay None and come back as skipped_checks entries."""
    role: dict[str, Any] = {"replica": None, "source": None}
    skipped: list[dict[str, str]] = []
    try:
        _, rows = s.first_supported(s.info.replica_status_sql())
        role["replica"] = bool(rows)
        if replica_rows is not None:
            replica_rows.extend(rows)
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


def backup_readiness(
    s: Session,
    variables: dict[str, Any] | None = None,
    replication: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Read-only recoverability signals and findings (binary log, retention, durability, GTID,
    backup source, backup lock). ``variables`` and ``replication`` (the replication_status
    result) are reused when health_check already has them."""
    skipped: list[dict[str, str]] = []
    role: dict[str, Any] | None = None
    binlogs: dict[str, Any] | None = None
    if replication is not None and advisor._unavailable_reason(replication) is None:
        role = advisor.role_from_replication(replication, variables or {})
        found = replication.get("binlog_files")
        binlogs = found if isinstance(found, dict) else None
    else:
        have = variables if variables is not None else s.variables(("log_bin",))
        role, skipped = detect_role(s, have)
    report = advisor.backup_report(backup_signals(s, variables, role, binlogs))
    report["skipped_checks"] = skipped + [
        advisor._skipped(f"backup_readiness.{name}", reason)
        for name, reason in report["errors"].items()
    ]
    return report


_CONFIG_STATUS = (
    "Ssl_server_not_after",
    "Uptime",
    "Com_insert",
    "Com_update",
    "Com_delete",
    "Com_replace",
    "Opened_tables",
    "Opened_table_definitions",
    "Open_table_definitions",
    "Table_open_cache_overflows",
    "Threads_created",
    "Connections",
    "Innodb_log_waits",
    "Binlog_cache_use",
    "Binlog_cache_disk_use",
    "Binlog_stmt_cache_use",
    "Binlog_stmt_cache_disk_use",
    "Created_tmp_files",
    "Created_tmp_disk_tables",
)


def config_review(s: Session) -> dict[str, Any]:
    variables = s.variables((*advisor.CONFIG_VARIABLES, *PLATFORM_VARIABLES))
    status = s.status(_CONFIG_STATUS)
    replica_rows: list[dict[str, Any]] = []
    role, skipped = detect_role(s, variables, replica_rows)
    platform = detect_platform(variables)
    rule_skips: list[dict[str, str]] = []
    plugins = plugin_review(s)
    encryption = encrypted_tables_report(s)
    tz_tables = time_zone_tables_report(s)
    filter_vals = filter_values(
        replica_rows,
        variables,
        binlog_status_row(s) if advisor._is_on(variables.get("log_bin")) else None,
    )
    findings, checked = advisor.run_config_rules(
        {**variables, **{k: v for k, v in filter_vals.items() if v}},
        status,
        s.info,
        _user_data_bytes(s),
        role,
        platform,
        rule_skips,
        plugins,
        encryption,
        tz_tables,
    )
    skipped = skipped + rule_skips
    findings = findings + advisor.status_counter_findings(status, variables)
    return {
        "role": {
            "replica": role["replica"],
            "source": role["source"],
            "standalone": role["replica"] is False and role["source"] is False,
        },
        "findings": advisor.sort_findings(findings),
        "counts_by_severity": advisor.counts_by_severity(findings),
        "platform": platform,
        "plugins": plugins,
        "encryption_at_rest": encryption,
        "session_defaults": {
            "time_zone": variables.get("time_zone"),
            "sql_mode": variables.get("sql_mode"),
            "character_set_server": variables.get("character_set_server"),
            "collation_server": variables.get("collation_server"),
            "time_zone_tables": tz_tables,
        },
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


def _expand_own_roles(
    s: Session,
    result: dict[str, Any],
    parsed: dict[str, Any],
    skipped: list[dict[str, str]],
) -> dict[str, Any]:
    """Fold the privileges of the account's active roles into ``parsed`` (fail-soft).

    MySQL 8.0+: read the role graph (shared with ``users``), take the default roles and run one
    ``SHOW GRANTS FOR CURRENT_USER() USING <roles>`` built from validated, quoted identifiers.
    MariaDB: ``CURRENT_ROLE()`` names the active role; its grants come from ``SHOW GRANTS FOR``.
    On any failure the plain SHOW GRANTS result is kept and ``skipped`` says why.
    """
    check = "access_check.role_expansion"
    if s.info.is_mariadb:
        return _expand_mariadb_role(s, result, parsed, skipped, check)
    if not s.info.at_least(8, 0, 0):
        skipped.append(_skip(check, "roles need MySQL 8.0+"))
        return parsed
    graph = read_role_graph(s)
    if graph["edges"] is None:
        skipped.append(_skip(check, f"{graph['error']}; role privileges are not expanded"))
        return parsed
    if graph["error"]:
        skipped.append(_skip(check, f"{graph['error']}; default roles unknown"))
        return parsed
    account = split_current_user(result.get("user"))
    if account is None:
        skipped.append(_skip(check, "CURRENT_USER() could not be parsed"))
        return parsed
    edges = graph["edges"]
    activate_all = False
    try:
        flag = s.variables(["activate_all_roles_on_login"]).get("activate_all_roles_on_login")
        activate_all = str(flag).upper() in ("ON", "1")
    except pymysql.err.MySQLError:
        pass
    active, inactive = default_roles_of(account, edges, graph["defaults"], activate_all)
    result["roles_expanded"] = {
        "default_roles": [f"'{u}'@'{h}'" for u, h in active],
        "inactive_roles": [f"'{u}'@'{h}'" for u, h in inactive],
        "effective_roles": [f"'{u}'@'{h}'" for u, h in roles_reachable(active, edges)],
    }
    if not active:
        return parsed
    try:
        names = ", ".join(quote_account(u, h) for u, h in active[:MAX_USING_ROLES])
    except ValueError as exc:
        skipped.append(_skip(check, f"{exc}; role privileges are not expanded"))
        return parsed
    try:
        rows = s.all(f"SHOW GRANTS FOR CURRENT_USER() USING {names}")
    except pymysql.err.MySQLError as exc:
        skipped.append(
            _skip(check, f"SHOW GRANTS ... USING failed: {exc.args[-1] if exc.args else exc}")
        )
        return parsed
    lines = [str(next(iter(r.values()))) for r in rows if r]
    result["grant_statements"] = lines
    return advisor.parse_grants(lines)


def _expand_mariadb_role(
    s: Session,
    result: dict[str, Any],
    parsed: dict[str, Any],
    skipped: list[dict[str, str]],
    check: str,
) -> dict[str, Any]:
    try:
        current = s.scalar("SELECT CURRENT_ROLE()")
    except pymysql.err.MySQLError as exc:
        skipped.append(_skip(check, f"CURRENT_ROLE() failed: {exc.args[-1] if exc.args else exc}"))
        return parsed
    if not current or str(current).upper() == "NONE":
        result["roles_expanded"] = {"current_role": None}
        return parsed
    result["roles_expanded"] = {"current_role": str(current)}
    try:
        quoted = quote_ident(str(current))
        rows = s.all(f"SHOW GRANTS FOR {quoted}")
    except (ValueError, pymysql.err.MySQLError) as exc:
        skipped.append(_skip(check, f"grants of role {current} not readable: {exc}"))
        return parsed
    lines = [str(next(iter(r.values()))) for r in rows if r]
    merged = advisor.parse_grants([*result.get("grant_statements", []), *lines])
    result["grant_statements"] = [*result.get("grant_statements", []), *lines]
    return merged


def _skip(check: str, reason: str) -> dict[str, str]:
    return {"check": check, "reason": reason}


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
    skipped_checks: list[dict[str, str]] = []
    if parsed["roles"]:
        parsed = _expand_own_roles(s, result, parsed, skipped_checks)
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
    if skipped_checks:
        result["skipped_checks"] = skipped_checks
    if errors:
        result["errors"] = errors
    return result


DEFAULT_HEALTH_BUDGET_SECONDS = 20.0
BUDGET_SKIP_REASON = "time budget exhausted"


def health_budget_seconds() -> float:
    """MYSQL_HEALTH_BUDGET_SECONDS (default 20; 0 or negative disables the budget)."""
    raw = os.environ.get("MYSQL_HEALTH_BUDGET_SECONDS", "").strip()
    try:
        return float(raw) if raw else DEFAULT_HEALTH_BUDGET_SECONDS
    except ValueError:
        return DEFAULT_HEALTH_BUDGET_SECONDS


HEALTH_SECTIONS = (
    "status",
    "variables",
    "replication",
    "backup",
    "innodb",
    "long_transactions",
    "lock_waits",
    "ddl_progress",
    "deadlock",
    "cluster",
    "users",
    "access",
    "user_data_size",
    "error_log",
    "query_review",
    "schema_columns",
    "schema_objects",
    "account_workload",
    "perf_schema_readiness",
    "clients",
    "slow_log",
    "capacity",
    "engine_review",
)
OPT_IN_HEALTH_SECTIONS = frozenset(
    {"slow_log", "capacity", "engine_review"}
)  # run only when named in ``sections``
NOT_REQUESTED_REASON = "not requested"
OPT_IN_REASONS = {
    "slow_log": "optional: request it with sections=['slow_log']",
    "capacity": "optional: request it with sections=['capacity']",
    "engine_review": "optional: request it with sections=['engine_review']",
}


def health_check(
    s: Session,
    budget_seconds: float | None = None,
    clock: Callable[[], float] = time.monotonic,
    min_severity: str = "info",
    sections: list[str] | None = None,
    since_last: bool = False,
    store_key: str | None = None,
    format: str = "json",
) -> dict[str, Any]:
    """One ranked report across status, configuration, replication, transactions, locks, accounts.

    Each sub-check is isolated: a missing privilege or view lands in ``skipped_checks``. Sections
    run cheapest and most valuable first; once ``budget_seconds`` (MYSQL_HEALTH_BUDGET_SECONDS)
    is spent no further section starts, each is listed in ``skipped_checks`` and
    ``budget_exhausted`` is true. ``timings`` maps each section to its ``elapsed_ms``.

    ``sections`` (names of the ``timings`` keys, default all) runs only those; the others are not
    executed and are listed in ``skipped_checks`` with reason ``not requested``. ``innodb`` also
    needs ``status`` and ``variables``. ``min_severity`` drops findings below it from
    ``findings``; ``counts_by_severity`` and ``overall`` still cover every finding of the sections
    that ran. Unknown names raise ValueError listing the valid ones.

    Every call remembers its finding set (code plus subject) in process memory under
    ``store_key`` (the target name; a few targets at most, nothing on disk). ``since_last=True``
    adds a ``changes`` block against the previous call: ``new``, ``resolved``, ``worsened``
    (severity went up) and ``previous_run_at``; a first run returns it empty with a ``note``.

    ``format="markdown"`` adds the key ``markdown`` (see report.render_health_markdown) and keeps
    every other key; ``"json"`` (default) returns the result unchanged.
    """
    if format not in ("json", "markdown"):
        raise ValueError(f"unknown format {format!r}. Valid values: json, markdown")
    if min_severity not in advisor.SEVERITIES:
        raise ValueError(
            f"unknown min_severity {min_severity!r}. Valid values: {', '.join(advisor.SEVERITIES)}"
        )
    selected: set[str] | None = None
    if sections is not None:
        unknown = [n for n in sections if n not in HEALTH_SECTIONS]
        if unknown:
            raise ValueError(
                f"unknown section(s): {', '.join(map(repr, unknown))}. "
                f"Valid sections: {', '.join(HEALTH_SECTIONS)}"
            )
        selected = set(sections)
    skipped: list[dict[str, str]] = []
    timings: dict[str, dict[str, int]] = {}
    budget = health_budget_seconds() if budget_seconds is None else budget_seconds
    started = clock()
    exhausted = False

    def gather(name: str, fn: Any, as_input: bool = True) -> Any:
        nonlocal exhausted
        if selected is not None and name not in selected:
            skipped.append({"check": name, "reason": NOT_REQUESTED_REASON})
            return None
        if selected is None and name in OPT_IN_HEALTH_SECTIONS:
            skipped.append({"check": name, "reason": OPT_IN_REASONS[name]})
            return None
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
            tuple(advisor.CONFIG_VARIABLES)
            + ("table_open_cache", "innodb_max_dirty_pages_pct", "innodb_thread_concurrency")
            + PLATFORM_VARIABLES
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
            "platform": detect_platform(variables),
        },
        "status": status,
        "variables": variables,
    }
    # cheapest and most valuable first; scans of big catalogs and digest tables last
    inputs["replication"] = gather("replication", lambda: replication_status(s))
    inputs["backup"] = gather(
        "backup", lambda: backup_readiness(s, variables or None, inputs["replication"])
    )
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
    inputs["schema_columns"] = gather(
        "schema_columns", lambda: fk_type_mismatch_report(s, None, 50, skipped)
    )
    inputs["schema_objects"] = gather(
        "schema_objects", lambda: stored_objects_report(s, None, 50, skipped)
    )
    inputs["account_workload"] = gather("account_workload", lambda: account_workload(s, 10))
    inputs["perf_schema_readiness"] = gather(
        "perf_schema_readiness", lambda: perf_schema_readiness(s)
    )
    inputs["clients"] = gather("clients", lambda: client_activity(s, 20))
    inputs["slow_log"] = gather("slow_log", lambda: slow_log(s, 20, 60, 0.0))
    inputs["capacity"] = gather("capacity", lambda: capacity_overview(s))
    inputs["engine_review"] = gather("engine_review", lambda: engine_review(s))
    inputs["heartbeat_warn_seconds"] = getattr(s, "heartbeat_warn_seconds", 30.0)
    inputs["skipped_checks"] = skipped
    report = advisor.evaluate_health(inputs)
    report = apply_suppressions(report, findings_config.suppress_rules())
    run_changes = changes.record_and_diff(
        store_key,
        report["findings"],
        [str(c.get("check")) for c in report.get("skipped_checks") or [] if isinstance(c, dict)],
    )
    mix = (inputs.get("query_review") or {}).get("workload_mix")
    if isinstance(mix, dict):
        report["workload_mix"] = mix
    if since_last:
        report["changes"] = run_changes
    if min_severity != "info":
        floor = advisor.SEVERITIES.index(min_severity)
        report["findings"] = [
            f for f in report["findings"] if advisor.SEVERITIES.index(f["severity"]) <= floor
        ]
    report["min_severity"] = min_severity
    report["timings"] = timings
    report["budget_exhausted"] = exhausted
    report["budget_seconds"] = budget if budget > 0 else None
    if format == "markdown":
        kb = response_budget_kb()
        report["markdown"] = render_health_markdown(
            report, max_bytes=int(kb * 1024 * 0.4) if kb > 0 else None
        )
    return report
