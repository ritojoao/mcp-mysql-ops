"""Read-only operational queries. Each function takes a Session and returns JSON-able data.

The MCP layer (server.py) only wires these to tools; keeping them plain makes
them easy to test against a real server.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable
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
from .collectors.accounts import (
    _READ_ONLY_VARS as _READ_ONLY_VARS,
    _SECRET_COLUMNS as _SECRET_COLUMNS,
    LOCAL_HOSTS as LOCAL_HOSTS,
    _default_password_lifetime as _default_password_lifetime,
    _expand_mariadb_role as _expand_mariadb_role,
    _expand_own_roles as _expand_own_roles,
    _instrumentation_state as _instrumentation_state,
    _priv_state as _priv_state,
    _role_expansion as _role_expansion,
    _secure_transport as _secure_transport,
    _skip as _skip,
    access_check as access_check,
    users as users,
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
from .collectors.diagnostics import (
    _ERROR_LOG_MISSING as _ERROR_LOG_MISSING,
    ERROR_LOG_PRIORITIES as ERROR_LOG_PRIORITIES,
    _bytes_row as _bytes_row,
    _memory_section as _memory_section,
    _user_data_bytes as _user_data_bytes,
    error_log as error_log,
    memory_usage as memory_usage,
)
from .collectors.failover import failover_readiness as failover_readiness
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
    ROLE_EXPANSION_LIMIT as ROLE_EXPANSION_LIMIT,
    expand_roles as expand_roles,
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
from .collectors.server import (
    KEY_VARIABLES as KEY_VARIABLES,
    SAMPLE_COUNTERS as SAMPLE_COUNTERS,
    SAMPLE_GAUGES as SAMPLE_GAUGES,
    SERVER_INFO_VARS as SERVER_INFO_VARS,
    _human_duration as _human_duration,
    compute_status_rates as compute_status_rates,
    server_info as server_info,
    server_status as server_status,
    status_sample as status_sample,
    summarize_status as summarize_status,
    variables as variables,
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
from .compat import PLATFORM_VARIABLES, detect_platform
from .db import Session, is_connection_lost
from .report import render_health_markdown
from .rules._core import apply_suppressions

# ---------------------------------------------------------------------------
# Server


# ---------------------------------------------------------------------------
# Advisors: config_review, health_check, schema_review, explain_digest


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
    "Slaves_connected",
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
    record: bool = True,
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
    ``store_key`` (the target name; a few targets at most, nothing on disk), unless ``record``
    is false. ``since_last=True``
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
            if is_connection_lost(exc, getattr(s, "conn", None)):
                raise  # every later check would fail too: not a report about this server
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

    def innodb() -> Any:
        if status and variables:
            return innodb_metrics(s, status, variables)
        skipped.append({"check": "innodb", "reason": "needs the status and variables sections"})
        return None

    inputs["innodb"] = gather("innodb", innodb, as_input=False)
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
    lost = getattr(s, "lost", None)
    if lost is not None:  # a collector caught it: record no finding set for a partial run
        raise lost
    inputs["heartbeat_warn_seconds"] = getattr(s, "heartbeat_warn_seconds", 30.0)
    inputs["skipped_checks"] = skipped
    report = advisor.evaluate_health(inputs)
    report = apply_suppressions(report, findings_config.suppress_rules())
    run_changes: dict[str, Any] = {}
    if record:
        run_changes = changes.record_and_diff(
            store_key,
            report["findings"],
            [str(c.get("check")) for c in report.get("skipped_checks") or []],
        )
    mix = (inputs.get("query_review") or {}).get("workload_mix")
    if isinstance(mix, dict):
        report["workload_mix"] = mix
    if since_last and record:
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
