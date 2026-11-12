"""FastMCP wiring: one tool per function in tools.py, stdio or HTTP transport."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import sys
from collections.abc import Callable, Sequence
from typing import Any, Literal

import pymysql
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

from . import __version__, findings_config, tools
from .budget import response_budget_kb, trim_to_budget
from .collectors import fleet
from .db import ConfigError, Session, Settings, open_session
from .report import render_fleet_markdown
from .rules import catalog
from .rules._core import apply_suppressions

log = logging.getLogger("mcp_mysql_ops")

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}

mcp = FastMCP(
    "mcp-mysql-ops",
)

_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


def set_settings(settings: Settings | None) -> None:
    """Override connection settings (tests)."""
    global _settings
    _settings = settings


_UPGRADE_VERSIONS = ("8.0", "8.4", "9.0")


def _where(settings: Settings | None) -> str:
    if settings is None:
        return "the server"
    return settings.unix_socket or f"{settings.host}:{settings.port}"


def map_error(exc: BaseException, settings: Settings | None) -> str:
    """Actionable ToolError text for a database or connection error. Never includes secrets."""
    attempts = getattr(exc, "mcp_attempts", 1)
    code = exc.args[0] if isinstance(exc, pymysql.err.MySQLError) and exc.args else None
    if code == 1045:
        who = f"{settings.user}@{_where(settings)}" if settings else "the configured user"
        return (
            f"MySQL error 1045: authentication failed for {who} "
            "(check MYSQL_USER / MYSQL_PASSWORD_FILE)"
        )
    if code in (1040, 1203):
        return (
            f"MySQL error {code}: too many connections on {_where(settings)}; the server or the "
            "account (max_connections / max_user_connections) is at its limit. Free a connection "
            "or retry later; this server does not retry it."
        )
    if code in (2002, 2003) or (code is None and isinstance(exc, (ConnectionError, TimeoutError))):
        return (
            f"MySQL error {code or 2003}: host unreachable ({_where(settings)}) after "
            f"{attempts} attempt(s). Check that the server is running and reachable "
            "(MYSQL_HOST / MYSQL_PORT / MYSQL_SOCKET), or raise MYSQL_CONNECT_RETRIES."
        )
    if code in (2006, 2013):
        return (
            f"MySQL error {code}: connection to {_where(settings)} lost after {attempts} "
            "attempt(s); the server may have restarted or failed over. Retry the call."
        )
    if code in (3024, 1969):
        return (
            f"MySQL error {code}: statement timeout (max_execution_time on MySQL, "
            "max_statement_time on MariaDB). Raise MYSQL_QUERY_TIMEOUT or narrow the call with "
            "schema/limit."
        )
    if code is not None:
        msg = exc.args[-1] if exc.args else str(exc)
        return f"MySQL error {code}: {msg}"
    return str(exc)


# Missing privilege on a table, column or global operation: the account cannot see this, which is
# an answer ("not visible to this account"), not a failure. 1045 (bad credentials) stays an error.
_PRIVILEGE_DENIED = frozenset({1044, 1142, 1143, 1227})


def _degraded(fn: Callable[..., Any], exc: pymysql.err.MySQLError) -> dict[str, Any]:
    """Result of a tool whose whole query was refused for lack of privilege. Never raises."""
    msg = str(exc.args[-1]) if exc.args else str(exc)
    name = getattr(fn, "__name__", "tool")
    return {
        "available": False,
        "reason": msg,
        "advice": (
            "The connected account lacks a privilege this tool needs; run access_check to see "
            "which grants are missing. This server never grants or changes privileges."
        ),
        "skipped_checks": [{"check": name, "reason": msg}],
    }


def run(
    fn: Callable[..., Any], *args: Any, target: str | None = None, **kwargs: Any
) -> dict[str, Any]:
    settings: Settings | None = None
    try:
        settings = get_settings().for_target(target)
        with open_session(settings) as s:
            result: dict[str, Any] = fn(s, *args, **kwargs)
        result = apply_suppressions(result, findings_config.suppress_rules())
        return trim_to_budget(result, response_budget_kb())
    except pymysql.err.MySQLError as exc:
        if exc.args and exc.args[0] in _PRIVILEGE_DENIED:
            return _degraded(fn, exc)
        raise ToolError(map_error(exc, settings)) from exc
    except (ConnectionError, TimeoutError) as exc:
        raise ToolError(map_error(exc, settings)) from exc
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


# Parameter descriptions that apply the same way on every tool that takes the parameter. Tool
# docstrings carry the tool-specific meaning; this fills the schema for the rest.
PARAM_DOCS = {
    "target": "Named target from list_targets (default: the default target).",
    "limit": "Maximum rows returned; values above the cap are clamped (see Output limits).",
    "schema": "Restrict to one schema (default: all non-system schemas).",
    "target_a": "First target name from list_targets.",
    "target_b": "Second target name from list_targets.",
    "include_sleeping": "Also list sleeping and daemon threads.",
    "min_time_seconds": "Only sessions running at least this many seconds.",
    "order_by": "Ranking column; one of the listed values.",
    "min_priority": "Lowest severity to include.",
    "subsystem": "Only entries from this server subsystem, for example InnoDB.",
    "include_raw": "Also return the raw SHOW REPLICA STATUS row.",
}


def _tool(fn: Callable[..., Any]) -> Any:
    registered = mcp.tool(annotations=READ_ONLY)(fn)
    for component in mcp.local_provider._components.values():
        if getattr(component, "name", None) != fn.__name__:
            continue
        props = component.parameters.get("properties", {})  # type: ignore[attr-defined]
        for name, doc in PARAM_DOCS.items():
            if name in props and "description" not in props[name]:
                props[name]["description"] = doc
    return registered


@_tool
def list_targets() -> dict[str, Any]:
    """Configured database targets: name, host or socket, port, user and TLS mode. "default" is
    the instance configured through MYSQL_HOST and friends; others come from MYSQL_TARGETS_FILE.
    Pass a name as the target argument of any other tool. No passwords or file contents."""
    settings = get_settings()
    items = []
    for name in settings.target_names():
        st = settings.for_target(name)
        items.append(
            {
                "name": name,
                "host": None if st.unix_socket else st.host,
                "socket": st.unix_socket,
                "port": None if st.unix_socket else st.port,
                "user": st.user,
                "database": st.database,
                "tls": st.tls_mode(),
            }
        )
    return {"count": len(items), "targets": items}


@_tool
def health_check(
    min_severity: str = "info",
    sections: list[str] | None = None,
    target: str | None = None,
    since_last: bool = False,
    format: Literal["json", "markdown"] = "json",
) -> dict[str, Any]:
    """Start here. One ranked findings report (overall ok/warning/critical) across status,
    configuration, replication, long transactions, lock waits and risky accounts.
    Checks that need privileges or views the account lacks are listed in skipped_checks.
    min_severity (info, warning or critical) drops lower findings from the list while
    counts_by_severity and overall keep covering all of them. sections limits the run to the
    named timings keys (status, variables, replication, backup, innodb, long_transactions,
    lock_waits, ddl_progress, deadlock, cluster, users, access, user_data_size, error_log,
    query_review, schema_columns, clients, slow_log, capacity, engine_review); the rest are
    skipped as 'not requested'. slow_log, capacity and engine_review are optional: they run only
    when named (slow_log reads mysql.slow_log, engine_review scans information_schema.TABLES).
    since_last=true adds a changes block against the previous health_check of the same target in
    this server process: new, resolved and worsened (severity up) findings (matched by code and
    subject) and previous_run_at. A first run returns it empty with a note. The previous finding
    sets are kept in memory only (a few targets, nothing on disk, lost on restart).
    format=markdown adds the key markdown: a ticket-ready report (findings table ordered by
    severity with trimmed evidence and fix hints, the changes block, skipped checks, section
    timings, truncation notes) rendered from the same result, no extra SQL; every other key stays.
    The default json adds nothing."""
    return run(
        tools.health_check,
        target=target,
        min_severity=min_severity,
        sections=sections,
        since_last=since_last,
        store_key=target or "default",
        format=format,
    )


@_tool
def fleet_overview(
    sections: list[str] | None = None,
    min_severity: str = "warning",
    max_findings_per_target: int = 5,
    format: Literal["json", "markdown"] = "json",
) -> dict[str, Any]:
    """health_check summary across every configured target (see list_targets), worst first.
    Per target: name, endpoint (host:port, no user or password), version, overall,
    counts_by_severity, the top max_findings_per_target findings at or above min_severity
    (default warning) and elapsed_ms. A target that cannot be reached or does not finish in time
    is status unreachable with an actionable hint and does not fail the call. At most 4 targets
    run at once under the health_check time budget. sections works as in health_check. totals
    count targets by overall (ok, warning, critical, unreachable). format=markdown adds the key
    markdown: one table row per target, worst first (target, status, critical, warning, top
    finding, error), plus the unreachable targets; escaped and capped at 40% of
    MCP_MAX_RESPONSE_KB. The default json adds nothing."""
    settings = get_settings()
    try:
        out = fleet.fleet_overview(
            settings,
            sections,
            min_severity,
            max_findings_per_target,
            mapper=map_error,
        )
        if format == "markdown":
            kb = response_budget_kb()
            out["markdown"] = render_fleet_markdown(
                out, max_bytes=int(kb * 1024 * 0.4) if kb > 0 else None
            )
        return trim_to_budget(out, response_budget_kb())
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@_tool
def config_drift(targets: list[str] | None = None, pattern: str | None = None) -> dict[str, Any]:
    """Global variables whose values differ between targets (default: all targets), with the
    value per target; use it for a source against its replicas or between cluster members.
    pattern is a SHOW GLOBAL VARIABLES LIKE pattern. Instance identity and volatile variables
    (server_id, server_uuid, paths, GTID sets and the like) are ignored; read_only differences
    on replicas are kind expected, the rest kind drift. Findings: warning for drift in
    replication or durability variables (binlog_format, gtid_mode, sync_binlog, sql_mode,
    character set and collation, isolation level, a replica max_allowed_packet below the source),
    info for the others. An unreachable target is listed in skipped_checks."""
    settings = get_settings()
    try:
        out = fleet.config_drift(settings, targets, pattern, mapper=map_error)
        return trim_to_budget(out, response_budget_kb())
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@_tool
def schema_diff(target_a: str, target_b: str, schema: str | None = None) -> dict[str, Any]:
    """Compare table, column and index definitions between two named targets (see list_targets),
    for example a source against a replica or staging against production. schema limits the
    comparison to one schema (default: all non-system schemas). Reports tables present on one
    side only, columns whose type, nullability, default or collation differ, and indexes that
    differ or exist on one side only. Reads information_schema with capped queries; literal
    column defaults are redacted when MYSQL_REDACT_SQL is on. A target that cannot be read gives
    partial output with an entry in errors; a scan above MYSQL_SCHEMA_SCAN_LIMIT sets truncated."""
    settings = get_settings()
    try:
        out = fleet.schema_diff(settings, target_a, target_b, schema, mapper=map_error)
        return trim_to_budget(out, response_budget_kb())
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


@_tool
def upgrade_check(target_version: str | None = None, target: str | None = None) -> dict[str, Any]:
    """Read-only upgrade readiness for MySQL 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0.
    target_version is 8.0, 8.4 or 9.0 (default: the next version after the server's). Reports
    removed variables and sql_modes, mysql_native_password accounts, utf8mb3, deprecated column
    types, new reserved words and non-InnoDB partitions; checks it cannot run are in
    skipped_checks. target names the instance (see list_targets); a version number given there is
    still accepted as target_version for older clients."""
    settings = get_settings()
    if target_version is None and target in _UPGRADE_VERSIONS and target not in settings.targets:
        target_version, target = target, None
    return run(tools.upgrade_check, target_version, target=target)


@_tool
def config_review(target: str | None = None) -> dict[str, Any]:
    """Rule-based review of global variables (durability, binlog retention, logging, security,
    memory, redo size), aware of MySQL vs MariaDB and the server version."""
    return run(tools.config_review, target=target)


@_tool
def server_info(target: str | None = None) -> dict[str, Any]:
    """Version, flavor (mysql/mariadb), uptime, role flags (read_only, gtid, binlog),
    user data size and which version-specific statements this server needs."""
    return run(tools.server_info, target=target)


@_tool
def server_status(pattern: str | None = None, target: str | None = None) -> dict[str, Any]:
    """Health summary from SHOW GLOBAL STATUS: connections, QPS, buffer pool hit ratio,
    temp tables on disk, row lock waits, plus a list of findings.
    pattern: optional LIKE filter to also return raw counters (e.g. 'Innodb_row_lock%')."""
    return run(tools.server_status, target=target, pattern=pattern)


@_tool
def processlist(
    include_sleeping: bool = False,
    min_time_seconds: int = 0,
    limit: int = 50,
    user: str | None = None,
    db: str | None = None,
    command: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Current sessions, longest running first. Sleeping/daemon threads hidden by default.
    user, db, command: optional exact-match filters (command='Sleep' also shows sleeping)."""
    return run(
        tools.processlist,
        include_sleeping=include_sleeping,
        min_time_seconds=min_time_seconds,
        limit=limit,
        user=user,
        db=db,
        command=command,
        target=target,
    )


@_tool
def connection_summary(target: str | None = None) -> dict[str, Any]:
    """Session counts grouped by user, client host, db and command, with max_connections use."""
    return run(tools.connection_summary, target=target)


@_tool
def client_activity(limit: int = 20, target: str | None = None) -> dict[str, Any]:
    """Connections per account (performance_schema.accounts), connect errors per client host
    (host_cache: blocked hosts, distance to max_connect_errors), per-account status counters
    (MySQL) and global Aborted_connects / Connection_errors_*. Sources that are missing or
    disabled are listed in skipped_checks. Host names are sensitive."""
    return run(tools.client_activity, target=target, limit=limit)


@_tool
def account_workload(limit: int = 20, target: str | None = None) -> dict[str, Any]:
    """Statement load per account (user@host) from performance_schema
    events_statements_summary_by_account_by_event_name (MySQL 5.7+, MariaDB 10.5+): executions,
    total and average latency in seconds, share of total latency, rows examined against rows
    sent, errors, warnings, statements without an index, on-disk temporary tables and the top
    statement type. Findings: one account causing over 70% of latency, accounts with over 5%
    failing statements, accounts where over half the statements use no index. With statement
    instrumentation off or no privilege the answer is available=false with a reason. Account
    names are sensitive."""
    return run(tools.account_workload, target=target, limit=limit)


@_tool
def perf_schema_readiness(target: str | None = None) -> dict[str, Any]:
    """Instrumentation and consumer coverage review (read only): performance_schema ON/OFF,
    which consumers (statement history, waits, digests, transactions) and key instrument groups
    (statement, wait/io, metadata locks, memory, transaction, stage/innodb/alter) are disabled
    and which tools lose data because of each (degraded_tools), performance_schema_max_digest_length
    truncation, digest table overflow (the NULL-digest row) and the Performance_schema_*_lost
    counters. Findings are in health_check. Fix hints are text only; nothing is enabled."""
    return run(tools.perf_schema_readiness, target=target)


@_tool
def slow_log(
    limit: int = 50,
    since_minutes: int = 60,
    min_seconds: float = 0.0,
    target: str | None = None,
) -> dict[str, Any]:
    """Recent statements from mysql.slow_log, newest first (limit up to 500, since_minutes up to
    10080, min_seconds filters on query_time), plus the same rows grouped by statement text with
    literals replaced: count, total and max query_time, rows examined per row sent. Works only
    when log_output includes TABLE and slow_query_log is ON; otherwise it returns
    available: false with the exact variables an administrator would change (text only, never
    SET). Without SELECT on mysql.slow_log it is fail-soft (skipped_checks). Statement text is
    redacted (MYSQL_REDACT_SQL) and truncated; user_host is sensitive."""
    return run(
        tools.slow_log,
        target=target,
        limit=limit,
        since_minutes=since_minutes,
        min_seconds=min_seconds,
    )


@_tool
def long_transactions(
    min_seconds: int = 60, limit: int = 50, target: str | None = None
) -> dict[str, Any]:
    """Open InnoDB transactions older than min_seconds, with their session and InnoDB
    history list length (purge lag)."""
    return run(tools.long_transactions, target=target, min_seconds=min_seconds, limit=limit)


@_tool
def lock_waits(limit: int = 50, target: str | None = None) -> dict[str, Any]:
    """Who blocks whom: InnoDB row lock waits (performance_schema on MySQL 8,
    information_schema on 5.7/MariaDB) and pending metadata locks (e.g. ALTER waiting)."""
    return run(tools.lock_waits, target=target, limit=limit)


@_tool
def session_detail(pid: int, target: str | None = None) -> dict[str, Any]:
    """Drill-down on one thread (pid from processlist or lock_waits): processlist row, current
    statement and the last 10 (rows examined, no index, tmp tables), current wait, open InnoDB
    transaction, locks held, metadata locks, memory by event and client program. Sections the
    server cannot provide come back as {available: false, reason}; an unknown pid gives
    {found: false}. Read-only: it never kills the session."""
    return run(tools.session_detail, target=target, pid=pid)


@_tool
def top_queries(
    order_by: Literal[
        "total_latency",
        "avg_latency",
        "max_latency",
        "exec_count",
        "rows_examined",
        "no_index_used",
        "tmp_disk_tables",
        "errors",
    ] = "total_latency",
    limit: int = 10,
    schema: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """Heaviest normalized statements from performance_schema
    events_statements_summary_by_digest. Latencies in seconds."""
    return run(
        tools.top_queries,
        target=target,
        order_by=order_by,
        limit=limit,
        schema=schema,
        store_key=target or "default",
    )


@_tool
def query_review(
    schema: str | None = None, limit: int = 20, target: str | None = None
) -> dict[str, Any]:
    """Ranked workload findings per statement digest from performance_schema: full scans,
    rows examined per row sent, on-disk temp tables, sort merge passes, error rate and a
    dominant statement. Each finding names a digest to pass to explain_digest."""
    return run(
        tools.query_review,
        target=target,
        schema=schema,
        limit=limit,
        store_key=target or "default",
    )


@_tool
def index_advice(
    limit: int = 10, schema: str | None = None, target: str | None = None
) -> dict[str, Any]:
    """Candidate indexes for full-scan statement digests (top N, default 10, max 25). Derived
    from the EXPLAIN JSON of captured samples through the explain_digest safety gate: columns
    ordered equality, then range, then ORDER BY; skips tables that already have an index with
    that prefix. Advisory only: verify with EXPLAIN after creating; nothing is executed."""
    return run(tools.index_advice, target=target, limit=limit, schema=schema)


@_tool
def error_log(
    since_minutes: int = 60,
    min_priority: Literal["System", "Error", "Warning", "Note"] = "Warning",
    subsystem: str | None = None,
    limit: int = 50,
    target: str | None = None,
) -> dict[str, Any]:
    """Recent server error log entries from performance_schema.error_log (MySQL 8.0.22+),
    newest first, with counts by priority and the top error codes. since_minutes 1-10080,
    limit 1-500. MariaDB and MySQL 5.7 report unavailable (no SQL-accessible error log)."""
    return run(
        tools.error_log,
        since_minutes=since_minutes,
        min_priority=min_priority,
        subsystem=subsystem,
        limit=limit,
        target=target,
    )


@_tool
def status_sample(interval_seconds: int = 10, target: str | None = None) -> dict[str, Any]:
    """Per-second rates between two SHOW GLOBAL STATUS snapshots taken interval_seconds apart
    (clamped to 1-30; the call blocks for that long): queries, commands, tmp tables, handler
    reads, InnoDB I/O and more, plus the buffer pool miss ratio of the interval and the
    Threads_running / Threads_connected gauges. A counter that went backwards (restart or
    FLUSH STATUS) is listed in counter_resets with a null rate, never a negative one."""
    return run(tools.status_sample, target=target, interval_seconds=interval_seconds)


@_tool
def workload_sample(
    interval_seconds: int = 10,
    limit: int = 20,
    schema: str | None = None,
    target: str | None = None,
) -> dict[str, Any]:
    """What is hurting right now: two snapshots of the statement digest summary
    interval_seconds apart (clamped to 1-60; the call blocks that long), ranked by the latency
    added in the window. Per digest: calls/s, average latency, rows examined/s, rows sent/s and
    the no_index_used / tmp_disk_tables deltas, with p95_ms / p99_ms on MySQL 8.0+ (absent, with
    a note, on MariaDB and 5.7). Digests whose counters went down (table truncated) are listed
    in reset_digests and dropped. Needs performance_schema."""
    return run(
        tools.workload_sample,
        target=target,
        interval_seconds=interval_seconds,
        limit=limit,
        schema=schema,
    )


@_tool
def ddl_progress(target: str | None = None) -> dict[str, Any]:
    """Running ALTER TABLE / CREATE INDEX / OPTIMIZE: pid, statement (redacted), stage, percent
    done, elapsed seconds and a naive ETA, plus how many sessions wait for the table's metadata
    lock behind it. MySQL uses the stage/innodb/alter% instruments (disabled instruments are
    listed in skipped_checks, never changed), MariaDB the processlist STAGE/MAX_STAGE/PROGRESS
    columns, 5.7 falls back to processlist state. Advice is text only; nothing is killed."""
    return run(tools.ddl_progress, target=target)


@_tool
def ddl_advice(
    schema: str,
    table: str,
    operation: Literal[
        "add_column",
        "add_column_not_null_default",
        "drop_column",
        "rename_column",
        "change_column_type",
        "add_index",
        "drop_index",
        "add_fk",
        "change_charset",
        "optimize",
    ],
    target: str | None = None,
) -> dict[str, Any]:
    """Advice before an ALTER on one table: the best ALGORITHM and LOCK (INSTANT, INPLACE or
    COPY) for this server version (MySQL 5.7, 8.0, 8.4, MariaDB 10.6+, 11.8), whether the table
    is rebuilt, and three risks: rebuild cost by table size, replica lag (table size and
    binlog_format) and metadata-lock queueing (count of long transactions). Reads only what
    table_detail reads plus binlog_format and long_transactions. It never emits or runs DDL:
    the answer is advice text, including how to check with ALGORITHM=INSTANT, LOCK=NONE on a
    replica first. schema and table are bind parameters checked against information_schema.TABLES;
    an unknown table returns {found: false}. operation selects the change to assess."""
    return run(tools.ddl_advice, target=target, schema=schema, table=table, operation=operation)


@_tool
def cluster_status(target: str | None = None) -> dict[str, Any]:
    """Group Replication / InnoDB Cluster members and queues, or Galera cluster state.
    Returns type group_replication, galera or none; a server that is not clustered is a
    normal answer (type none), not an error. Findings flag members that are not ONLINE, a
    non-Primary Galera node, flow control, queues and groups under 3 members."""
    return run(tools.cluster_status, target=target)


@_tool
def backup_readiness(target: str | None = None) -> dict[str, Any]:
    """Can this server be recovered? Read-only signals: log_bin (point-in-time recovery),
    binary log retention against 3 days (binlog_expire_logs_seconds / expire_logs_days),
    sync_binlog and innodb_flush_log_at_trx_commit durability, gtid_mode, binlog_format, binary
    log count and size (SHOW BINARY LOGS; file times are not visible from SQL, so the span is
    bounded by retention only), whether this server is a replica (a good backup source) and which
    backup lock the version offers (LOCK INSTANCE FOR BACKUP and performance_schema.log_status on
    MySQL 8.0+, BACKUP STAGE on MariaDB, Percona backup locks). Findings: backup_no_pitr,
    backup_retention_short, backup_binlog_format_not_row, backup_gtid_off,
    backup_lock_unavailable and the durability codes. Unreadable parts go to skipped_checks.
    Nothing is locked, flushed or purged."""
    return run(tools.backup_readiness, target=target)


@_tool
def binlog_events(
    log_file: str | None = None,
    position: int = 4,
    limit: int = 50,
    target: str | None = None,
) -> dict[str, Any]:
    """Triage errant transactions and replication breaks: a bounded window of SHOW BINLOG EVENTS
    for one binary log file. log_file must be a name SHOW BINARY LOGS lists (default: the
    current file; anything else is refused, never put into the statement). position is the
    byte position to start from (default 4, the first event; it must be an event boundary, so use
    next_position from a previous call to page). limit is 1-200 events. Returns per event the
    type, position, server_id, end_log_pos, size and info (Query and Annotate_rows text has its
    literals redacted unless MYSQL_REDACT_SQL=false), counts by event type, GTIDs per transaction,
    and large transactions (100 or more row events, 8 MiB or more of log, or a statement event of
    256 KiB or more) with the finding binlog_large_transaction. Works the same on MariaDB; only
    the event names differ (Gtid, Annotate_rows). Needs REPLICATION CLIENT plus REPLICATION SLAVE
    (MariaDB 10.5.2+: BINLOG MONITOR); without them, or with log_bin off, the answer is
    available=false with a note. Nothing is flushed, purged or replayed."""
    return run(
        tools.binlog_events, log_file=log_file, position=position, limit=limit, target=target
    )


@_tool
def access_check(target: str | None = None) -> dict[str, Any]:
    """What the connected account can do: parsed SHOW GRANTS, privileges beyond monitoring
    (high severity), recommended grants it lacks mapped to the tools that degrade,
    performance_schema consumers and instruments readiness, and the session safety state
    (read-only transaction, statement timeout). Privileges of the account's default roles are
    expanded (MySQL 8.0+ via mysql.role_edges, MariaDB via CURRENT_ROLE())."""
    return run(tools.access_check, target=target)


@_tool
def explain_finding(code: str) -> dict[str, Any]:
    """Explain one finding code (the id of a health_check finding): title, default severity,
    category, what it means, how to verify it and a text-only remediation. Takes no target and
    never touches a database. An unknown code returns found false with the closest codes. The
    full list is the resource mysqlops://findings."""
    return catalog.explain(code)


@mcp.resource("mysqlops://findings", mime_type="application/json")
def findings_resource() -> list[dict[str, str]]:
    """Every finding code this server can emit, with its explanation."""
    return catalog.all_entries()


@mcp.resource("mysqlops://finding/{code}", mime_type="application/json")
def finding_resource(code: str) -> dict[str, Any]:
    """One finding code explained (the same payload as the explain_finding tool; flavor-neutral,
    no database access). An unknown code is an error that lists the closest codes."""
    entry = catalog.explain(code)
    if not entry.get("found"):
        close = ", ".join(entry.get("closest") or []) or "none"
        raise ValueError(
            f"unknown finding code {code!r}. Closest codes: {close}. "
            "The full list is the resource mysqlops://findings."
        )
    return entry


def _summary(description: str | None, limit: int = 200) -> str:
    """First sentence of a tool description on one line."""
    text = " ".join((description or "").split())
    cut = text.find(". ")
    if 0 < cut < limit:
        return text[: cut + 1]
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


@mcp.resource("mysqlops://tools", mime_type="application/json")
def tools_resource() -> list[dict[str, str]]:
    """The tools enabled on this server (after MCP_ENABLED_TOOLS / MCP_DISABLED_TOOLS) with a
    one-line summary each."""
    out = []
    for key, component in sorted(mcp.local_provider._components.items()):
        if key.startswith("tool:"):
            name = str(getattr(component, "name", key[5:].split("@")[0]))
            out.append({"name": name, "summary": _summary(getattr(component, "description", ""))})
    return sorted(out, key=lambda e: e["name"])


@_tool
def memory_usage(limit: int = 20, target: str | None = None) -> dict[str, Any]:
    """Memory allocated now from performance_schema instrumentation: total, top event names with
    high-water marks, top threads and users; plus an 'estimate' block, a worst-case upper bound
    computed from global variables (buffer pool + per-connection buffers x max_connections +
    tmp_table_size). Sections the server or account cannot provide are reported unavailable."""
    return run(tools.memory_usage, target=target, limit=limit)


@_tool
def replication_status(include_raw: bool = False, target: str | None = None) -> dict[str, Any]:
    """Replica side (IO/SQL threads, lag, errors, GTID) and source side (binlog position,
    connected replicas). Column names normalized to Source/Replica on every version."""
    return run(tools.replication_status, target=target, include_raw=include_raw)


@_tool
def innodb_status(sections: list[str] | None = None, target: str | None = None) -> dict[str, Any]:
    """SHOW ENGINE INNODB STATUS split into sections (e.g. 'LATEST DETECTED DEADLOCK',
    'TRANSACTIONS', 'BUFFER POOL AND MEMORY'). Pass sections to return only those."""
    return run(tools.innodb_status, target=target, sections=sections)


@_tool
def deadlock_analysis(target: str | None = None) -> dict[str, Any]:
    """Structured LATEST DETECTED DEADLOCK: timestamp, both transactions (trx id, thread,
    user@host, statement), the lock each holds and waits for (table, index, mode such as X/S,
    gap, next-key, insert-intention, record), the victim, the deadlock counter and
    innodb_print_all_deadlocks. Unrecognised text returns parse_error plus the raw text.
    Needs PROCESS."""
    return run(tools.deadlock_analysis, target=target)


@_tool
def innodb_metrics(target: str | None = None) -> dict[str, Any]:
    """Structured InnoDB metrics: buffer pool (size, pages, dirty %, hit ratio, wait_free), redo log
    and checkpoint age as % of redo capacity, history list length (purge), row lock waits/time,
    pending reads/writes/fsyncs and enabled INNODB_METRICS counters. Needs PROCESS for the
    redo/purge part; without it that part is reported unavailable."""
    return run(tools.innodb_metrics, target=target)


@_tool
def io_hotspots(
    schema: str | None = None, limit: int = 20, target: str | None = None
) -> dict[str, Any]:
    """Where the server spends I/O time, from performance_schema summaries: hottest tables by
    read/write latency and rows, busiest files by bytes and latency, top non-idle wait events.
    Times in ms. Reports which instruments or consumers are disabled instead of failing."""
    return run(tools.io_hotspots, target=target, schema=schema, limit=limit)


@_tool
def table_sizes(
    schema: str | None = None,
    limit: int = 20,
    fresh_stats: bool = False,
    capacity: bool = False,
    target: str | None = None,
) -> dict[str, Any]:
    """Largest user tables: data, index and free bytes, row estimate.
    fresh_stats=true bypasses MySQL 8 statistics cache. capacity=true adds a capacity block for
    the top 20 tables: share of all data, reclaimable free bytes, auto-increment headroom, stats
    age and InnoDB tablespace free extents (MySQL 8), plus days_to_full only when the datadir
    free space is readable (MariaDB DISKS plugin); otherwise it says why it is not computed."""
    return run(
        tools.table_sizes,
        target=target,
        schema=schema,
        limit=limit,
        fresh_stats=fresh_stats,
        capacity=capacity,
    )


@_tool
def index_sizes(
    schema: str | None = None, limit: int = 30, target: str | None = None
) -> dict[str, Any]:
    """Largest InnoDB indexes from mysql.innodb_index_stats."""
    return run(tools.index_sizes, target=target, schema=schema, limit=limit)


@_tool
def unused_indexes(
    schema: str | None = None, limit: int = 50, target: str | None = None
) -> dict[str, Any]:
    """Non-unique secondary indexes with zero reads since server start (performance_schema).
    UNIQUE indexes enforce constraints and are never listed."""
    return run(tools.unused_indexes, target=target, schema=schema, limit=limit)


@_tool
def schema_review(
    schema: str | None = None, limit: int = 200, target: str | None = None
) -> dict[str, Any]:
    """Design review from information_schema: tables without a primary key, non-InnoDB tables,
    duplicate/redundant indexes, non-utf8mb4 tables, AUTO_INCREMENT columns over 75% of
    their type, tablespace fragmentation (file-per-table, DATA_FREE of at least 1 GiB and 25%),
    stale InnoDB statistics (older than 30 days and row count off by 50% or more) and column
    level problems: fk_type_mismatch (FK column differs from the column it references),
    column_collation_drift and utf8mb3_columns, and stored_objects (definer audit of views,
    routines, triggers and events: missing definer account, SUPER definer with SQL SECURITY
    DEFINER, enabled events with the scheduler off)."""
    return run(tools.schema_review, target=target, schema=schema, limit=limit)


@_tool
def table_detail(schema: str, table: str, target: str | None = None) -> dict[str, Any]:
    """One table in depth: engine, row format, collation, size and fragmentation, columns
    (AUTO_INCREMENT usage), indexes (cardinality, selectivity, size, reads/writes, unused
    candidates; UNIQUE and PRIMARY never flagged), foreign keys both ways, triggers,
    partitions (per-partition rows and bytes, and for RANGE tables whether the highest date
    boundary is already in the past: next_range_boundary_gap), InnoDB statistics age, table I/O
    and lock waits, the top 5 digests that mention the table, and table-scoped schema findings.
    Names are bind parameters checked
    against information_schema.TABLES; an unknown table returns {found: false}."""
    return run(tools.table_detail, target=target, schema=schema, table=table)


@_tool
def digest_detail(digest: str, target: str | None = None) -> dict[str, Any]:
    """Drill into one statement digest (the digest value from top_queries or query_review):
    all counters from events_statements_summary_by_digest (totals plus one row per schema), first
    and last seen, latency p50/p95/p99 estimates from the statement histogram (MySQL 8.0+ only,
    a note elsewhere), a sample statement with literals redacted (unless MYSQL_REDACT_SQL=false)
    and the query_review findings for this digest. index_advice is not run here and no EXPLAIN is
    executed: the result points at explain_digest. The digest must be 32 to 64 lowercase hex
    characters and is checked before any SQL; an unknown digest answers found=false."""
    return run(tools.digest_detail, target=target, digest=digest)


@_tool
def explain_digest(digest: str, target: str | None = None) -> dict[str, Any]:
    """EXPLAIN FORMAT=JSON for a statement digest from top_queries, using the sample the server
    captured (never caller SQL, never EXPLAIN ANALYZE). Only complete single SELECTs are
    explained. Returns the plan, access types, full scans and filesort/temporary flags."""
    return run(tools.explain_digest, target=target, digest=digest)


@_tool
def variables(pattern: str | None = None, target: str | None = None) -> dict[str, Any]:
    """Global variables. No pattern: curated list of tuning/safety settings.
    pattern: LIKE filter, e.g. 'innodb_%'."""
    return run(tools.variables, target=target, pattern=pattern)


@_tool
def users(target: str | None = None) -> dict[str, Any]:
    """Accounts from mysql.user with auth plugin, lock/expiry state and risk flags
    (anonymous, empty password, any host, SUPER). Password hashes are never returned."""
    return run(tools.users, target=target)


# ---------------------------------------------------------------------------
# Prompts: reusable investigation workflows. Text only: no SQL, they name existing tools.

READ_ONLY_NOTE = (
    "This server is read-only. It never runs KILL, DDL or SET GLOBAL. Where a fix needs one of "
    "those, describe it for the human operator to decide and run; do not attempt it."
)


_REMOVED: set[str] = set()


def _note() -> str:
    """READ_ONLY_NOTE plus, when tools were disabled, which ones the prompt steps must skip."""
    if not _REMOVED:
        return READ_ONLY_NOTE
    return (
        f"{READ_ONLY_NOTE} Tools disabled on this deployment: {', '.join(sorted(_REMOVED))}. "
        "Skip any step that calls them and say which evidence is therefore missing."
    )


@mcp.prompt
def triage_overview() -> str:
    """First look at a MySQL/MariaDB server: ranked findings, then the area that needs attention."""
    return (
        "Triage this MySQL/MariaDB server.\n"
        "1. Call health_check and read the findings from critical down, plus skipped_checks "
        "(a skipped check is not a clean bill of health). On a noisy server call it again with "
        "min_severity='warning', or with sections=[...] to re-run only the areas you are "
        "chasing; counts_by_severity still shows the totals.\n"
        "2. For each critical or warning finding, call the tool that drills into its area: "
        "processlist or lock_waits (sessions and locks), long_transactions, "
        "replication_status, innodb_metrics, config_review, query_review, "
        "deadlock_analysis, access_check.\n"
        "   With several targets (list_targets), call fleet_overview first to see which instance "
        "is worst, then run the steps above with that target; config_drift compares variables "
        "between a source and its replicas.\n"
        "3. Report: what is wrong, the evidence from the tool output, how sure you are, and "
        "what to check next.\n"
        f"{_note()}"
    )


@mcp.prompt
def slow_query_investigation(schema: str | None = None) -> str:
    """Find the statements that cost the most and say what would make them cheaper."""
    scope = f" Restrict to schema '{schema}' by passing schema={schema!r}." if schema else ""
    return (
        "Investigate slow queries on this MySQL/MariaDB server.\n"
        f"1. Call query_review (and top_queries for the raw ranking).{scope}\n"
        "2. For the worst digests, call explain_digest with the digest value; it explains only "
        "the sample the server captured, never SQL you write.\n"
        "3. Call index_advice for candidate indexes on full-scan digests. Treat each suggestion "
        "as a hypothesis: say what to verify with EXPLAIN after the operator creates the index "
        "and what the write cost is.\n"
        "4. Check schema_review and unused_indexes before suggesting a new index, in case an "
        "existing one is redundant or unused.\n"
        "5. Report per digest: symptom, plan evidence, proposed change, risk.\n"
        f"{_note()}"
    )


@mcp.prompt
def replication_lag(channel: str | None = None) -> str:
    """Work out why a replica is behind and whether the cause is on the source or the replica."""
    scope = (
        f" Focus on replication channel '{channel}' (look for that channel in the output)."
        if channel
        else ""
    )
    return (
        "Diagnose replication lag.\n"
        f"1. Call replication_status.{scope} Note the IO and SQL thread state, seconds behind "
        "source, last errors, and the GTID or position gap.\n"
        "2. Call status_sample for a short interval to see whether the replica is applying "
        "events or stalled, and innodb_metrics for purge and history list length.\n"
        "3. Call long_transactions and lock_waits on the replica: a long transaction or lock "
        "wait blocks the applier. Call processlist to see what the applier threads are doing.\n"
        "4. Call error_log for recent replication errors.\n"
        "5. Conclude whether the cause is source write volume, a single large or slow "
        "transaction, replica I/O or CPU, or a blocked applier, with the evidence.\n"
        f"{_note()}"
    )


@mcp.prompt
def lock_contention() -> str:
    """Find who blocks whom and whether deadlocks are recurring."""
    return (
        "Investigate lock contention.\n"
        "0. If a running schema change (DDL) is involved, call ddl_progress: it shows whether it "
        "is progressing (percent, naive ETA) and how many sessions queue behind its metadata "
        "lock.\n"
        "1. Call lock_waits to see waiting and blocking sessions (its blocking tree lists the root "
        "blockers and flags those idle in transaction), then session_detail with the root pid, "
        "plus processlist and long_transactions, to identify the blocker: its statement, how "
        "long its transaction has been open, and whether it is idle in transaction.\n"
        "2. Call deadlock_analysis for the latest deadlock: the two statements, the index and "
        "lock modes, and which transaction was the victim. Check the deadlock counter and "
        "innodb_print_all_deadlocks.\n"
        "3. Call innodb_metrics for row lock waits and time.\n"
        "4. Report the blocker, the victim, the tables and index involved, and a remedy such as "
        "consistent row ordering, shorter transactions or a missing index, for the "
        "application owner to apply.\n"
        f"{_note()}"
    )


@mcp.prompt
def backup_and_capacity() -> str:
    """Check that the server can be recovered and how soon disk, memory or schema limits bite."""
    return (
        "Review backup readiness and capacity for this MySQL/MariaDB server, in this order.\n"
        "1. Call health_check first and note every finding and skipped_checks entry; the later "
        "steps explain the ones in the backup, innodb, replication and schema areas.\n"
        "2. Call backup_readiness: binary log on or off, retention in days, binlog_format, "
        "durability settings, GTID mode, lock options for a consistent copy, and whether this "
        "node is a replica that could serve as the backup source. It cannot see the backup "
        "files or their age, so ask the operator when the last restore was tested.\n"
        "3. Call table_sizes for the largest tables and the data, index and free space they "
        "hold; compare the total with the binary log size reported in step 2 and the disk the "
        "operator says is available.\n"
        "4. Call schema_review for tables without a primary key (slow and risky to restore or "
        "replicate), fragmentation, partitions near their limit and AUTO_INCREMENT columns "
        "close to overflow.\n"
        "5. Call memory_usage to see what the instance holds against the host memory the "
        "operator gives you, and whether the buffer pool is sized for the data in step 3.\n"
        "6. Report: can this server be restored to a point in time, how much headroom there is "
        "(disk, memory, key space), and the first three things the operator should do, with "
        "the evidence from each tool.\n"
        f"{_note()}"
    )


@mcp.prompt
def security_audit() -> str:
    """Review accounts, privileges, TLS and plugins, then write a prioritised security report."""
    return (
        "Audit the security posture of this MySQL/MariaDB server, in this order.\n"
        "1. Call access_check: what the monitoring account itself can do, missing grants, and "
        "whether it has privileges beyond monitoring.\n"
        "2. Call users: anonymous accounts, empty passwords, remote superusers, accounts without "
        "TLS, native password hashes and passwords that never expire (roles are expanded on "
        "MySQL 8.0+).\n"
        "3. Call config_review and read the security findings: require_secure_transport, "
        "local_infile, skip_name_resolve, secure_file_priv, plus the plugins inventory (audit "
        "logging, password validation, deprecated or inactive plugins).\n"
        "4. Call client_activity for connections by host and user, aborted connects and "
        "dominant clients that may point at scanning or a leaked credential.\n"
        "5. Report by severity: finding, the evidence from the tool output, the risk, and the "
        "change for the human operator to make (REVOKE, password rotation, enabling TLS or "
        "audit logging). Say which checks were skipped for lack of privilege.\n"
        f"{_note()}"
    )


@mcp.prompt
def upgrade_readiness() -> str:
    """Check whether the server can move to the next MySQL series and write an upgrade plan."""
    return (
        "Assess upgrade readiness for this MySQL/MariaDB server, in this order.\n"
        "1. Call server_info: flavor, version and support_status (lts, innovation, eol). Decide "
        "the target series from it; MariaDB is not upgraded to a MySQL release.\n"
        "2. Call upgrade_check (pass the target when the operator names one): removed and "
        "deprecated variables, sql_mode, native password accounts, utf8mb3 objects, reserved "
        "words and other blockers, per step of the path.\n"
        "3. Call config_review: version lifecycle findings and settings that behave differently "
        "on the target, and note anything a managed platform controls.\n"
        "4. Call schema_review for tables and columns that the target treats differently: "
        "missing primary keys, old column types and partitioning.\n"
        "5. Write the plan: blockers first, then warnings, the order of steps, what to test on "
        "a copy, how to roll back, and what could not be checked. The operator runs every "
        "step; this server never changes anything.\n"
        f"{_note()}"
    )


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def build_auth(token: str) -> StaticTokenVerifier:
    """Bearer-token auth for the HTTP transport. The token itself is never logged."""
    return StaticTokenVerifier({token: {"client_id": "mcp-mysql-ops", "scopes": []}})


TOOL_GROUPS = {
    "sensitive": (
        "users",
        "session_detail",
        "processlist",
        "error_log",
        "explain_digest",
        "client_activity",
        "account_workload",
        "slow_log",
    ),
}


def tool_names() -> list[str]:
    return sorted(
        k[5:].split("@")[0] for k in mcp.local_provider._components if k.startswith("tool:")
    )


# One short blurb per tool; the server instructions are built from this dict and the groups
# below, filtered by the tools that are still registered (see apply_tool_filter). Blurbs must
# not name other tools, so a disabled tool never leaks into the text.
TOOL_BLURBS: dict[str, str] = {
    "list_targets": "configured database targets (pass a name as the target argument)",
    "health_check": "ranked findings (critical/warning/info) over every area; start here",
    "fleet_overview": "health summary of every configured target, worst first",
    "config_drift": "global variables that differ between targets",
    "schema_diff": "table, column and index differences between two targets",
    "server_info": "version, flavor, uptime, key settings",
    "server_status": "global status counters",
    "variables": "configuration variables",
    "config_review": "config, cache sizing and security findings for the workload and role",
    "upgrade_check": "readiness for the next MySQL version",
    "status_sample": "per-second rates over a short interval",
    "processlist": "running threads",
    "connection_summary": "connections by user, host and state",
    "client_activity": "connections per account, connect errors vs max_connect_errors",
    "account_workload": "statement load, errors and full scans per account",
    "perf_schema_readiness": "disabled consumers and instruments, digest overflow, lost counters",
    "long_transactions": "old open transactions",
    "lock_waits": "blocking tree and idle-in-transaction roots",
    "session_detail": "one thread drill-down",
    "deadlock_analysis": "latest deadlock explained",
    "error_log": "recent server errors (MySQL 8.0.22+)",
    "slow_log": "slow statements from mysql.slow_log (log_output TABLE), grouped",
    "top_queries": "digests ranked by time, with p95/p99 on 8.0+",
    "query_review": "ranked digest-level findings",
    "digest_detail": "counters, latency percentiles, sample and findings for one digest",
    "explain_digest": "plan for one digest",
    "index_advice": "candidate indexes and histogram notes",
    "workload_sample": "digest deltas over a time window",
    "innodb_metrics": "buffer pool, redo, purge",
    "io_hotspots": "table and file I/O",
    "memory_usage": "allocated memory and worst-case estimate",
    "table_sizes": "largest tables",
    "index_sizes": "index size per table",
    "unused_indexes": "never-read indexes with a safer INVISIBLE/IGNORED step",
    "schema_review": "design, partition, fragmentation, statistics, stored-object definers",
    "table_detail": "one-table drill-down",
    "ddl_progress": "running ALTER/CREATE INDEX with ETA and queued sessions",
    "ddl_advice": "best ALGORITHM and LOCK for an ALTER, with rebuild, lag and lock risks",
    "innodb_status": "InnoDB engine status sections",
    "replication_status": "lag, GTIDs, errant transactions, binary log use",
    "backup_readiness": "point-in-time recovery, binlog retention, durability, backup source",
    "binlog_events": "bounded SHOW BINLOG EVENTS window, large transactions",
    "cluster_status": "Group Replication and Galera",
    "users": "accounts and risky grants",
    "access_check": "the monitoring account's own grants and session safety",
    "explain_finding": "what a finding code means, how to verify it and the text-only fix",
}

INSTRUCTION_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "Triage",
        (
            "list_targets",
            "health_check",
            "fleet_overview",
            "config_drift",
            "schema_diff",
            "server_info",
            "server_status",
            "variables",
            "config_review",
            "upgrade_check",
            "status_sample",
        ),
    ),
    (
        "Incidents",
        (
            "processlist",
            "connection_summary",
            "client_activity",
            "account_workload",
            "long_transactions",
            "lock_waits",
            "session_detail",
            "deadlock_analysis",
            "error_log",
        ),
    ),
    (
        "Workload",
        (
            "top_queries",
            "slow_log",
            "query_review",
            "digest_detail",
            "explain_digest",
            "index_advice",
            "workload_sample",
            "innodb_metrics",
            "io_hotspots",
            "memory_usage",
            "perf_schema_readiness",
        ),
    ),
    (
        "Storage",
        (
            "table_sizes",
            "index_sizes",
            "unused_indexes",
            "schema_review",
            "table_detail",
            "ddl_advice",
            "ddl_progress",
            "innodb_status",
        ),
    ),
    (
        "Replication/HA",
        ("replication_status", "backup_readiness", "binlog_events", "cluster_status"),
    ),
    ("Security", ("users", "access_check")),
    ("Reference", ("explain_finding",)),
)


def build_instructions(available: Sequence[str] | None = None) -> str:
    """Server instructions from TOOL_BLURBS for the tools that are registered (or given)."""
    have = set(tool_names() if available is None else available)
    head = "Read-only operations and monitoring for MySQL 5.7/8.0/8.4 and MariaDB."
    if "health_check" in have:
        head += (
            " Start with health_check; checks the account cannot run are listed in skipped_checks."
        )
    if "list_targets" in have:
        head += (
            " Every other tool takes an optional target (a name from list_targets); without it"
            " the default instance is used."
        )
    lines = [head]
    for label, names in INSTRUCTION_GROUPS:
        items = [f"{n} ({TOOL_BLURBS[n]})" for n in names if n in have]
        if items:
            lines.append(f"{label}: " + "; ".join(items) + ".")
    return chr(10).join(lines)


mcp.instructions = build_instructions()


def resolve_tool_list(spec: str, valid: Sequence[str], label: str) -> set[str]:
    """Comma list of tool names and group names to a set of tool names; unknown -> ValueError."""
    out: set[str] = set()
    unknown: list[str] = []
    for item in (x.strip() for x in spec.split(",")):
        if not item:
            continue
        if item in TOOL_GROUPS:
            out.update(n for n in TOOL_GROUPS[item] if n in valid)
        elif item in valid:
            out.add(item)
        else:
            unknown.append(item)
    if unknown:
        raise ValueError(
            f"{label}: unknown tool(s) {', '.join(unknown)}. Valid tools: "
            f"{', '.join(sorted(valid))}. Groups: {', '.join(sorted(TOOL_GROUPS))}"
        )
    return out


def apply_tool_filter(enabled: str | None, disabled: str | None) -> list[str]:
    """Remove tools not allowed by MCP_ENABLED_TOOLS / MCP_DISABLED_TOOLS; returns removed names.

    Raises ValueError for unknown names or when both are set. Prompts stay registered and
    mention the removed tools (see _note).
    """
    if enabled and disabled:
        raise ValueError("set only one of MCP_ENABLED_TOOLS and MCP_DISABLED_TOOLS, not both")
    valid = tool_names()
    if enabled:
        keep = resolve_tool_list(enabled, valid, "enabled tools")
        drop = [n for n in valid if n not in keep]
    elif disabled:
        drop = sorted(resolve_tool_list(disabled, valid, "disabled tools"))
    else:
        return []
    for name in drop:
        mcp.local_provider.remove_tool(name)
    _REMOVED.update(drop)
    mcp.instructions = build_instructions()
    return drop


def _doctor_target(name: str, settings: Settings, out: Any) -> bool:
    """Connect to one target and print the pre-flight report. True when it is usable."""
    from .compat import support_status

    where = _where(settings)
    print(f"[{name}] {settings.user}@{where}", file=out)
    try:
        with open_session(settings) as s:
            info = s.info
            status = support_status(info)
            access = tools.access_check(s)
    except pymysql.err.MySQLError as exc:
        print(f"[{name}] FAIL: {map_error(exc, settings)}", file=out)
        return False
    except (ConnectionError, TimeoutError, OSError) as exc:
        print(f"[{name}] FAIL: {map_error(exc, settings)}", file=out)
        return False
    print(
        f"[{name}] server: {info.flavor} {info.raw} "
        f"(support: {status['status']}, series {status['series']})",
        file=out,
    )
    print(f"[{name}] tls: {settings.tls_mode()}", file=out)
    missing = [
        str(m.get("grant", m)) if isinstance(m, dict) else str(m)
        for m in access.get("missing_grants") or []
    ]
    detail = ": " + "; ".join(missing[:8]) if missing else ""
    print(f"[{name}] privileges: {len(missing)} missing{detail}", file=out)
    ps = access.get("performance_schema") or {}
    ready = bool(ps.get("performance_schema"))
    print(
        f"[{name}] instrumentation: performance_schema {'ON' if ready else 'OFF or not visible'}",
        file=out,
    )
    for finding in access.get("findings") or []:
        if isinstance(finding, dict) and finding.get("severity") in ("critical", "warning"):
            print(
                f"[{name}] {finding['severity']}: {finding.get('title') or finding.get('id')}",
                file=out,
            )
    return True


def run_doctor(out: Any = None) -> int:
    """Pre-flight check (--doctor): read-only, never prints the password. Exit code 0 or 1."""
    out = out or sys.stdout
    try:
        settings = get_settings()
        response_budget_kb()
        findings_config.get()
    except (ConfigError, ValueError) as exc:
        print(f"mcp-mysql-ops: configuration error: {exc}", file=sys.stderr)
        return 1
    ok = True
    for name in settings.target_names():
        ok = _doctor_target(name, settings.for_target(name), out) and ok
    print(f"tools enabled: {len(tool_names())}", file=out)
    print("doctor: " + ("OK" if ok else "FAILED"), file=out)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="mcp-mysql-ops", description=__doc__)
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default=os.environ.get("MCP_TRANSPORT", "stdio"),
    )
    parser.add_argument("--host", default=os.environ.get("MCP_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("MCP_PORT", "8000")))
    parser.add_argument("--log-level", default=os.environ.get("MCP_LOG_LEVEL", "WARNING"))
    parser.add_argument(
        "--allow-unauthenticated",
        action="store_true",
        help="allow HTTP on a non-loopback address without MCP_AUTH_TOKEN (not recommended)",
    )
    parser.add_argument(
        "--enable-tools",
        default=os.environ.get("MCP_ENABLED_TOOLS", ""),
        help="comma list of tools (or groups: sensitive) to expose; all others are removed",
    )
    parser.add_argument(
        "--disable-tools",
        default=os.environ.get("MCP_DISABLED_TOOLS", ""),
        help="comma list of tools (or groups: sensitive) to remove",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="check configuration, connectivity and privileges, print a report and exit "
        "(0 ok, 1 failed); does not start the server",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper())

    if args.doctor:
        try:
            apply_tool_filter(args.enable_tools, args.disable_tools)
        except ValueError as exc:
            print(f"mcp-mysql-ops: {exc}", file=sys.stderr)
            raise SystemExit(2) from None
        raise SystemExit(run_doctor())

    try:
        get_settings()
        response_budget_kb()
        findings_config.get()
    except (ConfigError, ValueError) as exc:
        print(f"mcp-mysql-ops: configuration error: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    try:
        apply_tool_filter(args.enable_tools, args.disable_tools)
    except ValueError as exc:
        print(f"mcp-mysql-ops: {exc}", file=sys.stderr)
        raise SystemExit(2) from None

    if args.transport == "http":
        token = os.environ.get("MCP_AUTH_TOKEN", "")
        if token:
            mcp.auth = build_auth(token)
        elif not is_loopback(args.host):
            if not args.allow_unauthenticated:
                raise SystemExit(
                    f"refusing to serve HTTP on {args.host} without authentication: set "
                    "MCP_AUTH_TOKEN (environment variable) or pass --allow-unauthenticated"
                )
            log.warning(
                "HTTP transport has no authentication; %s is reachable from the network",
                args.host,
            )
        mcp.run(transport="http", host=args.host, port=args.port, show_banner=False)
    else:
        mcp.run(transport="stdio", show_banner=False)


__all__ = ["Session", "main", "mcp", "set_settings"]


if __name__ == "__main__":
    main()
