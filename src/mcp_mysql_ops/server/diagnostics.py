"""Server diagnostics tools: health, config, sessions, locks, InnoDB."""

from __future__ import annotations

from typing import Any, Literal

from .. import tools
from . import core
from .core import (
    _tool,
    run,
)

_UPGRADE_VERSIONS = ("8.0", "8.4", "9.0")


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
    query_review, schema_columns, schema_objects, account_workload, perf_schema_readiness,
    clients, slow_log, capacity, engine_review); the rest are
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
def upgrade_check(target_version: str | None = None, target: str | None = None) -> dict[str, Any]:
    """Read-only upgrade readiness for MySQL 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0.
    target_version is 8.0, 8.4 or 9.0 (default: the next version after the server's). Reports
    removed variables and sql_modes, mysql_native_password accounts, utf8mb3, deprecated column
    types, new reserved words and non-InnoDB partitions; checks it cannot run are in
    skipped_checks. target names the instance (see list_targets); a version number given there is
    still accepted as target_version for older clients."""
    settings = core.get_settings()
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
def connection_summary(limit: int = 50, target: str | None = None) -> dict[str, Any]:
    """Session counts grouped by user, client host, db and command, with max_connections use.
    limit: groups returned, largest first; truncated says whether more exist."""
    return run(tools.connection_summary, target=target, limit=limit)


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
def access_check(target: str | None = None) -> dict[str, Any]:
    """What the connected account can do: parsed SHOW GRANTS, privileges beyond monitoring
    (high severity), recommended grants it lacks mapped to the tools that degrade,
    performance_schema consumers and instruments readiness, and the session safety state
    (read-only transaction, statement timeout). Privileges of the account's default roles are
    expanded (MySQL 8.0+ via mysql.role_edges, MariaDB via CURRENT_ROLE())."""
    return run(tools.access_check, target=target)


@_tool
def memory_usage(limit: int = 20, target: str | None = None) -> dict[str, Any]:
    """Memory allocated now from performance_schema instrumentation: total, top event names with
    high-water marks, top threads and users; plus an 'estimate' block, a worst-case upper bound
    computed from global variables (buffer pool + per-connection buffers x max_connections +
    tmp_table_size). Sections the server or account cannot provide are reported unavailable."""
    return run(tools.memory_usage, target=target, limit=limit)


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
