"""FastMCP wiring: one tool per function in tools.py, stdio or HTTP transport."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os
import sys
from collections.abc import Callable
from typing import Any, Literal

import pymysql
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier

from . import __version__, tools
from .db import ConfigError, Session, Settings, open_session

log = logging.getLogger("mcp_mysql_ops")

READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True}

mcp = FastMCP(
    "mcp-mysql-ops",
    instructions=(
        "Read-only operations and monitoring tools for MySQL 5.7/8.0/8.4 and MariaDB. "
        "Start with health_check: one ranked report (critical/warning/info) across status, "
        "configuration, replication, transactions, locks and accounts; checks the account "
        "cannot run are listed in skipped_checks. Then drill down: server_info, server_status, "
        "config_review; processlist, lock_waits and long_transactions for incidents; "
        "top_queries, query_review (ranked digest-level findings) and explain_digest for slow "
        "workload; error_log for recent server errors (MySQL 8.0.22+); memory_usage for "
        "allocated memory and a worst-case estimate; "
        "innodb_metrics for buffer pool, redo and purge; "
        "io_hotspots for table and file I/O; table_sizes, index_sizes, "
        "unused_indexes and schema_review for storage and design; replication_status for replicas."
    ),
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


def run(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> dict[str, Any]:
    try:
        with open_session(get_settings()) as s:
            result: dict[str, Any] = fn(s, *args, **kwargs)
            return result
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else "?"
        msg = exc.args[-1] if exc.args else str(exc)
        raise ToolError(f"MySQL error {code}: {msg}") from exc
    except ValueError as exc:
        raise ToolError(str(exc)) from exc


def _tool(fn: Callable[..., Any]) -> Any:
    return mcp.tool(annotations=READ_ONLY)(fn)


@_tool
def health_check() -> dict[str, Any]:
    """Start here. One ranked findings report (overall ok/warning/critical) across status,
    configuration, replication, long transactions, lock waits and risky accounts.
    Checks that need privileges or views the account lacks are listed in skipped_checks."""
    return run(tools.health_check)


@_tool
def config_review() -> dict[str, Any]:
    """Rule-based review of global variables (durability, binlog retention, logging, security,
    memory, redo size), aware of MySQL vs MariaDB and the server version."""
    return run(tools.config_review)


@_tool
def server_info() -> dict[str, Any]:
    """Version, flavor (mysql/mariadb), uptime, role flags (read_only, gtid, binlog),
    user data size and which version-specific statements this server needs."""
    return run(tools.server_info)


@_tool
def server_status(pattern: str | None = None) -> dict[str, Any]:
    """Health summary from SHOW GLOBAL STATUS: connections, QPS, buffer pool hit ratio,
    temp tables on disk, row lock waits, plus a list of findings.
    pattern: optional LIKE filter to also return raw counters (e.g. 'Innodb_row_lock%')."""
    return run(tools.server_status, pattern=pattern)


@_tool
def processlist(
    include_sleeping: bool = False,
    min_time_seconds: int = 0,
    limit: int = 50,
    user: str | None = None,
    db: str | None = None,
    command: str | None = None,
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
    )


@_tool
def connection_summary() -> dict[str, Any]:
    """Session counts grouped by user, client host, db and command, with max_connections use."""
    return run(tools.connection_summary)


@_tool
def long_transactions(min_seconds: int = 60, limit: int = 50) -> dict[str, Any]:
    """Open InnoDB transactions older than min_seconds, with their session and InnoDB
    history list length (purge lag)."""
    return run(tools.long_transactions, min_seconds=min_seconds, limit=limit)


@_tool
def lock_waits(limit: int = 50) -> dict[str, Any]:
    """Who blocks whom: InnoDB row lock waits (performance_schema on MySQL 8,
    information_schema on 5.7/MariaDB) and pending metadata locks (e.g. ALTER waiting)."""
    return run(tools.lock_waits, limit=limit)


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
) -> dict[str, Any]:
    """Heaviest normalized statements from performance_schema
    events_statements_summary_by_digest. Latencies in seconds."""
    return run(tools.top_queries, order_by=order_by, limit=limit, schema=schema)


@_tool
def query_review(schema: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Ranked workload findings per statement digest from performance_schema: full scans,
    rows examined per row sent, on-disk temp tables, sort merge passes, error rate and a
    dominant statement. Each finding names a digest to pass to explain_digest."""
    return run(tools.query_review, schema=schema, limit=limit)


@_tool
def error_log(
    since_minutes: int = 60,
    min_priority: Literal["System", "Error", "Warning", "Note"] = "Warning",
    subsystem: str | None = None,
    limit: int = 50,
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
    )


@_tool
def memory_usage(limit: int = 20) -> dict[str, Any]:
    """Memory allocated now from performance_schema instrumentation: total, top event names with
    high-water marks, top threads and users; plus an 'estimate' block, a worst-case upper bound
    computed from global variables (buffer pool + per-connection buffers x max_connections +
    tmp_table_size). Sections the server or account cannot provide are reported unavailable."""
    return run(tools.memory_usage, limit=limit)


@_tool
def replication_status(include_raw: bool = False) -> dict[str, Any]:
    """Replica side (IO/SQL threads, lag, errors, GTID) and source side (binlog position,
    connected replicas). Column names normalized to Source/Replica on every version."""
    return run(tools.replication_status, include_raw=include_raw)


@_tool
def innodb_status(sections: list[str] | None = None) -> dict[str, Any]:
    """SHOW ENGINE INNODB STATUS split into sections (e.g. 'LATEST DETECTED DEADLOCK',
    'TRANSACTIONS', 'BUFFER POOL AND MEMORY'). Pass sections to return only those."""
    return run(tools.innodb_status, sections=sections)


@_tool
def innodb_metrics() -> dict[str, Any]:
    """Structured InnoDB metrics: buffer pool (size, pages, dirty %, hit ratio, wait_free), redo log
    and checkpoint age as % of redo capacity, history list length (purge), row lock waits/time,
    pending reads/writes/fsyncs and enabled INNODB_METRICS counters. Needs PROCESS for the
    redo/purge part; without it that part is reported unavailable."""
    return run(tools.innodb_metrics)


@_tool
def io_hotspots(schema: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Where the server spends I/O time, from performance_schema summaries: hottest tables by
    read/write latency and rows, busiest files by bytes and latency, top non-idle wait events.
    Times in ms. Reports which instruments or consumers are disabled instead of failing."""
    return run(tools.io_hotspots, schema=schema, limit=limit)


@_tool
def table_sizes(
    schema: str | None = None, limit: int = 20, fresh_stats: bool = False
) -> dict[str, Any]:
    """Largest user tables: data, index and free bytes, row estimate.
    fresh_stats=true bypasses MySQL 8 statistics cache."""
    return run(tools.table_sizes, schema=schema, limit=limit, fresh_stats=fresh_stats)


@_tool
def index_sizes(schema: str | None = None, limit: int = 30) -> dict[str, Any]:
    """Largest InnoDB indexes from mysql.innodb_index_stats."""
    return run(tools.index_sizes, schema=schema, limit=limit)


@_tool
def unused_indexes(schema: str | None = None, limit: int = 50) -> dict[str, Any]:
    """Non-unique secondary indexes with zero reads since server start (performance_schema).
    UNIQUE indexes enforce constraints and are never listed."""
    return run(tools.unused_indexes, schema=schema, limit=limit)


@_tool
def schema_review(schema: str | None = None, limit: int = 200) -> dict[str, Any]:
    """Design review from information_schema: tables without a primary key, non-InnoDB tables,
    duplicate/redundant indexes, non-utf8mb4 tables, AUTO_INCREMENT columns over 75% of
    their type."""
    return run(tools.schema_review, schema=schema, limit=limit)


@_tool
def explain_digest(digest: str) -> dict[str, Any]:
    """EXPLAIN FORMAT=JSON for a statement digest from top_queries, using the sample the server
    captured (never caller SQL, never EXPLAIN ANALYZE). Only complete single SELECTs are
    explained. Returns the plan, access types, full scans and filesort/temporary flags."""
    return run(tools.explain_digest, digest=digest)


@_tool
def variables(pattern: str | None = None) -> dict[str, Any]:
    """Global variables. No pattern: curated list of tuning/safety settings.
    pattern: LIKE filter, e.g. 'innodb_%'."""
    return run(tools.variables, pattern=pattern)


@_tool
def users() -> dict[str, Any]:
    """Accounts from mysql.user with auth plugin, lock/expiry state and risk flags
    (anonymous, empty password, any host, SUPER). Password hashes are never returned."""
    return run(tools.users)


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
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    logging.basicConfig(level=args.log_level.upper())

    try:
        get_settings()
    except ConfigError as exc:
        print(f"mcp-mysql-ops: configuration error: {exc}", file=sys.stderr)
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
