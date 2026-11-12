"""Query and workload tools: digests, slow queries, samples, DDL."""

from __future__ import annotations

from typing import Any, Literal

from .. import tools
from .core import (
    _tool,
    run,
)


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
