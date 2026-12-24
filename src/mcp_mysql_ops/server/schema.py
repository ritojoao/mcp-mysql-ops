"""Schema and object tools: sizes, indexes, table detail, variables, accounts."""

from __future__ import annotations

from typing import Any

from .. import tools
from .core import (
    _tool,
    run,
)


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
def variables(
    pattern: str | None = None, limit: int = 200, target: str | None = None
) -> dict[str, Any]:
    """Global variables. No pattern: curated list of tuning/safety settings.
    pattern: LIKE filter, e.g. 'innodb_%'. limit: matches returned; when more match, truncated is
    true and total has the count."""
    return run(tools.variables, target=target, pattern=pattern, limit=limit)


@_tool
def users(target: str | None = None) -> dict[str, Any]:
    """Accounts from mysql.user with auth plugin, lock/expiry state and risk flags
    (anonymous, empty password, any host, SUPER). Password hashes are never returned."""
    return run(tools.users, target=target)
