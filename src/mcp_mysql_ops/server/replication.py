"""Replication, HA, backup and binlog tools."""

from __future__ import annotations

from typing import Any

from .. import tools
from .core import (
    _tool,
    run,
)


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
def replication_status(include_raw: bool = False, target: str | None = None) -> dict[str, Any]:
    """Replica side (IO/SQL threads, lag, errors, GTID) and source side (binlog position,
    connected replicas). Column names normalized to Source/Replica on every version."""
    return run(tools.replication_status, target=target, include_raw=include_raw)
