"""Pure rule engines: configuration review, schema review helpers and the health report.

Nothing here does I/O. tools.py gathers the inputs (variables, status, catalog rows)
and these functions turn them into findings, so every rule can be unit tested with
plain dict fixtures.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from datetime import datetime
from typing import Any

from .compat import ServerInfo

Finding = dict[str, str]

SEVERITIES = ("critical", "warning", "info")
_RANK = {sev: i for i, sev in enumerate(SEVERITIES)}

GIB = 1024**3
MIB = 1024**2


def make_finding(
    id: str, severity: str, area: str, title: str, detail: str, recommendation: str
) -> Finding:
    if severity not in _RANK:
        raise ValueError(f"unknown severity {severity!r}")
    return {
        "id": id,
        "severity": severity,
        "area": area,
        "title": title,
        "detail": detail,
        "recommendation": recommendation,
    }


def counts_by_severity(findings: Iterable[Finding]) -> dict[str, int]:
    counts = {sev: 0 for sev in SEVERITIES}
    for f in findings:
        counts[f["severity"]] += 1
    return counts


def sort_findings(findings: Iterable[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: _RANK[f["severity"]])  # stable within severity


def _to_float(value: Any) -> float | None:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _is_on(value: Any) -> bool:
    return str(value).strip().upper() in ("ON", "1", "YES", "TRUE")


def _mib(n: float) -> str:
    return f"{n / GIB:.1f} GiB" if n >= GIB else f"{n / MIB:.0f} MiB"


# ---------------------------------------------------------------------------
# Status findings (turns SHOW GLOBAL STATUS counters into structured findings)


def status_findings(status: dict[str, Any], variables: dict[str, Any]) -> list[Finding]:
    """Structured version of the findings list in tools.summarize_status."""

    def g(key: str) -> float:
        return _to_float(status.get(key)) or 0.0

    max_conn = _to_float(variables.get("max_connections")) or 0.0
    reads, read_requests = g("Innodb_buffer_pool_reads"), g("Innodb_buffer_pool_read_requests")
    hit_ratio = (1 - reads / read_requests) * 100 if read_requests else None
    tmp_tables = g("Created_tmp_tables")
    tmp_disk_pct = g("Created_tmp_disk_tables") / tmp_tables * 100 if tmp_tables else 0.0
    pages_total = g("Innodb_buffer_pool_pages_total")
    dirty_pct = g("Innodb_buffer_pool_pages_dirty") / pages_total * 100 if pages_total else 0.0
    conn_pct = g("Max_used_connections") / max_conn * 100 if max_conn else None
    aborted_pct = g("Aborted_connects") / g("Connections") * 100 if g("Connections") else 0.0

    out: list[Finding] = []
    if conn_pct is not None and conn_pct >= 85:
        out.append(
            make_finding(
                "status_connections_peak",
                "critical" if conn_pct >= 95 else "warning",
                "connections",
                "Connection peak close to max_connections",
                f"Peak connections reached {conn_pct:.0f}% of max_connections.",
                "Find leaking or oversized pools "
                "(connection_summary) before raising max_connections.",
            )
        )
    if hit_ratio is not None and read_requests > 10_000 and hit_ratio < 99:
        out.append(
            make_finding(
                "status_buffer_pool_hit_ratio",
                "warning" if hit_ratio < 95 else "info",
                "innodb",
                "Low InnoDB buffer pool hit ratio",
                f"InnoDB buffer pool hit ratio is {hit_ratio:.2f}% (< 99%).",
                "Compare innodb_buffer_pool_size with the working set; "
                "the counter also includes warm-up.",
            )
        )
    if tmp_tables > 100 and tmp_disk_pct > 25:
        out.append(
            make_finding(
                "status_tmp_disk_tables",
                "warning",
                "queries",
                "Many implicit temp tables spill to disk",
                f"{tmp_disk_pct:.0f}% of implicit temp tables went to disk.",
                "Run query_review to find the statements responsible (or top_queries ordered "
                "by tmp_disk_tables); review tmp_table_size/max_heap_table_size.",
            )
        )
    if aborted_pct > 5 and g("Connections") > 100:
        out.append(
            make_finding(
                "status_aborted_connects",
                "warning",
                "connections",
                "High share of aborted connection attempts",
                f"{aborted_pct:.1f}% of connection attempts were aborted.",
                "Look for bad credentials, network problems or health "
                "checks that open and drop sockets.",
            )
        )
    if g("Select_full_join") > 0:
        out.append(
            make_finding(
                "status_select_full_join",
                "info",
                "queries",
                "Joins without a usable index",
                f"Select_full_join = {int(g('Select_full_join'))} (joins without usable index).",
                "Run query_review to find the statements responsible (or top_queries ordered "
                "by no_index_used).",
            )
        )
    if dirty_pct > 75:
        out.append(
            make_finding(
                "status_dirty_pages",
                "warning",
                "innodb",
                "Buffer pool mostly dirty pages",
                f"{dirty_pct:.0f}% of buffer pool pages are dirty.",
                "Check redo log size and innodb_io_capacity; flushing may be falling behind.",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Configuration review

CONFIG_VARIABLES = (
    "log_bin",
    "sync_binlog",
    "innodb_flush_log_at_trx_commit",
    "binlog_expire_logs_seconds",
    "expire_logs_days",
    "slow_query_log",
    "long_query_time",
    "performance_schema",
    "innodb_print_all_deadlocks",
    "require_secure_transport",
    "sql_mode",
    "innodb_buffer_pool_size",
    "max_connections",
    "wait_timeout",
    "innodb_redo_log_capacity",
    "innodb_log_file_size",
    "innodb_log_files_in_group",
    "sort_buffer_size",
    "join_buffer_size",
    "read_buffer_size",
    "read_rnd_buffer_size",
    "thread_stack",
    "binlog_cache_size",
    "read_only",
    "super_read_only",
    "relay_log_recovery",
    "binlog_format",
    "binlog_row_image",
    "gtid_mode",
    "log_replica_updates",
    "log_slave_updates",
    "replica_parallel_workers",
    "slave_parallel_workers",
    "replica_preserve_commit_order",
    "slave_preserve_commit_order",
)

_SKIP = object()  # rule cannot be evaluated on this server (variable does not exist)


class _Ctx:
    def __init__(
        self,
        variables: dict[str, Any],
        info: ServerInfo,
        user_data_bytes: int | None,
        role: dict[str, Any] | None = None,
        status: dict[str, Any] | None = None,
    ) -> None:
        self.v = variables
        self.info = info
        self.data = user_data_bytes
        self.role = role  # {"replica": bool|None, "source": bool|None}; None = not detected
        self.status = status or {}

    def has(self, *names: str) -> bool:
        return all(self.v.get(n) not in (None, "") for n in names)

    def on(self, name: str) -> bool:
        return _is_on(self.v.get(name))

    def num(self, name: str) -> float | None:
        return _to_float(self.v.get(name))


Rule = Callable[[_Ctx], Any]


def _sync_binlog(c: _Ctx) -> Any:
    if not c.has("log_bin", "sync_binlog"):
        return _SKIP
    value = c.num("sync_binlog")
    if not c.on("log_bin") or value == 1:
        return None
    return make_finding(
        "sync_binlog_not_durable",
        "warning",
        "durability",
        "sync_binlog is not 1",
        f"sync_binlog = {c.v['sync_binlog']} with the binary log enabled: committed "
        "transactions can be missing from the binlog after an OS crash or power loss.",
        "Set sync_binlog = 1 on sources and on replicas that feed others or take backups.",
    )


def _flush_log(c: _Ctx) -> Any:
    if not c.has("innodb_flush_log_at_trx_commit"):
        return _SKIP
    if c.num("innodb_flush_log_at_trx_commit") == 1:
        return None
    return make_finding(
        "innodb_flush_log_not_durable",
        "warning",
        "durability",
        "innodb_flush_log_at_trx_commit is not 1",
        f"innodb_flush_log_at_trx_commit = {c.v['innodb_flush_log_at_trx_commit']}: up to about "
        "one second of committed transactions can be lost on a crash.",
        "Use 1 unless the data is rebuildable and the loss window is accepted.",
    )


def _log_bin_off(c: _Ctx) -> Any:
    if not c.has("log_bin"):
        return _SKIP
    if c.on("log_bin"):
        return None
    return make_finding(
        "binlog_disabled",
        "warning",
        "durability",
        "Binary log is disabled",
        "log_bin is OFF: no point-in-time recovery and no replication source.",
        "Enable log_bin (MySQL 8 enables it by default) if backups or replicas are needed.",
    )


def _binlog_retention(c: _Ctx) -> Any:
    if not c.has("log_bin") or not (
        c.has("binlog_expire_logs_seconds") or c.has("expire_logs_days")
    ):
        return _SKIP
    if not c.on("log_bin"):
        return None
    seconds = c.num("binlog_expire_logs_seconds") or 0.0
    days = c.num("expire_logs_days") or 0.0
    effective = seconds if seconds > 0 else days * 86400
    if effective == 0:
        return make_finding(
            "binlog_never_purged",
            "warning",
            "storage",
            "Binary logs are never purged automatically",
            "Both binlog_expire_logs_seconds and expire_logs_days are 0, so binlog files grow "
            "until the disk is full.",
            "Set binlog_expire_logs_seconds to at least the backup interval plus the replica "
            "lag budget (for example 604800).",
        )
    if effective < 86400:
        return make_finding(
            "binlog_retention_short",
            "warning",
            "storage",
            "Binary log retention is under one day",
            f"Binlogs are purged after {effective:.0f}s; a replica that is down for a few "
            "hours or a delayed backup restore cannot catch up.",
            "Keep at least a few days of binlogs.",
        )
    return None


def _slow_log(c: _Ctx) -> Any:
    if not c.has("slow_query_log"):
        return _SKIP
    if c.on("slow_query_log"):
        return None
    return make_finding(
        "slow_query_log_off",
        "warning",
        "observability",
        "Slow query log is OFF",
        "slow_query_log = OFF, so slow statements leave no trace once they finish.",
        "Enable slow_query_log with a sensible long_query_time.",
    )


def _long_query_time(c: _Ctx) -> Any:
    if not c.has("long_query_time"):
        return _SKIP
    value = c.num("long_query_time")
    if value is None or value <= 10:
        return None
    return make_finding(
        "long_query_time_high",
        "warning",
        "observability",
        "long_query_time is above 10 seconds",
        f"long_query_time = {c.v['long_query_time']}: only very slow statements are logged.",
        "Lower it (1s is common) to see regressions earlier.",
    )


def _perf_schema(c: _Ctx) -> Any:
    if not c.has("performance_schema"):
        return _SKIP
    if c.on("performance_schema"):
        return None
    return make_finding(
        "perf_schema_off",
        "info" if c.info.is_mariadb else "warning",
        "observability",
        "performance_schema is OFF",
        "top_queries, unused_indexes, explain_digest and metadata lock detection need "
        "performance_schema." + (" MariaDB ships with it disabled." if c.info.is_mariadb else ""),
        "Set performance_schema = ON in the server config and restart.",
    )


def _print_deadlocks(c: _Ctx) -> Any:
    if not c.has("innodb_print_all_deadlocks"):
        return _SKIP
    if c.on("innodb_print_all_deadlocks"):
        return None
    return make_finding(
        "deadlocks_not_logged",
        "info",
        "observability",
        "Only the latest deadlock is kept",
        "innodb_print_all_deadlocks is OFF: older deadlocks are not written to the error log.",
        "Turn it ON to keep every deadlock in the error log.",
    )


def _secure_transport(c: _Ctx) -> Any:
    # MariaDB has no require_secure_transport.
    if c.info.is_mariadb or not c.info.at_least(5, 7, 8) or not c.has("require_secure_transport"):
        return _SKIP
    if c.on("require_secure_transport"):
        return None
    return make_finding(
        "insecure_transport_allowed",
        "warning",
        "security",
        "Unencrypted client connections are allowed",
        "require_secure_transport is OFF.",
        "Set require_secure_transport = ON once clients use TLS.",
    )


def _sql_mode(c: _Ctx) -> Any:
    if not c.has("sql_mode"):
        return _SKIP
    modes = {m.strip().upper() for m in str(c.v["sql_mode"]).split(",")}
    if modes & {"STRICT_TRANS_TABLES", "STRICT_ALL_TABLES"}:
        return None
    return make_finding(
        "sql_mode_not_strict",
        "warning",
        "correctness",
        "sql_mode is not strict",
        f"sql_mode = '{c.v['sql_mode']}' lacks STRICT_TRANS_TABLES: invalid or oversized values "
        "are silently truncated instead of rejected.",
        "Add STRICT_TRANS_TABLES (default on MySQL 5.7+ and MariaDB 10.2.4+).",
    )


def _buffer_pool_small(c: _Ctx) -> Any:
    if not c.has("innodb_buffer_pool_size") or c.data is None:
        return _SKIP
    bp = c.num("innodb_buffer_pool_size") or 0.0
    if bp >= c.data or bp >= GIB:
        return None
    return make_finding(
        "buffer_pool_small",
        "warning",
        "memory",
        "Buffer pool smaller than the data and under 1 GiB",
        f"innodb_buffer_pool_size is {_mib(bp)} while user data and indexes take {_mib(c.data)}.",
        "Size the buffer pool to the working set, often 50-70% of RAM on a dedicated host.",
    )


def _max_connections(c: _Ctx) -> Any:
    if not c.has("max_connections"):
        return _SKIP
    value = c.num("max_connections")
    if value is None or value <= 2000:
        return None
    return make_finding(
        "max_connections_high",
        "warning",
        "connections",
        "max_connections is very high",
        f"max_connections = {c.v['max_connections']}: thousands of concurrent threads thrash "
        "memory and the scheduler.",
        "Use pooling (ProxySQL, application pools) and keep max_connections in the hundreds.",
    )


def _wait_timeout(c: _Ctx) -> Any:
    if not c.has("wait_timeout"):
        return _SKIP
    value = c.num("wait_timeout")
    if value is None or value < 28800:
        return None
    return make_finding(
        "wait_timeout_high",
        "info",
        "connections",
        "wait_timeout allows idle connections for 8 hours or more",
        f"wait_timeout = {c.v['wait_timeout']}: leaked idle connections hold their slot "
        "for a long time.",
        "Lower it (for example 600) when clients use pools with validation.",
    )


def _redo_capacity(c: _Ctx) -> Any:
    if not c.has("innodb_buffer_pool_size"):
        return _SKIP
    if not c.info.is_mariadb and c.info.at_least(8, 0, 30):
        if not c.has("innodb_redo_log_capacity"):
            return _SKIP
        redo = c.num("innodb_redo_log_capacity")
        source = "innodb_redo_log_capacity"
    else:
        if not c.has("innodb_log_file_size"):
            return _SKIP
        files = c.num("innodb_log_files_in_group") or 1.0
        size = c.num("innodb_log_file_size")
        redo = None if size is None else size * files
        source = "innodb_log_file_size * innodb_log_files_in_group"
    bp = c.num("innodb_buffer_pool_size")
    if redo is None or bp is None:
        return _SKIP
    recommended = min(bp / 4, 4 * GIB)
    if redo >= recommended / 2:
        return None
    return make_finding(
        "redo_log_small",
        "warning",
        "innodb",
        "Redo log is small relative to the buffer pool",
        f"Redo capacity ({source}) is {_mib(redo)} for a {_mib(bp)} buffer pool (about "
        f"{_mib(recommended)} is typical): checkpoints get forced and write bursts stall.",
        "Raise innodb_redo_log_capacity (8.0.30+, dynamic) or innodb_log_file_size.",
    )


def _per_connection_memory(c: _Ctx) -> Any:
    if not c.has("innodb_buffer_pool_size", "max_connections"):
        return _SKIP
    if not any(c.has(n) for n in PER_CONNECTION_BUFFERS):
        return _SKIP
    est = memory_estimate(c.v)
    bp = c.num("innodb_buffer_pool_size") or 0.0
    if est is None or bp <= 0 or est["per_connection_total_bytes"] <= 2 * bp:
        return None
    return make_finding(
        "per_connection_memory_high",
        "info",
        "memory",
        "Per-connection buffers could add up to more than twice the buffer pool",
        f"max_connections ({est['max_connections']}) x per-connection buffers "
        f"({_mib(est['per_connection_bytes'])}) = {_mib(est['per_connection_total_bytes'])} "
        f"worst case, against a {_mib(bp)} buffer pool. This is an upper bound (buffers are "
        "allocated on demand), not a prediction, and it says nothing about installed RAM.",
        "Run memory_usage to see actual allocation; keep sort/join/read buffers small "
        "globally and raise them per session for the few queries that need it.",
    )


CONFIG_RULES: tuple[tuple[str, Rule], ...] = (
    ("sync_binlog_not_durable", _sync_binlog),
    ("innodb_flush_log_not_durable", _flush_log),
    ("binlog_disabled", _log_bin_off),
    ("binlog_retention", _binlog_retention),
    ("slow_query_log_off", _slow_log),
    ("long_query_time_high", _long_query_time),
    ("perf_schema_off", _perf_schema),
    ("deadlocks_not_logged", _print_deadlocks),
    ("insecure_transport_allowed", _secure_transport),
    ("sql_mode_not_strict", _sql_mode),
    ("buffer_pool_small", _buffer_pool_small),
    ("max_connections_high", _max_connections),
    ("wait_timeout_high", _wait_timeout),
    ("redo_log_small", _redo_capacity),
    ("per_connection_memory_high", _per_connection_memory),
)


# ---------------------------------------------------------------------------
# Replication and HA topology rules. Pure functions over (variables, role, ServerInfo): they run
# only when the caller knows the role ({"replica": bool|None, "source": bool|None}).

WRITE_HEAVY_PER_S = 100.0  # Com_insert+update+delete+replace per second of uptime
_WRITE_COUNTERS = ("Com_insert", "Com_update", "Com_delete", "Com_replace")


def role_from_replication(rep: Any, variables: dict[str, Any]) -> dict[str, Any]:
    """Derive the role from a replication_status result. ``None`` means "could not be read"."""
    role: dict[str, Any] = {"replica": None, "source": None}
    if not isinstance(rep, dict):
        return role
    replica = rep.get("replica")
    if isinstance(replica, dict) and "is_replica" in replica:
        role["replica"] = bool(replica["is_replica"])
    log_bin = variables.get("log_bin")
    if log_bin is not None and not _is_on(log_bin):
        role["source"] = False
    else:
        hosts = rep.get("connected_replicas")
        if isinstance(hosts, dict) and "replicas" in hosts and log_bin is not None:
            role["source"] = bool(hosts["replicas"])
    return role


def _first_var(c: _Ctx, *names: str) -> tuple[str, Any] | None:
    for n in names:
        if c.has(n):
            return n, c.v[n]
    return None


def _role_is(c: _Ctx, which: str) -> bool | None:
    """True/False when the role is known, None when it was not detected."""
    return None if c.role is None else c.role.get(which)


def _replica_read_only(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    if known is None or not c.has("read_only"):
        return _SKIP
    if not known:
        return None
    mariadb = c.info.flavor == "mariadb"
    if not c.on("read_only"):
        off = "read_only"
    elif not mariadb and c.has("super_read_only") and not c.on("super_read_only"):
        off = "super_read_only"
    else:
        return None
    detail = (
        f"This server is a replica and {off} is OFF: an application or an administrator "
        "can write to it and make it diverge from the source, which breaks replication or "
        "silently corrupts failover."
    )
    if off == "read_only" and not mariadb:
        detail += " Both read_only and super_read_only should be ON on a MySQL replica."
    return make_finding(
        "replica_not_read_only",
        "warning",
        "replication",
        f"Replica has {off} OFF",
        detail,
        "Set read_only = ON"
        + ("" if mariadb else " and super_read_only = ON")
        + " on replicas (SET PERSIST or the config file); promote by turning them OFF.",
    )


def _replica_relay_log_recovery(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    if known is None or not c.has("relay_log_recovery"):
        return _SKIP
    if not known or c.on("relay_log_recovery"):
        return None
    return make_finding(
        "replica_relay_log_recovery_off",
        "warning",
        "replication",
        "Replica is not crash-safe (relay_log_recovery is OFF)",
        "After a crash the replica reuses relay logs that may be incomplete or corrupt, which can "
        "duplicate or skip transactions unless GTID auto-positioning is in use.",
        "Set relay_log_recovery = ON (needs a restart on most versions) on every replica.",
    )


def _binlog_format_row(c: _Ctx) -> Any:
    replica, source = _role_is(c, "replica"), _role_is(c, "source")
    if (replica is None and source is None) or not c.has("log_bin", "binlog_format"):
        return _SKIP
    if not (replica or source) or not c.on("log_bin"):
        return None
    fmt = str(c.v["binlog_format"]).upper()
    if fmt == "ROW":
        return None
    return make_finding(
        "binlog_format_not_row",
        "warning",
        "replication",
        f"binlog_format is {fmt} on a replicating server",
        f"binlog_format = {fmt}: non-deterministic statements (UUID(), LIMIT without ORDER BY, "
        "triggers, user variables) can make replicas diverge, and statement-based events need "
        "stronger locking on the source.",
        "Use binlog_format = ROW (the MySQL 8 default; MariaDB defaults to MIXED).",
    )


def _gtid_mode(c: _Ctx) -> Any:
    replica, source = _role_is(c, "replica"), _role_is(c, "source")
    if (replica is None and source is None) or c.info.flavor == "mariadb":
        return _SKIP  # MariaDB GTIDs are always available (see gtid_strict_mode)
    if not c.has("gtid_mode"):
        return _SKIP
    if not (replica or source) or str(c.v["gtid_mode"]).upper() == "ON":
        return None
    return make_finding(
        "gtid_mode_not_on",
        "info",
        "replication",
        f"gtid_mode is {c.v['gtid_mode']} while replicating",
        "Without GTIDs, failover and re-pointing a replica depend on file/position coordinates, "
        "which are easy to get wrong and are not portable between servers.",
        "Plan a move to gtid_mode = ON with enforce_gtid_consistency = ON (online procedure, "
        "one step at a time).",
    )


def _log_replica_updates(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    var = _first_var(c, "log_replica_updates", "log_slave_updates")
    if known is None or var is None or not c.has("log_bin"):
        return _SKIP
    if not known or not c.on("log_bin") or _is_on(var[1]):
        return None
    return make_finding(
        "replica_log_updates_off",
        "info",
        "replication",
        f"Replica does not log replicated changes ({var[0]} is OFF)",
        "Replicated transactions are not written to this replica's own binary log, so it cannot "
        "feed chained replicas, be promoted without a rebuild of its replicas, or be backed up "
        "for point-in-time recovery of replicated data.",
        f"Set {var[0]} = ON if this replica has replicas or may be promoted.",
    )


def _replica_preserve_commit_order(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    workers = _first_var(c, "replica_parallel_workers", "slave_parallel_workers")
    order = _first_var(c, "replica_preserve_commit_order", "slave_preserve_commit_order")
    if known is None or c.info.flavor == "mariadb" or workers is None or order is None:
        return _SKIP
    if not known or (_to_float(workers[1]) or 0) <= 1 or _is_on(order[1]):
        return None
    return make_finding(
        "replica_parallel_without_commit_order",
        "warning",
        "replication",
        f"{workers[0]} > 1 with {order[0]} OFF",
        f"{workers[0]} = {workers[1]} but transactions may commit out of order on the replica: "
        "readers can see states the source never had, and a crash can leave gaps "
        "(especially without GTID auto-positioning).",
        f"Set {order[0]} = ON (requires log_bin and log_replica_updates / log_slave_updates ON), "
        "or accept the gap risk knowingly.",
    )


def _binlog_row_image(c: _Ctx) -> Any:
    known = _role_is(c, "source")
    if known is None or not c.has("binlog_row_image", "log_bin"):
        return _SKIP
    counters = [c.status.get(k) for k in _WRITE_COUNTERS]
    uptime = _to_float(c.status.get("Uptime"))
    if not uptime or all(v is None for v in counters):
        return _SKIP
    if not known or not c.on("log_bin") or str(c.v["binlog_row_image"]).upper() != "FULL":
        return None
    per_s = sum(_to_float(v) or 0.0 for v in counters) / uptime
    if per_s < WRITE_HEAVY_PER_S:
        return None
    return make_finding(
        "binlog_row_image_full",
        "info",
        "replication",
        "binlog_row_image is FULL on a write-heavy source",
        f"About {per_s:.0f} write statements per second with full before/after row images: "
        "binary log volume and replica I/O are larger than needed.",
        "Consider binlog_row_image = MINIMAL (or NOBLOB) if every replicated table has a primary "
        "key and no tool reads full images from the binlog.",
    )


REPLICATION_RULES: tuple[tuple[str, Rule], ...] = (
    ("replica_not_read_only", _replica_read_only),
    ("replica_relay_log_recovery_off", _replica_relay_log_recovery),
    ("binlog_format_not_row", _binlog_format_row),
    ("gtid_mode_not_on", _gtid_mode),
    ("replica_log_updates_off", _log_replica_updates),
    ("replica_parallel_without_commit_order", _replica_preserve_commit_order),
    ("binlog_row_image_full", _binlog_row_image),
)


def run_config_rules(
    variables: dict[str, Any],
    status: dict[str, Any],
    info: ServerInfo,
    user_data_bytes: int | None = None,
    role: dict[str, Any] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return (findings, ids of the rules that could be evaluated on this server).

    ``role`` ({"replica": bool|None, "source": bool|None}) enables the replication rules; without
    it they are skipped. ``status`` only feeds the write-rate check of binlog_row_image.
    """
    ctx = _Ctx(variables, info, user_data_bytes, role, status)
    findings: list[Finding] = []
    checked: list[str] = []
    for rule_id, rule in (*CONFIG_RULES, *REPLICATION_RULES):
        result = rule(ctx)
        if result is _SKIP:
            continue
        checked.append(rule_id)
        if result:
            findings.append(result)
    return findings, checked


def review_config(
    variables: dict[str, Any],
    status: dict[str, Any],
    info: ServerInfo,
    user_data_bytes: int | None = None,
    role: dict[str, Any] | None = None,
) -> list[Finding]:
    return run_config_rules(variables, status, info, user_data_bytes, role)[0]


# ---------------------------------------------------------------------------
# Schema review

INT_MAX = {
    "tinyint": (127, 255),
    "smallint": (32767, 65535),
    "mediumint": (8388607, 16777215),
    "int": (2147483647, 4294967295),
    "integer": (2147483647, 4294967295),
    "bigint": (9223372036854775807, 18446744073709551615),
}
AUTO_INCREMENT_THRESHOLD_PCT = 75.0

_COLTYPE_RE = re.compile(r"^\s*([a-z]+)", re.I)


def auto_increment_max(column_type: str) -> int | None:
    """Largest value an integer COLUMN_TYPE can hold (``int(10) unsigned`` -> 4294967295)."""
    m = _COLTYPE_RE.match(column_type or "")
    if not m or m.group(1).lower() not in INT_MAX:
        return None
    signed, unsigned = INT_MAX[m.group(1).lower()]
    return unsigned if "unsigned" in column_type.lower() else signed


def auto_increment_usage_pct(column_type: str, next_value: Any) -> float | None:
    top = auto_increment_max(column_type)
    value = _to_float(next_value)
    if top is None or value is None:
        return None
    return value / top * 100


def auto_increment_risks(
    rows: Iterable[dict[str, Any]], threshold_pct: float = AUTO_INCREMENT_THRESHOLD_PCT
) -> list[dict[str, Any]]:
    """rows: TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, AUTO_INCREMENT."""
    out = []
    for r in rows:
        pct = auto_increment_usage_pct(r.get("COLUMN_TYPE", ""), r.get("AUTO_INCREMENT"))
        if pct is None or pct <= threshold_pct:
            continue
        out.append(
            {
                "table_schema": r["TABLE_SCHEMA"],
                "table_name": r["TABLE_NAME"],
                "column": r["COLUMN_NAME"],
                "column_type": r["COLUMN_TYPE"],
                "next_value": int(_to_float(r["AUTO_INCREMENT"]) or 0),
                "max_value": auto_increment_max(r["COLUMN_TYPE"]),
                "used_pct": round(pct, 1),
            }
        )
    return sorted(out, key=lambda x: -x["used_pct"])


def _index_groups(
    rows: Iterable[dict[str, Any]],
) -> dict[tuple[str, str], dict[str, dict[str, Any]]]:
    """information_schema.STATISTICS rows -> {(schema, table): {index: {...}}}."""
    tables: dict[tuple[str, str], dict[str, dict[str, Any]]] = defaultdict(dict)
    for r in sorted(rows, key=lambda r: int(r.get("SEQ_IN_INDEX") or 0)):
        idx = tables[(r["TABLE_SCHEMA"], r["TABLE_NAME"])].setdefault(
            r["INDEX_NAME"],
            {
                "unique": int(r.get("NON_UNIQUE", 1)) == 0,
                "type": str(r.get("INDEX_TYPE") or "BTREE").upper(),
                "cols": [],
                "nullable": [],
            },
        )
        sub = r.get("SUB_PART")
        col = r.get("COLUMN_NAME") or f"(expression {r['INDEX_NAME']}#{r.get('SEQ_IN_INDEX')})"
        idx["cols"].append((col, int(sub) if sub not in (None, "") else None))
        idx["nullable"].append(str(r.get("NULLABLE") or "").upper() == "YES")
    return tables


def _col_label(col: tuple[str, int | None]) -> str:
    return col[0] if col[1] is None else f"{col[0]}({col[1]})"


def _is_left_prefix(a: list[tuple[str, int | None]], b: list[tuple[str, int | None]]) -> bool:
    """True when index columns ``a`` can be served by index ``b`` (prefix lengths considered)."""
    if len(a) > len(b):
        return False
    last = len(a) - 1
    for i, (ca, sa) in enumerate(a):
        cb, sb = b[i]
        if ca != cb:
            return False
        if i < last:
            if sa != sb:  # a middle column must match exactly
                return False
        elif sa is None:
            if sb is not None:  # full column is not covered by a prefix
                return False
        elif sb is not None and sb < sa:  # shorter prefix cannot serve a longer one
            return False
    return True


def _bq(name: Any) -> str:
    """Backtick-quote an identifier (doubling embedded backticks). Advice text only."""
    return "`" + str(name).replace("`", "``") + "`"


def index_removal_advice(info: ServerInfo | None) -> tuple[str | None, str | None]:
    """(verb, note) for removing an index safely, by server version. Pure.

    verb is ``INVISIBLE`` (MySQL 8.0+), ``IGNORED`` (MariaDB 10.6+) or None (drop-only: MySQL 5.7,
    MariaDB before 10.6, unknown). note explains the drop-only case.
    """
    if info is None:
        return None, None
    if info.is_mariadb:
        if info.at_least(10, 6, 0):
            return "IGNORED", None
        return None, (
            f"MariaDB {info.version_str} has no IGNORED indexes (added in 10.6): removal is "
            "drop-only, so keep the index definition from SHOW CREATE TABLE to recreate it."
        )
    if info.at_least(8, 0, 0):
        return "INVISIBLE", None
    return None, (
        f"MySQL {info.version_str} has no invisible indexes (added in 8.0): removal is "
        "drop-only, so keep the index definition from SHOW CREATE TABLE to recreate it."
    )


def safer_step(info: ServerInfo | None, schema: Any, table: Any, index: Any) -> str | None:
    """Advice text for hiding an index before dropping it (never executed). Pure."""
    verb, _ = index_removal_advice(info)
    if verb is None:
        return None
    return (
        f"ALTER TABLE {_bq(schema)}.{_bq(table)} ALTER INDEX {_bq(index)} {verb}; "
        "watch for a week; then DROP"
    )


def with_safer_step(info: ServerInfo | None, item: dict[str, Any]) -> dict[str, Any]:
    """Add ``safer_step`` to an index finding that carries table_schema/table_name/index_name."""
    step = safer_step(
        info, item.get("table_schema"), item.get("table_name"), item.get("index_name")
    )
    if step:
        item["safer_step"] = step
    return item


def find_redundant_indexes(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Duplicate and left-prefix-redundant secondary indexes.

    rows come from information_schema.STATISTICS (TABLE_SCHEMA, TABLE_NAME, INDEX_NAME,
    NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, SUB_PART, INDEX_TYPE). PRIMARY, FULLTEXT and
    SPATIAL indexes are ignored. A UNIQUE index enforces a constraint, so it is only reported
    when another index has exactly the same columns (and then only one of the pair).
    """
    result: list[dict[str, Any]] = []
    for (schema, table), indexes in _index_groups(rows).items():
        names = sorted(
            n for n in indexes if n != "PRIMARY" and indexes[n]["type"] in ("BTREE", "HASH")
        )
        reported: set[str] = set()

        def emit(
            name: str,
            other: str,
            reason: str,
            reported: set[str] = reported,
            schema: Any = schema,
            table: Any = table,
            indexes: dict[str, Any] = indexes,
        ) -> None:
            reported.add(name)
            result.append(
                {
                    "table_schema": schema,
                    "table_name": table,
                    "index_name": name,
                    "columns": [_col_label(c) for c in indexes[name]["cols"]],
                    "unique": indexes[name]["unique"],
                    "redundant_with": other,
                    "redundant_with_columns": [_col_label(c) for c in indexes[other]["cols"]],
                    "reason": reason,
                }
            )

        # exact duplicates: keep the unique one (else the first by name), report the others
        by_shape: dict[tuple[str, tuple[tuple[str, int | None], ...]], list[str]] = defaultdict(
            list
        )
        for n in names:
            by_shape[(indexes[n]["type"], tuple(indexes[n]["cols"]))].append(n)
        for group in by_shape.values():
            if len(group) < 2:
                continue
            keep = next((n for n in group if indexes[n]["unique"]), group[0])
            for n in group:
                if n != keep:
                    emit(n, keep, "duplicate")

        # left prefixes of a longer index with the same type; UNIQUE indexes are left alone
        for a in names:
            if a in reported or indexes[a]["unique"]:
                continue
            for b in names:
                if a == b or b in reported:
                    continue
                if indexes[a]["type"] != indexes[b]["type"]:
                    continue
                ca, cb = indexes[a]["cols"], indexes[b]["cols"]
                if len(ca) <= len(cb) and _is_left_prefix(ca, cb):
                    emit(a, b, "left_prefix")
                    break
    return sorted(result, key=lambda r: (r["table_schema"], r["table_name"], r["index_name"]))


def tables_with_unique_not_null(rows: Iterable[dict[str, Any]]) -> set[tuple[str, str]]:
    """Tables that have a UNIQUE index made only of NOT NULL columns (a PK substitute)."""
    found: set[tuple[str, str]] = set()
    for key, indexes in _index_groups(rows).items():
        for name, idx in indexes.items():
            if name != "PRIMARY" and idx["unique"] and not any(idx["nullable"]):
                found.add(key)
    return found


def _redundant_section(
    items: list[dict[str, Any]], limit: int, info: ServerInfo | None
) -> dict[str, Any]:
    out = _section([with_safer_step(info, dict(i)) for i in items], limit)
    note = index_removal_advice(info)[1]
    if note and items:
        out["safer_step_note"] = note
    return out


def review_schema(
    tables: Sequence[dict[str, Any]],
    pk_less: Sequence[dict[str, Any]],
    stats: Sequence[dict[str, Any]],
    autoinc: Sequence[dict[str, Any]],
    limit: int = 200,
    info: ServerInfo | None = None,
) -> dict[str, Any]:
    """Assemble the schema_review report from catalog rows. Pure.

    tables: TABLE_SCHEMA, TABLE_NAME, ENGINE, TABLE_COLLATION (base tables, user schemas)
    pk_less: TABLE_SCHEMA, TABLE_NAME, ENGINE (subset without a PRIMARY KEY)
    """

    def section(items: list[Any]) -> dict[str, Any]:
        return {"count": len(items), "truncated": len(items) > limit, "items": items[:limit]}

    substitutes = tables_with_unique_not_null(stats)
    no_pk = [
        {
            "table_schema": r["TABLE_SCHEMA"],
            "table_name": r["TABLE_NAME"],
            "engine": r.get("ENGINE"),
            "has_unique_not_null_substitute": (r["TABLE_SCHEMA"], r["TABLE_NAME"]) in substitutes,
        }
        for r in pk_less
    ]
    non_innodb = [
        {
            "table_schema": r["TABLE_SCHEMA"],
            "table_name": r["TABLE_NAME"],
            "engine": r.get("ENGINE"),
        }
        for r in tables
        if r.get("ENGINE") and str(r["ENGINE"]).lower() != "innodb"
    ]
    charset = [
        {
            "table_schema": r["TABLE_SCHEMA"],
            "table_name": r["TABLE_NAME"],
            "collation": r.get("TABLE_COLLATION"),
        }
        for r in tables
        if r.get("TABLE_COLLATION") and not str(r["TABLE_COLLATION"]).lower().startswith("utf8mb4")
    ]
    return {
        "tables_without_primary_key": section(no_pk),
        "non_innodb_tables": section(non_innodb),
        "redundant_indexes": _redundant_section(find_redundant_indexes(stats), limit, info),
        "non_utf8mb4_tables": {**section(charset), "severity": "info"},
        "auto_increment_near_limit": {
            **section(auto_increment_risks(autoinc)),
            "threshold_pct": AUTO_INCREMENT_THRESHOLD_PCT,
        },
    }


# ---------------------------------------------------------------------------
# schema_review: column-level findings (FK type/collation, collation drift, utf8mb3 columns)

_UTF8MB3_NAMES = ("utf8", "utf8mb3")


def _is_unsigned(column_type: Any) -> bool:
    return "unsigned" in str(column_type or "").lower()


def fk_type_mismatch_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Foreign key column pairs whose child and parent definitions differ (pure).

    ``rows`` carry one FK column pair: child_schema, child_table, child_column, constraint_name,
    parent_schema, parent_table, parent_column and, with prefix ``child_`` / ``parent_``,
    data_type, column_type, length (CHARACTER_MAXIMUM_LENGTH) and collation. Integer display
    widths are ignored; signedness, DATA_TYPE, character length and collation are compared.
    """
    out: list[dict[str, Any]] = []
    for r in rows:
        diffs: list[str] = []
        if (
            str(r.get("child_data_type") or "").lower()
            != str(r.get("parent_data_type") or "").lower()
        ):
            diffs.append("data_type")
        if _is_unsigned(r.get("child_column_type")) != _is_unsigned(r.get("parent_column_type")):
            diffs.append("signedness")
        cl, pl = r.get("child_length"), r.get("parent_length")
        if cl is not None and pl is not None and _to_float(cl) != _to_float(pl):
            diffs.append("length")
        cc, pc = r.get("child_collation"), r.get("parent_collation")
        if cc and pc and str(cc).lower() != str(pc).lower():
            diffs.append("collation")
        if not diffs:
            continue
        out.append(
            {
                "constraint_name": r.get("constraint_name"),
                "child": f"{r['child_schema']}.{r['child_table']}.{r['child_column']}",
                "child_type": r.get("child_column_type"),
                "child_collation": cc,
                "parent": f"{r['parent_schema']}.{r['parent_table']}.{r['parent_column']}",
                "parent_type": r.get("parent_column_type"),
                "parent_collation": pc,
                "differences": diffs,
            }
        )
    return sorted(out, key=lambda i: (i["child"], str(i["constraint_name"])))


def fk_type_mismatch_section(rows: Iterable[dict[str, Any]], limit: int) -> dict[str, Any]:
    return {**_section(fk_type_mismatch_items(rows), limit), "severity": "warning"}


def _column_ref(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "table_schema": r["TABLE_SCHEMA"],
        "table_name": r["TABLE_NAME"],
        "column_name": r["COLUMN_NAME"],
        "column_type": r.get("COLUMN_TYPE"),
        "character_set": r.get("CHARACTER_SET_NAME"),
        "collation": r.get("COLLATION_NAME"),
    }


def column_collation_drift_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Character columns whose collation differs from their table's default (pure)."""
    out = []
    for r in rows:
        col, tab = r.get("COLLATION_NAME"), r.get("TABLE_COLLATION")
        if col and tab and str(col).lower() != str(tab).lower():
            out.append({**_column_ref(r), "table_collation": tab})
    return out


def utf8mb3_column_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Columns still on utf8 / utf8mb3 (pure)."""
    return [
        _column_ref(r)
        for r in rows
        if str(r.get("CHARACTER_SET_NAME") or "").lower() in _UTF8MB3_NAMES
    ]


def column_collation_sections(rows: Sequence[dict[str, Any]], limit: int) -> dict[str, Any]:
    """The column_collation_drift and utf8mb3_columns sections (both info). Pure."""
    return {
        "column_collation_drift": {
            **_section(column_collation_drift_items(rows), limit),
            "severity": "info",
        },
        "utf8mb3_columns": {
            **_section(utf8mb3_column_items(rows), limit),
            "severity": "info",
            "note": "utf8mb3 is deprecated; upgrade_check lists the same columns per schema "
            "(rule upgrade_utf8mb3).",
        },
    }


def fk_mismatch_findings(section: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """health_check finding from the fk_type_mismatch section. Pure."""
    reason = _unavailable_reason(section)
    if reason:
        skipped.append(_skipped("schema_columns", reason))
        return []
    items = section.get("items") or []
    if not items:
        return []
    shown = ", ".join(
        f"{i['child']} -> {i['parent']} ({'/'.join(i['differences'])})" for i in items[:5]
    )
    return [
        make_finding(
            "fk_type_mismatch",
            "warning",
            "schema",
            f"{section.get('count', len(items))} foreign key column(s) differ from the column they "
            "reference",
            f"{shown}.",
            "Mismatched types or collations force implicit conversions, make join indexes "
            "unusable and make FK changes fail. Align the child column with its parent through "
            "a planned ALTER TABLE by the operator; schema_review lists every pair.",
        )
    ]


# ---------------------------------------------------------------------------
# schema_review: tablespace fragmentation and stale InnoDB statistics

FRAGMENTATION_MIN_FREE_BYTES = GIB  # DATA_FREE at or above this ...
FRAGMENTATION_MIN_FREE_PCT = 25.0  # ... and this share of DATA_LENGTH+INDEX_LENGTH+DATA_FREE
STALE_STATS_AGE_DAYS = 30  # mysql.innodb_table_stats.last_update older than this ...
STALE_STATS_ROWS_DIFF_PCT = 50.0  # ... and n_rows vs TABLE_ROWS differing by at least this


PARTITION_COUNT_WARNING = 1024  # partitions per table; the hard engine limit is 8192
PARTITION_HARD_LIMIT = 8192
PARTITION_SKEW_PCT = 80.0  # one partition holding more than this share of the rows ...
PARTITION_SKEW_MIN_PARTITIONS = 4  # ... in a table with at least this many partitions ...
PARTITION_SKEW_MIN_ROWS = 1_000_000  # ... and at least this many rows in total


def storage_thresholds() -> dict[str, Any]:
    return {
        "fragmentation_min_free_bytes": FRAGMENTATION_MIN_FREE_BYTES,
        "fragmentation_min_free_pct": FRAGMENTATION_MIN_FREE_PCT,
        "stale_stats_age_days": STALE_STATS_AGE_DAYS,
        "stale_stats_rows_diff_pct": STALE_STATS_ROWS_DIFF_PCT,
        "partition_count_warning": PARTITION_COUNT_WARNING,
        "partition_skew_pct": PARTITION_SKEW_PCT,
        "partition_skew_min_partitions": PARTITION_SKEW_MIN_PARTITIONS,
        "partition_skew_min_rows": PARTITION_SKEW_MIN_ROWS,
    }


def _section(items: list[Any], limit: int) -> dict[str, Any]:
    return {"count": len(items), "truncated": len(items) > limit, "items": items[:limit]}


def fragmentation_items(
    tables: Iterable[dict[str, Any]], file_per_table: set[str] | None
) -> list[dict[str, Any]]:
    """InnoDB tables whose free space inside the tablespace file is large (pure).

    ``tables`` rows carry TABLE_SCHEMA, TABLE_NAME, ENGINE, DATA_LENGTH, INDEX_LENGTH and
    DATA_FREE. ``file_per_table`` is the set of ``schema/table`` names that own a tablespace
    file, or None when every InnoDB table is assumed to (innodb_file_per_table=ON fallback).
    DATA_FREE of a shared tablespace is the whole space's free pages, so those are skipped.
    """
    out = []
    for r in tables:
        if str(r.get("ENGINE") or "").lower() != "innodb":
            continue
        name = f"{r['TABLE_SCHEMA']}/{r['TABLE_NAME']}"
        if file_per_table is not None and name not in file_per_table:
            continue
        data = int(_to_float(r.get("DATA_LENGTH")) or 0)
        index = int(_to_float(r.get("INDEX_LENGTH")) or 0)
        free = int(_to_float(r.get("DATA_FREE")) or 0)
        total = data + index + free
        pct = round(100.0 * free / total, 1) if total else 0.0
        if free >= FRAGMENTATION_MIN_FREE_BYTES and pct >= FRAGMENTATION_MIN_FREE_PCT:
            out.append(
                {
                    "table_schema": r["TABLE_SCHEMA"],
                    "table_name": r["TABLE_NAME"],
                    "data_bytes": data,
                    "index_bytes": index,
                    "data_free_bytes": free,
                    "free_pct": pct,
                    "reclaimable_bytes": free,
                    "note": "OPTIMIZE TABLE or ALTER TABLE ... FORCE rebuilds the table and "
                    "returns the space; whether and when is the operator's choice (it copies "
                    "the table and can block or slow writes).",
                }
            )
    return sorted(out, key=lambda i: -i["data_free_bytes"])


def stale_stats_items(
    tables: Iterable[dict[str, Any]],
    stats: Iterable[dict[str, Any]],
    persistent_on: bool,
    now: Any,
) -> list[dict[str, Any]]:
    """InnoDB tables with old or absent persistent statistics (pure).

    ``tables`` rows: TABLE_SCHEMA, TABLE_NAME, ENGINE, TABLE_ROWS. ``stats`` rows are
    mysql.innodb_table_stats: database_name, table_name, last_update (datetime), n_rows.
    ``now`` is the server's NOW().
    """
    by_name = {(r["database_name"], r["table_name"]): r for r in stats}
    out = []
    for r in tables:
        if str(r.get("ENGINE") or "").lower() != "innodb":
            continue
        key = (r["TABLE_SCHEMA"], r["TABLE_NAME"])
        base = {"table_schema": key[0], "table_name": key[1]}
        stat = by_name.get(key)
        if stat is None:
            if persistent_on:
                out.append(
                    {
                        **base,
                        "reason": "missing_from_innodb_table_stats",
                        "detail": "innodb_stats_persistent is ON but the table has no row in "
                        "mysql.innodb_table_stats; statistics were never persisted.",
                    }
                )
            continue
        last = stat.get("last_update")
        if not hasattr(last, "year") or not hasattr(now, "year"):
            continue
        age_days = (now - last).total_seconds() / 86400
        persisted = int(_to_float(stat.get("n_rows")) or 0)
        current = int(_to_float(r.get("TABLE_ROWS")) or 0)
        diff = 100.0 * abs(current - persisted) / max(persisted, current, 1)
        if age_days > STALE_STATS_AGE_DAYS and diff >= STALE_STATS_ROWS_DIFF_PCT:
            out.append(
                {
                    **base,
                    "reason": "stale_statistics",
                    "last_update": str(last),
                    "age_days": int(age_days),
                    "stats_n_rows": persisted,
                    "table_rows_estimate": current,
                    "rows_diff_pct": round(diff, 1),
                    "detail": "Persistent statistics are old and far from the current row "
                    "estimate; ANALYZE TABLE refreshes them (operator's choice).",
                }
            )
    return out


def review_storage(
    tables: Sequence[dict[str, Any]],
    file_per_table: set[str] | None,
    fragmentation_note: str | None,
    stats: Sequence[dict[str, Any]] | None,
    stats_reason: str | None,
    persistent_on: bool,
    now: Any,
    limit: int = 200,
) -> dict[str, Any]:
    """The two storage sections of schema_review. Pure.

    ``stats`` None means mysql.innodb_table_stats could not be read (``stats_reason`` says why).
    ``file_per_table`` None means "assume every InnoDB table has its own file".
    """
    frag: dict[str, Any] = {
        **_section(fragmentation_items(tables, file_per_table), limit),
        "available": True,
        "thresholds": {
            "min_free_bytes": FRAGMENTATION_MIN_FREE_BYTES,
            "min_free_pct": FRAGMENTATION_MIN_FREE_PCT,
        },
    }
    if fragmentation_note:
        frag["note"] = fragmentation_note
    if stats is None:
        stale: dict[str, Any] = {"available": False, "reason": stats_reason or "unavailable"}
    else:
        stale = {
            **_section(stale_stats_items(tables, stats, persistent_on, now), limit),
            "available": True,
            "thresholds": {
                "age_days": STALE_STATS_AGE_DAYS,
                "rows_diff_pct": STALE_STATS_ROWS_DIFF_PCT,
            },
        }
    return {"tablespace_fragmentation": frag, "stale_statistics": stale}


def _partition_item(
    schema: str, table: str, method: str, issue: str, severity: str, detail: str, **extra: Any
) -> dict[str, Any]:
    return {
        "table_schema": schema,
        "table_name": table,
        "method": method,
        "issue": issue,
        "severity": severity,
        "detail": detail,
        **extra,
    }


def partition_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Partitioning design findings from information_schema.PARTITIONS rows (pure).

    Rows carry TABLE_SCHEMA, TABLE_NAME, PARTITION_NAME, SUBPARTITION_NAME, PARTITION_METHOD,
    PARTITION_ORDINAL_POSITION, PARTITION_DESCRIPTION and TABLE_ROWS. HASH/KEY are only checked
    for the partition count. DDL in ``detail`` is a suggestion, never executed.
    """
    tables: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        method = str(r.get("PARTITION_METHOD") or "").upper()
        name = r.get("PARTITION_NAME")
        if not method or name is None:
            continue
        key = (str(r.get("TABLE_SCHEMA")), str(r.get("TABLE_NAME")))
        entry = tables.setdefault(key, {"method": method, "parts": {}})
        part = entry["parts"].setdefault(
            str(name),
            {
                "pos": _to_float(r.get("PARTITION_ORDINAL_POSITION")) or 0,
                "desc": r.get("PARTITION_DESCRIPTION"),
                "rows": 0.0,
            },
        )
        part["rows"] += _to_float(r.get("TABLE_ROWS")) or 0.0  # subpartitions add up
    out: list[dict[str, Any]] = []
    for (schema, table), entry in sorted(tables.items()):
        method, parts = entry["method"], entry["parts"]
        n = len(parts)
        if method.startswith("RANGE"):
            last = max(parts.items(), key=lambda kv: kv[1]["pos"])
            bound = str(last[1]["desc"] if last[1]["desc"] is not None else "")
            if not all(x.strip().strip("`'\"").upper() == "MAXVALUE" for x in bound.split(",")):
                out.append(
                    _partition_item(
                        schema,
                        table,
                        method,
                        "range_without_maxvalue",
                        "warning",
                        f"Last partition `{last[0]}` ends at {bound}; an INSERT above it fails "
                        "with error 1526 (Table has no partition for value). Add a catch-all, "
                        "for example (comment only): ALTER TABLE ... REORGANIZE PARTITION or "
                        "ADD PARTITION (PARTITION pmax VALUES LESS THAN (MAXVALUE)).",
                        last_bound=bound,
                        last_partition=last[0],
                        partitions=n,
                    )
                )
        elif method.startswith("LIST"):
            if not any(str(p["desc"]).strip().upper() == "DEFAULT" for p in parts.values()):
                out.append(
                    _partition_item(
                        schema,
                        table,
                        method,
                        "list_without_catch_all",
                        "info",
                        "No catch-all: a value not listed in any partition makes the INSERT fail "
                        "with error 1526. MySQL has no DEFAULT list partition (MariaDB 10.2+ "
                        "does); make sure the application only writes listed values.",
                        partitions=n,
                    )
                )
        if n > PARTITION_COUNT_WARNING:
            out.append(
                _partition_item(
                    schema,
                    table,
                    method,
                    "too_many_partitions",
                    "warning",
                    f"{n} partitions (warning above {PARTITION_COUNT_WARNING}, hard limit "
                    f"{PARTITION_HARD_LIMIT}): every open table keeps per-partition handler "
                    "state and DDL gets slow. Use coarser partitions or drop old ones.",
                    partitions=n,
                )
            )
        total = sum(p["rows"] for p in parts.values())
        if n >= PARTITION_SKEW_MIN_PARTITIONS and total >= PARTITION_SKEW_MIN_ROWS:
            big_name, big = max(parts.items(), key=lambda kv: kv[1]["rows"])
            pct = round(100.0 * big["rows"] / total, 1)
            if pct > PARTITION_SKEW_PCT:
                out.append(
                    _partition_item(
                        schema,
                        table,
                        method,
                        "partition_skew",
                        "info",
                        f"Partition `{big_name}` holds {pct}% of about {int(total)} rows over "
                        f"{n} partitions, so partition pruning helps little. Revisit the "
                        "partitioning key or boundaries.",
                        partition=big_name,
                        share_pct=pct,
                        partitions=n,
                        rows=int(total),
                    )
                )
    return out


def review_partitions(rows: Sequence[dict[str, Any]], limit: int = 200) -> dict[str, Any]:
    return {
        **_section(partition_items(rows), limit),
        "available": True,
        "thresholds": {
            "count_warning": PARTITION_COUNT_WARNING,
            "skew_pct": PARTITION_SKEW_PCT,
            "skew_min_partitions": PARTITION_SKEW_MIN_PARTITIONS,
            "skew_min_rows": PARTITION_SKEW_MIN_ROWS,
        },
    }


# ---------------------------------------------------------------------------
# Health report


def _skipped(name: str, reason: str) -> dict[str, str]:
    return {"check": name, "reason": reason}


def _unavailable_reason(value: Any) -> str | None:
    if isinstance(value, dict) and value.get("available") is False:
        return str(value.get("reason", "unavailable"))
    return None


def redo_capacity_bytes(variables: dict[str, Any]) -> int | None:
    """Redo log capacity: innodb_redo_log_capacity (MySQL 8.0.30+), else file size * files.

    MariaDB has a single innodb_log_file_size and no innodb_log_files_in_group (or 1).
    """
    cap = _to_float(variables.get("innodb_redo_log_capacity"))
    if cap:
        return int(cap)
    size = _to_float(variables.get("innodb_log_file_size"))
    if not size:
        return None
    files = _to_float(variables.get("innodb_log_files_in_group")) or 1
    return int(size * files)


def innodb_findings(innodb: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from the innodb_metrics summary: checkpoint age and dirty page share."""
    out: list[Finding] = []
    redo = innodb.get("redo") or {}
    reason = _unavailable_reason(redo)
    if reason:
        skipped.append(_skipped("innodb.engine_status", reason))
    for key, msg in (innodb.get("errors") or {}).items():
        if not (key == "engine_status" and reason):
            skipped.append(_skipped(f"innodb.{key}", msg))
    age_pct = _to_float(redo.get("checkpoint_age_pct")) if not reason else None
    if age_pct is not None and age_pct > 75:
        out.append(
            make_finding(
                "innodb_checkpoint_age",
                "critical" if age_pct > 90 else "warning",
                "innodb",
                "InnoDB checkpoint age is close to the redo log capacity",
                f"Checkpoint age is {age_pct:.0f}% of the redo capacity "
                f"({_mib(float(redo.get('checkpoint_age_bytes') or 0))} of "
                f"{_mib(float(redo.get('capacity_bytes') or 0))}).",
                "Writers will stall (async/sync flush) when the log fills. Raise "
                "innodb_redo_log_capacity (or innodb_log_file_size) and check innodb_io_capacity "
                "and disk latency.",
            )
        )
    bp = innodb.get("buffer_pool") or {}
    dirty = _to_float(bp.get("dirty_pct"))
    max_dirty = _to_float(bp.get("max_dirty_pages_pct"))
    if dirty is not None and max_dirty is not None and dirty > max_dirty:
        out.append(
            make_finding(
                "innodb_dirty_pages_over_max",
                "warning",
                "innodb",
                "Dirty pages exceed innodb_max_dirty_pages_pct",
                f"{dirty:.1f}% of buffer pool pages are dirty; innodb_max_dirty_pages_pct = "
                f"{max_dirty:g}%.",
                "Flushing is behind the write load: review innodb_io_capacity(_max), "
                "innodb_page_cleaners and storage latency.",
            )
        )
    return out


HEARTBEAT_CRITICAL_FACTOR = 10
HEARTBEAT_DISAGREE_SECONDS = 60


def heartbeat_findings(rep: dict[str, Any], warn_seconds: float = 30.0) -> list[Finding]:
    """Heartbeat-table lag per source server_id, plus a check against Seconds_Behind_Source."""
    hb = rep.get("heartbeat")
    if not isinstance(hb, dict):
        return []
    out: list[Finding] = []
    lags: list[float] = []
    for row in hb.get("rows") or []:
        lag = _to_float(row.get("lag_seconds"))
        if lag is None:
            continue
        lags.append(lag)
        if lag <= warn_seconds:
            continue
        critical_at = warn_seconds * HEARTBEAT_CRITICAL_FACTOR
        out.append(
            make_finding(
                "heartbeat_lag",
                "critical" if lag > critical_at else "warning",
                "replication",
                f"Heartbeat lag from server_id {row.get('server_id')}",
                f"{hb.get('table')}: newest heartbeat is {lag:.1f}s old "
                f"(warn above {warn_seconds:g}s, critical above {critical_at:g}s).",
                "Either this replica is behind, or pt-heartbeat stopped updating the source. "
                "Check that the pt-heartbeat process runs on the source before blaming apply "
                "speed.",
            )
        )
    replica = rep.get("replica")
    channels = replica.get("channels") if isinstance(replica, dict) else None
    if lags:
        worst = max(lags)
        for ch in channels or []:
            behind = _to_float(ch.get("lag_seconds"))
            if behind is None or abs(worst - behind) <= HEARTBEAT_DISAGREE_SECONDS:
                continue
            name = ch.get("channel") or ""
            out.append(
                make_finding(
                    "heartbeat_lag_mismatch",
                    "warning",
                    "replication",
                    "Heartbeat lag and Seconds_Behind_Source disagree"
                    + (f" on channel '{name}'" if name else ""),
                    f"Seconds_Behind_Source = {behind:g}s, heartbeat table = {worst:.1f}s "
                    f"(more than {HEARTBEAT_DISAGREE_SECONDS}s apart).",
                    "Trust the heartbeat: Seconds_Behind_Source is unreliable on chained, idle "
                    "or multi-threaded replicas. Also confirm pt-heartbeat is running.",
                )
            )
    return out


def _replication_findings(
    rep: dict[str, Any], skipped: list[dict[str, str]], heartbeat_warn: float = 30.0
) -> list[Finding]:
    out: list[Finding] = []
    for section in ("replica", "binlog", "appliers", "binlog_files"):
        value = rep.get(section)
        reason = _unavailable_reason(value)
        if reason and not (isinstance(value, dict) and value.get("log_bin") is False):
            skipped.append(_skipped(f"replication.{section}", reason))
    for key, msg in (rep.get("errors") or {}).items():
        skipped.append(_skipped(f"replication.{key}", msg))
    out += binlog_findings(rep)
    out += heartbeat_findings(rep, heartbeat_warn)
    replica = rep.get("replica")
    if not isinstance(replica, dict) or _unavailable_reason(replica):
        return out
    for ch in replica.get("channels") or []:
        name = ch.get("Channel_Name") or ch.get("Connection_name") or ""
        label = f"channel '{name}'" if name else "replica"
        health = ch.get("health")
        if health == "broken":
            out.append(
                make_finding(
                    "replication_broken",
                    "critical",
                    "replication",
                    f"Replication {label} is broken",
                    f"IO thread: {ch.get('Replica_IO_Running')}, SQL thread: "
                    f"{ch.get('Replica_SQL_Running')}.",
                    "Read Last_IO_Error / Last_SQL_Error in replication_status and fix the cause "
                    "before restarting the threads.",
                )
            )
        elif health == "connecting":
            out.append(
                make_finding(
                    "replication_connecting",
                    "warning",
                    "replication",
                    f"Replication {label} is still connecting to the source",
                    "The IO thread is in state Connecting.",
                    "Check network, credentials and the source host/port.",
                )
            )
        lag = ch.get("lag_seconds")
        if lag is not None and lag > 60:
            out.append(
                make_finding(
                    "replication_lag",
                    "critical" if lag > 600 else "warning",
                    "replication",
                    f"Replication lag on {label}",
                    f"Seconds_Behind_Source = {lag}.",
                    "Look for long transactions on the source, single-threaded apply and slow "
                    "disks on the replica.",
                )
            )
        for kind, thread in (("io", "IO"), ("sql", "SQL")):
            errno = ch.get(f"Last_{thread}_Errno")
            text = ch.get(f"Last_{thread}_Error")
            if text or (errno not in (None, "", 0, "0")):
                out.append(
                    make_finding(
                        f"replication_{kind}_error",
                        "critical",
                        "replication",
                        f"Replication {thread} error on {label}",
                        f"Last_{thread}_Errno = {errno}: {str(text)[:300]}",
                        "Fix the error shown; do not skip transactions without checking drift.",
                    )
                )
    out += _applier_findings(rep.get("appliers"))
    out += _errant_gtid_findings(rep.get("gtid"))
    return out


def _errant_gtid_findings(gtid: Any) -> list[Finding]:
    """Warning per errant GTID source on a replica; advice is text only, nothing is executed."""
    if not isinstance(gtid, dict) or not gtid.get("applicable") or not gtid.get("errant"):
        return []
    out: list[Finding] = []
    for e in gtid["errant"]:
        if "uuid" in e:  # MySQL
            why = _ERRANT_WHY.get(e.get("reason"), "do not come from a source")
            who = f"uuid {e['uuid']}"
            detail = (
                f"{e['count']} transaction(s) under {who} (intervals {e.get('intervals')}) are "
                f"in gtid_executed but {why}."
            )
        else:  # MariaDB
            who = f"domain {e.get('domain_id')} server_id {e.get('server_id')}"
            detail = (
                f"gtid_binlog_pos reaches sequence {e.get('last_seq')} for {who}, written by "
                "this server itself, and gtid_slave_pos does not account for it."
            )
        out.append(
            make_finding(
                "errant_gtid",
                "warning",
                "replication",
                f"Errant GTIDs on this replica: {who}",
                detail,
                "Writes reached this replica directly. If it must stay a replica, inject empty "
                "transactions with these GTIDs on the source (SET GTID_NEXT, BEGIN, COMMIT) or "
                "rebuild the replica from a fresh backup; otherwise a failover to it loses or "
                "conflicts with data. Verify first with GTID_SUBTRACT on the source. This server "
                "executes nothing.",
            )
        )
    return out


_ERRANT_WHY = {
    "own_server_uuid": "were written on this replica itself",
    "unknown_source_uuid": "match no replication source or retrieved set",
}


def _applier_findings(appliers: Any) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(appliers, dict) or _unavailable_reason(appliers):
        return out
    for ch in appliers.get("channels") or []:
        name = ch.get("channel") or ""
        label = f"channel '{name}'" if name else "default channel"
        for w in ch.get("workers") or []:
            errno = w.get("last_error_number")
            text = w.get("last_error_message")
            if text or (_to_float(errno) or 0) != 0:
                out.append(
                    make_finding(
                        "replication_worker_error",
                        "critical",
                        "replication",
                        f"Replication applier worker {w.get('worker_id')} failed on {label}",
                        f"LAST_ERROR_NUMBER = {errno}: {str(text)[:300]} "
                        f"(at {w.get('last_error_timestamp')}).",
                        "Fix the error shown (see applying_transaction in replication_status); "
                        "do not skip transactions without checking drift.",
                    )
                )
        lag = _to_float(ch.get("lag_seconds"))
        behind = bool(ch.get("applying")) or bool(
            (ch.get("connection") or {}).get("queued_gtid_set")
        )
        if lag is not None and lag > 60 and behind:
            out.append(
                make_finding(
                    "replication_applier_lag",
                    "critical" if lag > 600 else "warning",
                    "replication",
                    f"Applier lag on {label}",
                    f"The last applied transaction took {lag:.0f}s from original commit to end of "
                    "apply and the channel still has transactions queued or in progress.",
                    "Check worker parallelism (replica_parallel_workers), large transactions on "
                    "the source and replica disk speed.",
                )
            )
    return out


def _transaction_findings(trx: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    reason = _unavailable_reason(trx)
    if reason:
        skipped.append(_skipped("long_transactions", reason))
        return []
    out: list[Finding] = []
    rows = trx.get("transactions") or []
    if rows:
        oldest = max(int(_to_float(r.get("age_seconds")) or 0) for r in rows)
        out.append(
            make_finding(
                "long_transactions",
                "critical" if oldest > 3600 else "warning",
                "transactions",
                f"{len(rows)} transaction(s) open for more than 5 minutes",
                f"Oldest is {oldest}s old (thread {rows[0].get('pid')}).",
                "Commit or roll back the session; long transactions hold locks and block purge.",
            )
        )
    hll = _to_float(trx.get("history_list_length"))
    if hll is not None and hll > 100_000:
        out.append(
            make_finding(
                "history_list_length",
                "critical" if hll > 1_000_000 else "warning",
                "transactions",
                "InnoDB history list is long",
                f"History list length = {int(hll)}: purge is behind, usually because of an old "
                "read view.",
                "Find the oldest transaction (long_transactions) and end it.",
            )
        )
    return out


BLOCKING_FANOUT_WARNING = 5  # one root blocking this many sessions is a warning


def _pid_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _find_cycles(blockers_of: dict[int, set[int]]) -> list[list[int]]:
    """Cycles in the waiter -> blocker graph (iterative DFS; defensive, InnoDB resolves them)."""
    cycles: list[list[int]] = []
    seen_cycles: set[frozenset[int]] = set()
    done: set[int] = set()
    for start in sorted(blockers_of):
        if start in done:
            continue
        stack: list[tuple[int, Any]] = [(start, iter(sorted(blockers_of.get(start, ()))))]
        path = [start]
        on_path = {start}
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                stack.pop()
                path.pop()
                on_path.discard(node)
                done.add(node)
                continue
            if nxt in on_path:
                cyc = path[path.index(nxt) :]
                key = frozenset(cyc)
                if key not in seen_cycles:
                    seen_cycles.add(key)
                    cycles.append(cyc)
            elif nxt not in done:
                stack.append((nxt, iter(sorted(blockers_of.get(nxt, ())))))
                path.append(nxt)
                on_path.add(nxt)
    return cycles


def build_blocking_tree(
    row_waits: Sequence[dict[str, Any]], sessions: dict[Any, dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Roots of the row-lock wait graph with waiter counts. Pure.

    ``row_waits``: rows of lock_waits (waiting_pid, blocking_pid, wait_seconds, blocking_query,
    object_schema, object_name). ``sessions``: pid -> {user, host, command, time, trx_started,
    trx_age_seconds}. A root is a blocking pid that is not itself waiting. It is ``idle_in_trx``
    when every blocking_query is NULL and its processlist COMMAND is 'Sleep'.
    """
    by_pid = {_pid_or_none(k): v for k, v in (sessions or {}).items()}
    waiters_of: dict[int, set[int]] = {}  # blocker -> direct waiters
    blockers_of: dict[int, set[int]] = {}  # waiter -> blockers
    wait_secs: dict[int, float] = {}
    info: dict[int, dict[str, Any]] = {}
    for w in row_waits:
        waiter, blocker = _pid_or_none(w.get("waiting_pid")), _pid_or_none(w.get("blocking_pid"))
        if waiter is None or blocker is None:
            continue
        waiters_of.setdefault(blocker, set()).add(waiter)
        blockers_of.setdefault(waiter, set()).add(blocker)
        secs = _to_float(w.get("wait_seconds")) or 0.0
        wait_secs[waiter] = max(wait_secs.get(waiter, 0.0), secs)
        rec = info.setdefault(blocker, {"queries": [], "tables": set()})
        rec["queries"].append(w.get("blocking_query"))
        if w.get("object_name"):
            schema = w.get("object_schema")
            rec["tables"].add(f"{schema}.{w['object_name']}" if schema else str(w["object_name"]))

    roots: list[dict[str, Any]] = []
    for pid in sorted(waiters_of):
        if pid in blockers_of:
            continue  # itself waiting: not a root
        reached: set[int] = set()
        frontier = list(waiters_of[pid])
        while frontier:
            n = frontier.pop()
            if n in reached or n == pid:
                continue
            reached.add(n)
            frontier.extend(waiters_of.get(n, ()))
        sess = by_pid.get(pid) or {}
        command = sess.get("command")
        idle = all(q is None for q in info[pid]["queries"]) and command == "Sleep"
        user, host = sess.get("user"), sess.get("host")
        action = (
            f"Investigate pid {pid}: idle in an open transaction holding locks for "
            f"{len(reached)} session(s); ask the owner to commit or roll back, or end it "
            f"with KILL {pid} after checking (nothing is executed by this server)."
            if idle
            else f"Investigate pid {pid} (blocks {len(reached)} session(s)); wait for it "
            "or end it only after checking what it is doing."
        )
        roots.append(
            {
                "pid": pid,
                "user": user,
                "host": host,
                "user_host": f"{user}@{host}" if user is not None else None,
                "command": command,
                "idle_in_trx": idle,
                "idle_seconds": sess.get("time") if idle else None,
                "trx_started": sess.get("trx_started"),
                "trx_age_seconds": sess.get("trx_age_seconds"),
                "direct_waiters": len(waiters_of[pid]),
                "waiter_count": len(reached),
                "max_wait_seconds": int(max((wait_secs.get(n, 0.0) for n in reached), default=0)),
                "tables": sorted(info[pid]["tables"]),
                "blocking_query": next((q for q in info[pid]["queries"] if q), None),
                "suggested_action": action,
            }
        )
    roots.sort(key=lambda r: (-r["waiter_count"], r["pid"]))
    return {
        "roots": roots,
        "waiting_sessions": len(blockers_of),
        "cycles": _find_cycles(blockers_of),
    }


def _blocking_findings(tree: Any) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(tree, dict):
        return out
    for r in tree.get("roots") or []:
        n, pid = r.get("waiter_count", 0), r.get("pid")
        if r.get("idle_in_trx"):
            out.append(
                make_finding(
                    "idle_transaction_blocking",
                    "critical",
                    "locks",
                    f"Idle transaction (pid {pid}) is blocking {n} session(s)",
                    f"Thread {pid} ({r.get('user_host')}) runs no statement (Sleep) but holds row "
                    f"locks on {', '.join(r.get('tables') or []) or 'unknown tables'}; "
                    f"{n} session(s) wait, longest {r.get('max_wait_seconds')}s; transaction age "
                    f"{r.get('trx_age_seconds')}s.",
                    f"Investigate pid {pid} in session_detail or long_transactions; ask the owner "
                    f"to commit/roll back, or kill pid {pid} if abandoned.",
                )
            )
        elif n >= BLOCKING_FANOUT_WARNING:
            out.append(
                make_finding(
                    "blocking_root_fanout",
                    "warning",
                    "locks",
                    f"Session {pid} is blocking {n} sessions",
                    f"Root blocker {pid} ({r.get('user_host')}) holds locks that {n} sessions "
                    f"wait for; longest wait {r.get('max_wait_seconds')}s.",
                    f"Investigate pid {pid} (session_detail); end it only after checking.",
                )
            )
    for cyc in tree.get("cycles") or []:
        out.append(
            make_finding(
                "lock_wait_cycle",
                "warning",
                "locks",
                "Cycle in the lock wait graph",
                f"Sessions {cyc} wait for each other; InnoDB normally rolls one back.",
                "Check deadlock_analysis.",
            )
        )
    return out


def _lock_findings(locks: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    out: list[Finding] = []
    row_waits = locks.get("row_lock_waits")
    reason = _unavailable_reason(row_waits)
    if reason:
        skipped.append(_skipped("lock_waits.row_locks", reason))
    elif row_waits:
        longest = max(int(_to_float(w.get("wait_seconds")) or 0) for w in row_waits)
        out.append(
            make_finding(
                "row_lock_waits",
                "critical" if longest >= 60 else "warning",
                "locks",
                f"{len(row_waits)} session(s) waiting for row locks",
                f"Longest wait {longest}s; blocking thread {row_waits[0].get('blocking_pid')}.",
                "Inspect lock_waits and end or fix the blocking transaction.",
            )
        )
    out += _blocking_findings(locks.get("blocking_tree"))
    mdl = locks.get("metadata_lock_waits")
    reason = _unavailable_reason(mdl)
    if reason:
        skipped.append(_skipped("lock_waits.metadata_locks", reason))
    elif mdl:
        pending = [m for m in mdl if m.get("lock_status") == "PENDING"]
        if pending:
            longest = max(int(_to_float(m.get("time_seconds")) or 0) for m in pending)
            tables = sorted({f"{m.get('object_schema')}.{m.get('object_name')}" for m in pending})
            out.append(
                make_finding(
                    "metadata_lock_waits",
                    "critical" if longest >= 300 else "warning",
                    "locks",
                    "DDL or statements waiting for a metadata lock",
                    f"{len(pending)} pending request(s) on {', '.join(tables[:5])}; longest "
                    f"{longest}s. New queries on those tables queue behind the pending ALTER.",
                    "Find the session holding the GRANTED lock (usually an open transaction) in "
                    "lock_waits and end it.",
                )
            )
    return out


DDL_LONG_SECONDS = 3600
DDL_BLOCKED_CRITICAL = 5


def _ddl_findings(ddl: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Warning for DDL running over an hour, critical when 5+ sessions queue behind its lock."""
    reason = _unavailable_reason(ddl)
    if reason:
        skipped.append(_skipped("ddl_progress", reason))
        return []
    skipped.extend(ddl.get("skipped_checks") or [])
    out: list[Finding] = []
    for d in ddl.get("ddl") or []:
        pid = d.get("pid")
        where = f"{d.get('schema') + '.' if d.get('schema') else ''}{d.get('table') or '?'}"
        blocked = int(_to_float(d.get("blocked_sessions")) or 0)
        elapsed = int(_to_float(d.get("elapsed_seconds")) or 0)
        pct = d.get("percent_done")
        progress = f", {pct}% done" if pct is not None else ""
        if blocked >= DDL_BLOCKED_CRITICAL:
            out.append(
                make_finding(
                    "ddl_blocking_sessions",
                    "critical",
                    "locks",
                    f"{blocked} session(s) queued behind DDL on {where}",
                    f"Thread {pid} has run DDL on {where} for {elapsed}s{progress}; {blocked} "
                    "sessions wait for its metadata lock and new queries on the table queue too.",
                    "Run ddl_progress and lock_waits: if the DDL waits on an older open "
                    "transaction, ask its owner to commit or roll back; otherwise let it finish. "
                    "Nothing is killed automatically.",
                )
            )
        if elapsed > DDL_LONG_SECONDS:
            out.append(
                make_finding(
                    "ddl_long_running",
                    "warning",
                    "locks",
                    f"DDL on {where} has run for over an hour",
                    f"Thread {pid} has run for {elapsed}s{progress}.",
                    "Check ddl_progress for the stage and a rough ETA; plan for the table to stay "
                    "locked for writes at the start and end of an online ALTER.",
                )
            )
    return out


DEADLOCK_RECENT_SECONDS = 3600  # a deadlock younger than this is a health warning


def _deadlock_findings(dl: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Warn when the latest detected deadlock is less than DEADLOCK_RECENT_SECONDS old."""
    reason = _unavailable_reason(dl)
    if reason:
        skipped.append(_skipped("deadlock", reason))
        return []
    latest = dl.get("latest") or {}
    age = dl.get("age_seconds")
    if not latest.get("found") or latest.get("parse_error") or age is None:
        return []
    if age >= DEADLOCK_RECENT_SECONDS:
        return []
    tables = latest.get("tables") or []
    indexes = sorted(
        {
            f"{lk['index']} on {lk['table']}"
            for tx in latest.get("transactions") or []
            for lk in [*tx.get("holds", []), tx.get("waits_for")]
            if lk and lk.get("index")
        }
    )
    victim = (latest.get("victim") or {}).get("trx_id")
    count = dl.get("deadlock_count")
    detail = (
        f"Deadlock at {latest.get('timestamp')} ({age // 60} min ago) between transactions on "
        f"{', '.join(tables) or 'unknown tables'}; index {', '.join(indexes) or 'unknown'}; "
        f"transaction {victim} was rolled back"
        + (f"; {count} deadlock(s) since start" if count is not None else "")
        + "."
    )
    return [
        make_finding(
            "recent_deadlock",
            "warning",
            "locks",
            "InnoDB deadlock in the last hour",
            detail,
            "Read deadlock_analysis for the statements and locks involved. Make transactions "
            "touch rows in the same order, keep them short, and retry on error 1213.",
        )
    ]


def _account_findings(
    users: dict[str, Any], skipped: list[dict[str, str]], info: ServerInfo | None = None
) -> list[Finding]:
    reason = _unavailable_reason(users)
    if reason:
        skipped.append(_skipped("users", reason))
        return []
    out: list[Finding] = []
    native: list[str] = []
    remote_no_tls: list[str] = []
    never_expires: list[str] = []
    for a in users.get("accounts") or []:
        if a.get("account_locked") == "Y" or a.get("is_role") == "Y":
            continue  # cannot log in
        who = f"'{a.get('User')}'@'{a.get('Host')}'"
        flags = set(a.get("flags") or [])
        if "anonymous_user" in flags:
            out.append(
                make_finding(
                    "account_anonymous",
                    "critical",
                    "security",
                    f"Anonymous account {who}",
                    "An account with an empty user name matches any client name.",
                    "DROP USER it.",
                )
            )
        if "empty_password" in flags:
            out.append(
                make_finding(
                    "account_empty_password",
                    "critical",
                    "security",
                    f"Account {who} has no password",
                    "Anyone who can reach the server can log in as this account.",
                    "Set a strong password or lock/drop the account.",
                )
            )
        if "remote_superuser" in flags:
            no_tls = "remote_without_tls" in flags
            via = " through a role" if a.get("superuser_via_role") else ""
            out.append(
                make_finding(
                    "account_remote_superuser",
                    "warning",
                    "security",
                    f"Remote superuser {who}" + (" without TLS" if no_tls else ""),
                    f"Unlocked account with SUPER, GRANT OPTION or all global privileges{via} "
                    "that can connect from a non-local host"
                    + (
                        " and is not required to use TLS (ssl_type is empty, "
                        "require_secure_transport is OFF)."
                        if no_tls
                        else "."
                    ),
                    "Restrict the host to the administration network, require TLS "
                    "(ALTER USER ... REQUIRE SSL) and use a role with only the needed privileges.",
                )
            )
        elif "remote_without_tls" in flags:
            remote_no_tls.append(who)
        if "native_password" in flags:
            native.append(who)
        if "password_never_expires" in flags:
            never_expires.append(who)
    out += _grouped_account_findings(native, remote_no_tls, never_expires, info)
    return out


def _sample(names: list[str]) -> str:
    return ", ".join(names[:8]) + (f" and {len(names) - 8} more" if len(names) > 8 else "")


def _grouped_account_findings(
    native: list[str], remote_no_tls: list[str], never_expires: list[str], info: ServerInfo | None
) -> list[Finding]:
    out: list[Finding] = []
    if native:
        newer = info is not None and not info.is_mariadb and info.at_least(8, 4, 0)
        out.append(
            make_finding(
                "account_native_password",
                "warning" if newer else "info",
                "security",
                f"{len(native)} account(s) use mysql_native_password",
                f"{_sample(native)}. The plugin is deprecated since MySQL 8.0.34, disabled by "
                "default in 8.4 and removed in 9.0; the hash is also weaker than SHA-256.",
                "Move accounts to caching_sha2_password (ALTER USER ... IDENTIFIED WITH "
                "caching_sha2_password) after checking that every client library supports it.",
            )
        )
    if remote_no_tls:
        out.append(
            make_finding(
                "account_remote_without_tls",
                "info",
                "security",
                f"{len(remote_no_tls)} remote account(s) do not require TLS",
                f"{_sample(remote_no_tls)}: ssl_type is empty and require_secure_transport is OFF.",
                "Set require_secure_transport = ON or ALTER USER ... REQUIRE SSL once clients "
                "use TLS.",
            )
        )
    if never_expires:
        out.append(
            make_finding(
                "account_password_never_expires",
                "info",
                "security",
                f"{len(never_expires)} account(s) have passwords that never expire",
                f"{_sample(never_expires)}: password_lifetime is NULL and "
                "default_password_lifetime is 0.",
                "Set default_password_lifetime or per-account PASSWORD EXPIRE INTERVAL if your "
                "policy requires rotation (service accounts are often exempt).",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Upgrade readiness (5.7 -> 8.0 -> 8.4 -> 9.0). Rules are data; tools.upgrade_check runs them.

UPGRADE_ORDER = ("5.7", "8.0", "8.4", "9.0")
UPGRADE_TARGETS = UPGRADE_ORDER[1:]
UPGRADE_MIN_VERSION = (5, 7)

# (variable, kind, default, note). kind "removed": the server refuses to start with it in a
# config file (critical). kind "deprecated": still works, plan to drop it (info).
UPGRADE_VARIABLES: dict[tuple[str, str], tuple[tuple[str, str, str, str], ...]] = {
    ("5.7", "8.0"): (
        ("query_cache_type", "removed", "OFF", "the query cache is gone in 8.0"),
        ("query_cache_size", "removed", "1048576", "the query cache is gone in 8.0"),
        ("query_cache_limit", "removed", "1048576", "the query cache is gone in 8.0"),
        ("query_cache_min_res_unit", "removed", "4096", "the query cache is gone in 8.0"),
        ("query_cache_wlock_invalidate", "removed", "OFF", "the query cache is gone in 8.0"),
        ("innodb_file_format", "removed", "Barracuda", "only Barracuda exists in 8.0"),
        ("innodb_file_format_max", "removed", "Barracuda", "only Barracuda exists in 8.0"),
        ("innodb_file_format_check", "removed", "ON", "only Barracuda exists in 8.0"),
        ("innodb_large_prefix", "removed", "ON", "large prefixes are always on in 8.0"),
        ("innodb_support_xa", "removed", "ON", "XA support is always on in 8.0"),
        ("innodb_locks_unsafe_for_binlog", "removed", "OFF", "removed in 8.0"),
        ("sync_frm", "removed", "ON", "no .frm files in 8.0"),
        ("log_warnings", "removed", "2", "use log_error_verbosity in 8.0"),
        ("old_passwords", "removed", "0", "pre-4.1 hashing is gone"),
        ("secure_auth", "removed", "ON", "always on in 8.0"),
        ("show_compatibility_56", "removed", "OFF", "removed in 8.0"),
        ("max_tmp_tables", "removed", "32", "removed in 8.0"),
        ("tx_isolation", "removed", "REPEATABLE-READ", "renamed transaction_isolation"),
        ("tx_read_only", "removed", "OFF", "renamed transaction_read_only"),
        ("expire_logs_days", "deprecated", "0", "use binlog_expire_logs_seconds"),
    ),
    ("8.0", "8.4"): (
        (
            "default_authentication_plugin",
            "removed",
            "caching_sha2_password",
            "use authentication_policy",
        ),
        ("master_info_repository", "removed", "TABLE", "only TABLE exists in 8.4"),
        ("relay_log_info_repository", "removed", "TABLE", "only TABLE exists in 8.4"),
        ("expire_logs_days", "removed", "0", "use binlog_expire_logs_seconds"),
        ("binlog_transaction_dependency_tracking", "removed", "COMMIT_ORDER", "removed in 8.4"),
        ("transaction_write_set_extraction", "removed", "XXHASH64", "always XXHASH64 in 8.4"),
        ("avoid_temporal_upgrade", "removed", "OFF", "removed in 8.4"),
        ("show_old_temporals", "removed", "OFF", "removed in 8.4"),
        ("log_bin_use_v1_row_events", "removed", "OFF", "removed in 8.4"),
        ("innodb_log_file_size", "deprecated", "", "use innodb_redo_log_capacity (8.0.30+)"),
        ("innodb_log_files_in_group", "deprecated", "", "use innodb_redo_log_capacity (8.0.30+)"),
    ),
    ("8.4", "9.0"): (),
}
# innodb_log_file_size has no useful default to compare; only variables_info decides it.
UPGRADE_SOURCE_ONLY = frozenset({"innodb_log_file_size", "innodb_log_files_in_group"})

UPGRADE_REMOVED_SQL_MODES: dict[tuple[str, str], tuple[str, ...]] = {
    ("5.7", "8.0"): (
        "NO_AUTO_CREATE_USER",
        "DB2",
        "MSSQL",
        "MYSQL323",
        "MYSQL40",
        "ORACLE",
        "POSTGRESQL",
        "NO_FIELD_OPTIONS",
        "NO_KEY_OPTIONS",
        "NO_TABLE_OPTIONS",
    ),
}

# Words that became reserved in the step; an unquoted identifier with this name stops parsing.
UPGRADE_RESERVED_WORDS: dict[tuple[str, str], tuple[str, ...]] = {
    ("5.7", "8.0"): (
        "ARRAY", "CUBE", "CUME_DIST", "DENSE_RANK", "EMPTY", "EXCEPT", "FIRST_VALUE",
        "FUNCTION", "GROUPING", "GROUPS", "JSON_TABLE", "LAG", "LAST_VALUE", "LATERAL",
        "LEAD", "MEMBER", "NTH_VALUE", "NTILE", "OF", "OVER", "PERCENT_RANK", "RANK",
        "RECURSIVE", "ROW", "ROWS", "ROW_NUMBER", "SYSTEM", "WINDOW", "OPTIMIZER_COSTS",
    ),
    ("8.0", "8.4"): ("MANUAL", "PARALLEL", "QUALIFY", "TABLESAMPLE"),
    ("8.4", "9.0"): (),
}  # fmt: skip

# Severity of the mysql_native_password finding per target.
UPGRADE_NATIVE_PASSWORD_SEVERITY = {"8.0": None, "8.4": "warning", "9.0": "critical"}


def upgrade_current(version: tuple[int, int, int]) -> str:
    """Upgrade family of a MySQL version: 5.7, 8.0 (8.0-8.3), 8.4 (8.4-8.x) or 9.0 (9+)."""
    major_minor = (version[0], version[1])
    if major_minor < UPGRADE_MIN_VERSION:
        raise ValueError(
            f"upgrade_check supports MySQL 5.7 and later, not {version[0]}.{version[1]}"
        )
    current = UPGRADE_ORDER[0]
    for key in UPGRADE_ORDER:
        major, minor = (int(x) for x in key.split("."))
        if major_minor >= (major, minor):
            current = key
    return current


def upgrade_path(version: tuple[int, int, int], target: str | None) -> list[tuple[str, str]]:
    """Version steps from the server to ``target`` (default: the next one). Raises ValueError."""
    current = upgrade_current(version)
    if target is None:
        i = UPGRADE_ORDER.index(current)
        if i + 1 >= len(UPGRADE_ORDER):
            raise ValueError(f"no later upgrade target than {current}")
        target = UPGRADE_ORDER[i + 1]
    if target not in UPGRADE_TARGETS:
        raise ValueError(f"unknown target {target!r}; valid targets: {', '.join(UPGRADE_TARGETS)}")
    if UPGRADE_ORDER.index(target) <= UPGRADE_ORDER.index(current):
        raise ValueError(f"target {target} is not newer than the server ({current} family)")
    lo, hi = UPGRADE_ORDER.index(current), UPGRADE_ORDER.index(target)
    return [(UPGRADE_ORDER[i], UPGRADE_ORDER[i + 1]) for i in range(lo, hi)]


def upgrade_finding(
    id: str, severity: str, title: str, evidence: Any, advice: str
) -> dict[str, Any]:
    if severity not in _RANK:
        raise ValueError(f"unknown severity {severity!r}")
    return {
        "id": id,
        "severity": severity,
        "title": title,
        "evidence": evidence,
        "advice": advice,
    }


# ---------------------------------------------------------------------------
# Status sample (per-second rates between two SHOW GLOBAL STATUS snapshots)

SAMPLE_MISS_RATIO_PCT = 1.0
SAMPLE_MISS_MIN_REQUESTS = 1000  # fewer buffer pool read requests than this say nothing
SAMPLE_TMP_DISK_PER_S = 1.0
SAMPLE_THREADS_RUNNING = 32


def status_sample_findings(sample: dict[str, Any]) -> list[Finding]:
    """Findings for the interval measured by tools.status_sample. Pure."""
    out: list[Finding] = []
    rates = sample.get("rates_per_second") or {}
    bp = sample.get("buffer_pool") or {}
    resets = sample.get("counter_resets") or []
    if resets:
        why = (
            "the server restarted"
            if sample.get("server_restarted")
            else "FLUSH STATUS or a restart reset them"
        )
        out.append(
            make_finding(
                "sample_counter_reset",
                "info",
                "status",
                "Status counters were reset during the sample",
                f"{len(resets)} counter(s) went backwards ({', '.join(resets[:6])}"
                f"{', ...' if len(resets) > 6 else ''}): {why}. Their rates are reported as null.",
                "Run status_sample again to get a clean interval.",
            )
        )
    miss = _to_float(bp.get("miss_ratio_pct"))
    if (
        miss is not None
        and miss > SAMPLE_MISS_RATIO_PCT
        and (_to_float(bp.get("read_requests_in_interval")) or 0) >= SAMPLE_MISS_MIN_REQUESTS
    ):
        out.append(
            make_finding(
                "sample_buffer_pool_misses",
                "warning",
                "innodb",
                "Buffer pool miss ratio is high right now",
                f"{miss:.2f}% of buffer pool read requests went to disk during the interval "
                f"(threshold {SAMPLE_MISS_RATIO_PCT:g}%).",
                "Check whether the working set fits innodb_buffer_pool_size; look for scans in "
                "query_review.",
            )
        )
    tmp = _to_float(rates.get("Created_tmp_disk_tables"))
    if tmp is not None and tmp > SAMPLE_TMP_DISK_PER_S:
        out.append(
            make_finding(
                "sample_tmp_disk_tables",
                "warning",
                "queries",
                "On-disk temporary tables are being created",
                f"{tmp:.1f} tables/s went to disk during the interval "
                f"(threshold {SAMPLE_TMP_DISK_PER_S:g}/s).",
                "Find the statements with query_review (tmp_disk_tables) and check "
                "tmp_table_size / max_heap_table_size.",
            )
        )
    running = _to_float((sample.get("gauges") or {}).get("Threads_running"))
    if running is not None and running > SAMPLE_THREADS_RUNNING:
        out.append(
            make_finding(
                "sample_threads_running",
                "warning",
                "connections",
                "Many threads are running at once",
                f"Threads_running = {running:.0f} at the end of the interval "
                f"(threshold {SAMPLE_THREADS_RUNNING}).",
                "Look at processlist and lock_waits for a pile-up behind a lock or a slow query.",
            )
        )
    aborted = _to_float(rates.get("Aborted_connects"))
    if aborted is not None and aborted > 0:
        out.append(
            make_finding(
                "sample_aborted_connects",
                "warning",
                "connections",
                "Connection attempts are failing",
                f"{aborted:.2f} aborted connects/s during the interval.",
                "Check for wrong credentials, a port scanner, SSL errors or connect_timeout "
                "problems (error_log, connection_summary).",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Cluster (Group Replication / Galera)

CLUSTER_MIN_MEMBERS = 3
APPLIER_QUEUE_LIMIT = 100
GALERA_FLOW_CONTROL_PAUSED = 0.1
GALERA_RECV_QUEUE_AVG = 10.0


def cluster_findings(cluster: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from tools.cluster_status. Pure."""
    reason = _unavailable_reason(cluster)
    if reason:
        skipped.append(_skipped("cluster", reason))
        return []
    for key, msg in (cluster.get("errors") or {}).items():
        skipped.append(_skipped(f"cluster.{key}", msg))
    kind = cluster.get("type")
    out: list[Finding] = []
    if kind == "group_replication":
        members = cluster.get("members") or []
        for m in members:
            state = str(m.get("state") or "").upper()
            if state != "ONLINE":
                label = f"{m.get('host')}:{m.get('port')}"
                out.append(
                    make_finding(
                        "cluster_member_not_online",
                        "warning" if state == "RECOVERING" else "critical",
                        "cluster",
                        "Group Replication member is not ONLINE",
                        f"Member {label} is {state or 'in an unknown state'}.",
                        "RECOVERING members are catching up; for UNREACHABLE, ERROR or OFFLINE "
                        "check the member's error log and network.",
                    )
                )
        if members and len(members) < CLUSTER_MIN_MEMBERS:
            out.append(_few_members(len(members), "Group Replication"))
        names = {m.get("id"): f"{m.get('host')}:{m.get('port')}" for m in members}
        for st in cluster.get("stats") or []:
            who = names.get(st.get("member_id")) or st.get("member_id") or "member"
            for key, label in (
                ("remote_applier_queue", "remote applier queue"),
                ("transactions_in_queue", "certification queue"),
            ):
                depth = _to_float(st.get(key)) or 0
                if depth > APPLIER_QUEUE_LIMIT:
                    out.append(
                        make_finding(
                            "cluster_applier_queue",
                            "warning",
                            "cluster",
                            "Group Replication queue is growing",
                            f"{who}: {depth:.0f} transactions in the {label} "
                            f"(limit {APPLIER_QUEUE_LIMIT}).",
                            "The member applies slower than the group commits: check disk and "
                            "replica_parallel_workers, and flow control settings.",
                        )
                    )
    elif kind == "galera":
        if str(cluster.get("cluster_status")) != "Primary":
            out.append(
                make_finding(
                    "cluster_not_primary",
                    "critical",
                    "cluster",
                    "Galera node is not in the Primary component",
                    f"wsrep_cluster_status = {cluster.get('cluster_status')}: the node refuses "
                    "queries when it has lost quorum.",
                    "Check network between nodes; bootstrap only the node with the highest seqno.",
                )
            )
        if cluster.get("ready") is False:
            out.append(
                make_finding(
                    "cluster_not_ready",
                    "critical",
                    "cluster",
                    "Galera node is not ready (wsrep_ready OFF)",
                    "The node cannot accept queries (wsrep_ready = OFF, "
                    f"state {cluster.get('local_state_comment')}).",
                    "Wait for the node to reach Synced, or check the Galera log for the cause.",
                )
            )
        size = _to_float(cluster.get("cluster_size"))
        if size is not None and 0 < size < CLUSTER_MIN_MEMBERS:
            out.append(_few_members(int(size), "Galera"))
        paused = _to_float(cluster.get("flow_control_paused"))
        if paused is not None and paused > GALERA_FLOW_CONTROL_PAUSED:
            out.append(
                make_finding(
                    "cluster_flow_control",
                    "warning",
                    "cluster",
                    "Galera flow control is pausing writes",
                    f"wsrep_flow_control_paused = {paused:.2f} (threshold "
                    f"{GALERA_FLOW_CONTROL_PAUSED:g}): the cluster spent that fraction of time "
                    "paused by a slow node.",
                    "Find the slowest node (wsrep_local_recv_queue_avg) and raise "
                    "wsrep_slave_threads or fix its disk.",
                )
            )
        recv = _to_float(cluster.get("local_recv_queue_avg"))
        if recv is not None and recv > GALERA_RECV_QUEUE_AVG:
            out.append(
                make_finding(
                    "cluster_recv_queue",
                    "warning",
                    "cluster",
                    "Galera receive queue is long",
                    f"wsrep_local_recv_queue_avg = {recv:.1f} (threshold "
                    f"{GALERA_RECV_QUEUE_AVG:g}): this node applies writesets slower than it "
                    "receives them.",
                    "Raise wsrep_slave_threads and check disk latency on this node.",
                )
            )
    return out


def _few_members(count: int, what: str) -> Finding:
    return make_finding(
        "cluster_few_members",
        "warning",
        "cluster",
        f"{what} has fewer than {CLUSTER_MIN_MEMBERS} members",
        f"Only {count} member(s): the group cannot lose a node and keep quorum.",
        f"Run at least {CLUSTER_MIN_MEMBERS} members (an odd number) for fault tolerance.",
    )


# ---------------------------------------------------------------------------
# Binary log disk usage

BINLOG_TOTAL_BYTES_LIMIT = 50 * GIB
BINLOG_VS_BUFFER_POOL = 2.0
BINLOG_VS_BUFFER_POOL_FLOOR = 10 * GIB  # a tiny buffer pool must not make small logs "large"
BINLOG_FILE_COUNT_LIMIT = 1000


def _retention_seconds(variables: dict[str, Any]) -> float | None:
    """Binlog retention in seconds; None when unknown, 0 when logs are never purged."""
    seconds = _to_float(variables.get("binlog_expire_logs_seconds"))
    days = _to_float(variables.get("expire_logs_days"))
    if seconds is None and days is None:
        return None
    return seconds if seconds else (days or 0.0) * 86400


def binlog_findings(rep: dict[str, Any]) -> list[Finding]:
    """Binlog size, file count and retention-vs-lag findings from replication_status. Pure."""
    bf = rep.get("binlog_files")
    if not isinstance(bf, dict) or bf.get("available") is not True:
        return []
    out: list[Finding] = []
    variables = rep.get("variables") or {}
    total = _to_float(bf.get("total_bytes")) or 0.0
    count = int(_to_float(bf.get("count")) or 0)
    pool = _to_float(variables.get("innodb_buffer_pool_size"))
    reason = None
    if total > BINLOG_TOTAL_BYTES_LIMIT:
        reason = f"above {BINLOG_TOTAL_BYTES_LIMIT // GIB} GiB"
    elif pool and total > BINLOG_VS_BUFFER_POOL * pool and total > BINLOG_VS_BUFFER_POOL_FLOOR:
        reason = f"more than {BINLOG_VS_BUFFER_POOL:g}x innodb_buffer_pool_size"
    if reason:
        out.append(
            make_finding(
                "binlog_disk_usage",
                "warning",
                "storage",
                "Binary logs use a lot of disk",
                f"{count} binlog file(s) hold {_mib(total)} ({reason}).",
                "Lower binlog_expire_logs_seconds, or find the replica or backup that needs the "
                "old files; PURGE BINARY LOGS only after checking replicas have read them.",
            )
        )
    if count > BINLOG_FILE_COUNT_LIMIT:
        out.append(
            make_finding(
                "binlog_file_count",
                "warning",
                "storage",
                "Very many binary log files",
                f"{count} binlog files (limit {BINLOG_FILE_COUNT_LIMIT}).",
                "Raise max_binlog_size or shorten retention; many files slow SHOW BINARY LOGS "
                "and purge.",
            )
        )
    replicas = (rep.get("connected_replicas") or {}).get("replicas")
    retention = _retention_seconds(variables)
    channels = ((rep.get("replica") or {}).get("channels")) or []
    lags = [v for c in channels if isinstance(c, dict) and (v := _to_float(c.get("lag_seconds")))]
    if replicas and retention and lags and retention < 2 * max(lags):
        out.append(
            make_finding(
                "binlog_retention_vs_lag",
                "warning",
                "replication",
                "Binary log retention is short compared with replica lag",
                f"Retention is {retention:.0f}s while the observed lag is {max(lags):.0f}s and "
                f"{len(replicas)} replica(s) are connected: a replica can lose its position "
                "when the source purges.",
                "Keep retention well above the worst lag (several times larger).",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Account privileges (SHOW GRANTS) and instrumentation readiness


def _skip_quoted(text: str, i: int) -> int:
    """Index just after the quoted string that starts at text[i]."""
    quote, n, j = text[i], len(text), i + 1
    while j < n:
        c = text[j]
        if c == "\\" and quote != "`":
            j += 2
            continue
        if c == quote:
            if j + 1 < n and text[j + 1] == quote:
                j += 2
                continue
            return j + 1
        j += 1
    return n


def _find_top(text: str, needle: str, start: int = 0) -> int:
    """Index of needle outside quotes and parentheses (case-insensitive), or -1."""
    depth, i, n, up = 0, start, len(text), needle.upper()
    while i < n:
        c = text[i]
        if c in "'\"`":
            i = _skip_quoted(text, i)
            continue
        if c == "(":
            depth += 1
        elif c == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and text[i : i + len(up)].upper() == up:
            return i
        i += 1
    return -1


def _split_top(text: str, sep: str) -> list[str]:
    parts, last, i = [], 0, 0
    while True:
        i = _find_top(text, sep, i)
        if i < 0:
            break
        parts.append(text[last:i])
        i += len(sep)
        last = i
    parts.append(text[last:])
    return parts


def _unquote(token: str) -> str:
    t = token.strip()
    if len(t) >= 2 and t[0] in "'\"`" and t[-1] == t[0]:
        q, body = t[0], t[1:-1]
        body = body.replace(q * 2, q)
        if q != "`":
            body = re.sub(r"\\(.)", r"\1", body)
        return body
    return t


def _norm_priv(name: str) -> str:
    return " ".join(name.upper().replace("_", " ").split())


def _parse_object(raw: str) -> dict[str, Any]:
    o = raw.strip()
    kind = "table"
    for word in ("TABLE", "FUNCTION", "PROCEDURE"):
        if o.upper().startswith(word + " "):
            o, kind = o[len(word) + 1 :].strip(), word.lower()
            break
    if _find_top(o, "@") >= 0:
        return {"on": raw.strip(), "scope": "proxy", "schema": None, "table": None}
    parts = _split_top(o, ".")
    if len(parts) != 2:
        return {"on": raw.strip(), "scope": "other", "schema": None, "table": None}
    rs, rt = parts[0].strip(), parts[1].strip()
    schema = None if rs == "*" else _unquote(rs).replace("\\_", "_").replace("\\%", "%")
    table = None if rt == "*" else _unquote(rt)
    if rs == "*" and rt == "*":
        scope = "global"
    elif table is None:
        scope = "schema"
    else:
        scope = "routine" if kind in ("function", "procedure") else "table"
    return {"on": raw.strip(), "scope": scope, "schema": schema, "table": table}


_QUOTED_RE = re.compile(r"'(?:[^'\\]|\\.|'')*'|`(?:[^`]|``)*`|\"(?:[^\"\\]|\\.|\"\")*\"")


def parse_grants(lines: Iterable[str]) -> dict[str, Any]:
    """Parse SHOW GRANTS statements (MySQL 5.7/8, MariaDB incl. roles). Pure.

    Returns {"grants": [{privileges, norm, on, scope, schema, table, grant_option}],
    "roles": [...]}.
    """
    grants: list[dict[str, Any]] = []
    roles: list[str] = []
    for line in lines:
        text = str(line).strip()
        if text[:6].upper() != "GRANT ":
            continue
        body = text[5:]  # keeps the leading space so " ON " / " TO " match at the start
        on_idx, to_idx = _find_top(body, " ON "), _find_top(body, " TO ")
        if on_idx < 0 or 0 <= to_idx < on_idx:
            if to_idx >= 0:  # GRANT role[, role] TO user: a role membership
                for part in _split_top(body[:to_idx], ","):
                    name = _unquote(_split_top(part.strip(), "@")[0])
                    if name:
                        roles.append(name)
            continue
        privs = [p.strip() for p in _split_top(body[:on_idx], ",") if p.strip()]
        rest_all = body[on_idx + 4 :]
        to2 = _find_top(rest_all, " TO ")
        obj = rest_all[:to2] if to2 >= 0 else rest_all
        tail = rest_all[to2:] if to2 >= 0 else ""
        unquoted = _QUOTED_RE.sub("", tail)
        names = [re.sub(r"\s*\(.*\)\s*$", "", p) for p in privs]
        grants.append(
            {
                "privileges": [" ".join(n.upper().split()) for n in names],
                "norm": [_norm_priv(n) for n in names],
                "columns": any("(" in p for p in privs),
                "grant_option": "WITH GRANT OPTION" in unquoted.upper(),
                **_parse_object(obj),
            }
        )
    return {"grants": grants, "roles": roles}


_EXCESS_PRIVS = frozenset(
    {
        "ALL PRIVILEGES",
        "ALL",
        "SUPER",
        "INSERT",
        "UPDATE",
        "DELETE",
        "DROP",
        "ALTER",
        "CREATE",
        "FILE",
        "SHUTDOWN",
        "GRANT OPTION",
        "CREATE USER",
        "CREATE ROUTINE",
        "ALTER ROUTINE",
        "CREATE VIEW",
        "TRIGGER",
        "EVENT",
        "SET USER",
        "PROXY",
    }
)

# (label, privilege names that satisfy it, tools that degrade without it)
RECOMMENDED_GRANTS: tuple[tuple[str, frozenset[str], tuple[str, ...]], ...] = (
    (
        "PROCESS",
        frozenset({"PROCESS"}),
        (
            "processlist",
            "connection_summary",
            "long_transactions",
            "innodb_status",
            "innodb_metrics",
        ),
    ),
    (
        "REPLICATION CLIENT",
        frozenset({"REPLICATION CLIENT", "BINLOG MONITOR"}),
        ("replication_status", "health_check"),
    ),
)
_PERF_SCHEMA_TOOLS = (
    "top_queries",
    "query_review",
    "explain_digest",
    "io_hotspots",
    "memory_usage",
    "lock_waits",
    "unused_indexes",
)
_ALL = frozenset({"ALL PRIVILEGES", "ALL"})


def _covers(g: dict[str, Any], names: frozenset[str]) -> bool:
    return bool(set(g["norm"]) & (names | _ALL))


def _has_select(grants: list[dict[str, Any]], schema: str, table: str | None = None) -> bool:
    for g in grants:
        if not _covers(g, frozenset({"SELECT"})):
            continue
        if g["scope"] == "global":
            return True
        same_schema = (g["schema"] or "").lower() == schema
        if g["scope"] == "schema" and same_schema:
            return True
        if g["scope"] == "table" and same_schema and table and (g["table"] or "").lower() == table:
            return True
    return False


def assess_grants(grants: list[dict[str, Any]], info: ServerInfo) -> dict[str, Any]:
    """Excess (beyond monitoring) and missing recommended privileges. Pure."""
    excess: list[dict[str, str]] = []
    for g in grants:
        flagged = [
            p
            for p, n in zip(g["privileges"], g["norm"], strict=True)
            if n in _EXCESS_PRIVS or n.endswith(" ADMIN")
        ]
        if g["grant_option"]:
            flagged.append("GRANT OPTION")
        for p in flagged:
            excess.append({"privilege": p, "on": g["on"], "scope": g["scope"]})
    missing: list[dict[str, Any]] = []
    for label, names, tools_ in RECOMMENDED_GRANTS:
        if not any(g["scope"] == "global" and _covers(g, names) for g in grants):
            missing.append({"grant": label, "degrades": list(tools_)})
    if info.is_mariadb and info.at_least(10, 5, 1):
        names = frozenset({"SLAVE MONITOR", "REPLICA MONITOR"})
        if not any(g["scope"] == "global" and _covers(g, names) for g in grants):
            missing.append({"grant": "SLAVE MONITOR", "degrades": ["replication_status"]})
    if not _has_select(grants, "performance_schema"):
        missing.append(
            {"grant": "SELECT ON performance_schema.*", "degrades": list(_PERF_SCHEMA_TOOLS)}
        )
    if not _has_select(grants, "mysql", "user"):
        missing.append({"grant": "SELECT ON mysql.user", "degrades": ["users", "health_check"]})
    return {"excess": excess, "missing": missing}


def grant_findings(assessment: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    excess = assessment.get("excess") or []
    if excess:
        shown = sorted({f"{e['privilege']} on {e['on']}" for e in excess})
        out.append(
            make_finding(
                "access_excess_privileges",
                "critical",
                "security",
                "Monitoring account has privileges beyond monitoring",
                f"{len(shown)} grant(s) allow writes or administration: "
                f"{'; '.join(shown[:8])}{'; ...' if len(shown) > 8 else ''}.",
                "Connect with an account that only has SELECT, PROCESS and REPLICATION CLIENT "
                "(see the README); a leaked MCP session should not be able to change data.",
            )
        )
    missing = assessment.get("missing") or []
    if missing:
        parts = [f"{m['grant']} ({', '.join(m['degrades'][:4])})" for m in missing]
        out.append(
            make_finding(
                "access_missing_grants",
                "warning",
                "security",
                "Monitoring account lacks recommended grants",
                "Missing: " + "; ".join(parts) + ". These tools will report partial data.",
                "GRANT the missing privileges to the monitoring account.",
            )
        )
    return out


CONSUMER_NEEDS: dict[str, tuple[str, ...]] = {
    "statements_digest": ("query_review", "top_queries", "explain_digest"),
    "global_instrumentation": ("io_hotspots", "memory_usage", "lock_waits"),
    "thread_instrumentation": ("memory_usage",),
}
INSTRUMENT_NEEDS: dict[str, tuple[str, ...]] = {
    "wait/lock/metadata/sql/mdl": ("lock_waits",),
    "wait/io/table/sql/handler": ("io_hotspots",),
    "wait/io/file/innodb/innodb_data_file": ("io_hotspots",),
    "statement/sql/select": ("query_review", "top_queries"),
}


def instrumentation_findings(instr: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    if instr.get("performance_schema") is False:
        out.append(
            make_finding(
                "instrumentation_perf_schema_off",
                "warning",
                "observability",
                "performance_schema is OFF",
                "query_review, io_hotspots, memory_usage, lock_waits and top_queries have no data.",
                "Set performance_schema = ON in the server config and restart.",
            )
        )
        return out
    parts: list[str] = []
    for kind in ("consumers_disabled", "instruments_disabled"):
        for item in instr.get(kind) or []:
            parts.append(f"{item['name']} ({', '.join(item['needed_by'])})")
    mem = instr.get("memory_instruments") or {}
    if mem and not mem.get("enabled"):
        parts.append("memory/% instruments (memory_usage)")
    if parts:
        out.append(
            make_finding(
                "instrumentation_disabled",
                "info",
                "observability",
                "Some performance_schema instrumentation is disabled",
                "Disabled: " + "; ".join(parts) + ".",
                "UPDATE performance_schema.setup_consumers / setup_instruments SET ENABLED = "
                "'YES' (or set the matching performance-schema-* options at startup).",
            )
        )
    session = instr.get("session") or {}
    if session.get("read_only_transaction") is False:
        out.append(
            make_finding(
                "session_not_read_only",
                "warning",
                "security",
                "Session is not in read-only transaction mode",
                "SET SESSION TRANSACTION READ ONLY did not take effect on this connection.",
                "Use an account with only monitoring privileges; the server does not rely on "
                "this setting alone.",
            )
        )
    return out


CLIENT_ERRORS_WARNING_PCT = 80.0  # a host this close to max_connect_errors gets blocked soon
CLIENT_DOMINANT_SHARE_PCT = 50.0  # one account holding more than this share of connections ...
CLIENT_DOMINANT_MIN_CONNECTIONS = 10  # ... when at least this many are open


def client_findings(ca: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from client_activity(): blocked hosts, hosts near max_connect_errors, a
    single account holding most connections. Pure. Missing sources go to ``skipped``."""
    reason = _unavailable_reason(ca)
    if reason:
        skipped.append(_skipped("clients", reason))
        return []
    for item in ca.get("skipped_checks") or []:
        skipped.append(_skipped(f"clients.{item.get('check')}", str(item.get("reason"))))
    out: list[Finding] = []
    max_errors = _to_float(ca.get("max_connect_errors"))
    blocked: list[str] = []
    near: list[str] = []
    for h in ca.get("hosts") or []:
        label = str(h.get("ip") or h.get("host") or "?")
        errors = _to_float(h.get("connect_errors")) or 0
        if h.get("blocked"):
            blocked.append(f"{label} ({int(errors)} connect errors)")
        elif max_errors and errors >= max_errors * CLIENT_ERRORS_WARNING_PCT / 100.0:
            near.append(f"{label} ({int(errors)} of {int(max_errors)})")
    if blocked:
        out.append(
            make_finding(
                "client_host_blocked",
                "critical",
                "connections",
                f"{len(blocked)} client host(s) blocked by max_connect_errors",
                "Blocked: " + ", ".join(blocked[:10]) + ".",
                "Find why connections from these hosts fail (network checks, bad credentials, "
                "load balancer health probes). An operator can run FLUSH HOSTS or raise "
                "max_connect_errors; this server never does either.",
            )
        )
    if near:
        out.append(
            make_finding(
                "client_host_near_block",
                "warning",
                "connections",
                f"{len(near)} client host(s) within {100 - int(CLIENT_ERRORS_WARNING_PCT)}% of "
                "max_connect_errors",
                "Near the limit: " + ", ".join(near[:10]) + ".",
                "Find the failing connection attempts before the host is blocked "
                "(Connection_errors_*, Aborted_connects, the error log).",
            )
        )
    total = _to_float(ca.get("total_current_connections")) or 0
    if total >= CLIENT_DOMINANT_MIN_CONNECTIONS:
        top = max(
            ca.get("accounts") or [{}], key=lambda a: _to_float(a.get("current_connections")) or 0
        )
        cur = _to_float(top.get("current_connections")) or 0
        if cur / total * 100.0 > CLIENT_DOMINANT_SHARE_PCT:
            out.append(
                make_finding(
                    "client_account_dominant",
                    "info",
                    "connections",
                    f"Account {top.get('user')}@{top.get('host')} holds "
                    f"{cur / total * 100:.0f}% of the connections",
                    f"{int(cur)} of {int(total)} open connections belong to one account.",
                    "Check that this application uses a connection pool of a sensible size and "
                    "that other clients are not starved of max_connections.",
                )
            )
    return out


def evaluate_health(inputs: dict[str, Any]) -> dict[str, Any]:
    """Build the ranked health report from gathered inputs. Pure.

    Every key is optional; a missing key means that check was not run. A value shaped
    ``{"available": False, "reason": ...}`` moves the check to ``skipped_checks``.
    Keys: server, info, variables, status, user_data_bytes, replication, innodb, long_transactions,
    lock_waits, ddl, deadlock, users, cluster, access, error_log, query_review, clients,
    skipped_checks.
    """
    skipped: list[dict[str, str]] = list(inputs.get("skipped_checks") or [])
    findings: list[Finding] = []
    variables = inputs.get("variables") or {}

    if inputs.get("status") is not None:
        findings += status_findings(inputs["status"], variables)
    if inputs.get("info") is not None and variables:
        role = inputs.get("role")
        if role is None and inputs.get("replication") is not None:
            if _unavailable_reason(inputs["replication"]) is None:
                role = role_from_replication(inputs["replication"], variables)
                if role["replica"] is None:
                    skipped.append(
                        _skipped(
                            "config_review.replication_role",
                            "replica role could not be read; replication rules partly skipped",
                        )
                    )
        findings += review_config(
            variables,
            inputs.get("status") or {},
            inputs["info"],
            inputs.get("user_data_bytes"),
            role,
        )
    if inputs.get("replication") is not None:
        findings += _replication_findings(
            inputs["replication"], skipped, float(inputs.get("heartbeat_warn_seconds") or 30.0)
        )
    if inputs.get("innodb") is not None:
        findings += innodb_findings(inputs["innodb"], skipped)
    if inputs.get("long_transactions") is not None:
        findings += _transaction_findings(inputs["long_transactions"], skipped)
    if inputs.get("lock_waits") is not None:
        findings += _lock_findings(inputs["lock_waits"], skipped)
    if inputs.get("ddl") is not None:
        findings += _ddl_findings(inputs["ddl"], skipped)
    if inputs.get("deadlock") is not None:
        findings += _deadlock_findings(inputs["deadlock"], skipped)
    if inputs.get("users") is not None:
        findings += _account_findings(inputs["users"], skipped, inputs.get("info"))
    if inputs.get("cluster") is not None:
        findings += cluster_findings(inputs["cluster"], skipped)
    if inputs.get("access") is not None:
        reason = _unavailable_reason(inputs["access"])
        if reason:
            skipped.append(_skipped("access", reason))
        else:
            findings += inputs["access"].get("findings") or []
    if inputs.get("error_log") is not None:
        findings += _error_log_findings(inputs["error_log"], skipped)
    if inputs.get("query_review") is not None:
        findings += _query_review_health(inputs["query_review"], findings, skipped)
    if inputs.get("schema_columns") is not None:
        findings += fk_mismatch_findings(inputs["schema_columns"], skipped)
    if inputs.get("clients") is not None:
        findings += client_findings(inputs["clients"], skipped)
    if variables.get("performance_schema") is not None and not _is_on(
        variables["performance_schema"]
    ):
        findings.append(
            make_finding(
                "perf_schema_off",
                "info",
                "observability",
                "performance_schema is OFF",
                "top_queries, unused_indexes, explain_digest and metadata lock checks are "
                "unavailable.",
                "Set performance_schema = ON in the server config and restart.",
            )
        )

    best: dict[str, Finding] = {}  # one finding per (id, title); keep the most severe
    for f in findings:
        key = f"{f['id']}|{f['title']}"
        if key not in best or _RANK[f["severity"]] < _RANK[best[key]["severity"]]:
            best[key] = f
    ranked = sort_findings(best.values())
    counts = counts_by_severity(ranked)
    overall = "critical" if counts["critical"] else "warning" if counts["warning"] else "ok"
    return {
        "overall": overall,
        "counts_by_severity": counts,
        "findings": ranked,
        "skipped_checks": skipped,
        "server": inputs.get("server") or {},
    }


# ---------------------------------------------------------------------------
# Memory estimate (worst case from global variables)

PER_CONNECTION_BUFFERS = (
    "sort_buffer_size",
    "join_buffer_size",
    "read_buffer_size",
    "read_rnd_buffer_size",
    "thread_stack",
    "binlog_cache_size",
)
GLOBAL_BUFFERS = ("innodb_buffer_pool_size", "key_buffer_size", "innodb_log_buffer_size")
MEMORY_VARIABLES = (
    *GLOBAL_BUFFERS,
    "max_connections",
    *PER_CONNECTION_BUFFERS,
    "tmp_table_size",
)
MEMORY_FORMULA = (
    "innodb_buffer_pool_size + key_buffer_size + innodb_log_buffer_size + max_connections * "
    "(sort_buffer_size + join_buffer_size + read_buffer_size + read_rnd_buffer_size + "
    "thread_stack + binlog_cache_size) + tmp_table_size"
)


def memory_estimate(variables: dict[str, Any]) -> dict[str, Any] | None:
    """Worst-case memory from global variables. Pure. None when nothing could be computed.

    An upper bound: per-connection buffers are allocated on demand and the formula counts one
    tmp_table_size only. Variables the server does not have count as 0 and are listed in
    ``missing_variables``.
    """
    values = {n: _to_float(variables.get(n)) for n in MEMORY_VARIABLES}
    missing = [n for n, v in values.items() if v is None]
    if len(missing) == len(MEMORY_VARIABLES):
        return None

    def v(name: str) -> int:
        return int(values[name] or 0)

    buffers = sum(v(n) for n in GLOBAL_BUFFERS)
    per_conn = sum(v(n) for n in PER_CONNECTION_BUFFERS)
    max_conn = v("max_connections")
    total = buffers + max_conn * per_conn + v("tmp_table_size")
    return {
        "kind": "upper bound (worst case, not a prediction; installed RAM is unknown)",
        "formula": MEMORY_FORMULA,
        "global_buffers_bytes": buffers,
        "max_connections": max_conn,
        "per_connection_bytes": per_conn,
        "per_connection_total_bytes": max_conn * per_conn,
        "tmp_table_size_bytes": v("tmp_table_size"),
        "total_upper_bound_bytes": total,
        "missing_variables": missing,
    }


# ---------------------------------------------------------------------------
# Error log findings (feeds health_check)

CRITICAL_ERROR_CODES = {
    "MY-013183": "InnoDB assertion failure",
    "MY-012574": "InnoDB corruption",
}
ERROR_LOG_WINDOW_MINUTES = 60
_ERROR_PRIORITIES = {"System", "Error"}


def _error_log_findings(el: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    reason = _unavailable_reason(el)
    if reason:
        skipped.append(_skipped("error_log", reason))
        return []
    entries = [e for e in el.get("entries") or [] if e.get("prio") in _ERROR_PRIORITIES]
    if not entries:
        return []
    codes: dict[str, int] = defaultdict(int)
    for e in entries:
        codes[str(e.get("error_code") or "unknown")] += 1
    top = sorted(codes.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    top_text = ", ".join(f"{code} x{n}" for code, n in top)
    out: list[Finding] = []
    critical = sorted(c for c in codes if c in CRITICAL_ERROR_CODES)
    if critical:
        what = ", ".join(f"{c} ({CRITICAL_ERROR_CODES[c]})" for c in critical)
        out.append(
            make_finding(
                "error_log_critical",
                "critical",
                "errors",
                "Serious errors in the MySQL error log",
                f"Seen in the last {ERROR_LOG_WINDOW_MINUTES} minutes: {what}.",
                "Run error_log with min_priority='Error' and check the host and storage; "
                "plan a restore or failover if corruption is confirmed.",
            )
        )
    out.append(
        make_finding(
            "error_log_errors",
            "warning",
            "errors",
            f"{len(entries)} error-priority entries in the error log in the last "
            f"{ERROR_LOG_WINDOW_MINUTES} minutes",
            f"Top error codes: {top_text}.",
            "Run error_log to read the messages.",
        )
    )
    return out


# ---------------------------------------------------------------------------
# Query review: digest-level workload findings

NO_INDEX_MIN_EXEC = 100
NO_INDEX_RATIO = 0.5
ROWS_PER_SENT_LIMIT = 1000
ROWS_PER_SENT_MIN_EXEC = 50
TMP_DISK_RATIO = 0.5
RATIO_MIN_EXEC = 10  # tmp-disk and error ratios need a few executions to mean anything
SORT_MERGE_MIN_EXEC = 100  # "hot digest"
ERROR_RATIO = 0.01
DOMINANT_SHARE = 0.4
QUERY_REVIEW_SKIP_SCHEMAS = frozenset({"performance_schema", "mysql", "sys", "information_schema"})
QUERY_REVIEW_TEXT_MAX = 300


def _digest_finding(
    row: dict[str, Any], rule: str, severity: str, title: str, detail: str
) -> dict[str, Any]:
    digest = str(row.get("digest") or "")
    text = str(row.get("query") or "")
    if len(text) > QUERY_REVIEW_TEXT_MAX:
        text = text[:QUERY_REVIEW_TEXT_MAX] + "..."
    return {
        "id": f"query_{rule}",
        "rule": rule,
        "severity": severity,
        "area": "queries",
        "title": title,
        "detail": detail,
        "digest": digest,
        "db": row.get("db"),
        "query": text,
        "recommendation": f"Run explain_digest('{digest}') to see the plan.",
    }


def review_digests(rows: Sequence[dict[str, Any]], limit: int = 20) -> list[dict[str, Any]]:
    """Rank workload findings over events_statements_summary_by_digest rows. Pure.

    ``rows`` use the keys top_queries returns (db, digest, query, exec_count, total_latency_s,
    rows_examined, rows_sent, no_index_used, tmp_disk_tables, sort_merge_passes, errors).
    Digests of system schemas are ignored. Sorted by severity, then by total latency.
    """
    user_rows = [r for r in rows if str(r.get("db") or "").lower() not in QUERY_REVIEW_SKIP_SCHEMAS]
    total = sum(_to_float(r.get("total_latency_s")) or 0.0 for r in user_rows)
    found: list[tuple[float, dict[str, Any]]] = []
    for r in user_rows:
        n = _to_float(r.get("exec_count")) or 0.0
        latency = _to_float(r.get("total_latency_s")) or 0.0
        no_index = _to_float(r.get("no_index_used")) or 0.0
        examined = _to_float(r.get("rows_examined")) or 0.0
        sent = _to_float(r.get("rows_sent")) or 0.0
        tmp_disk = _to_float(r.get("tmp_disk_tables")) or 0.0
        merge = _to_float(r.get("sort_merge_passes")) or 0.0
        errors = _to_float(r.get("errors")) or 0.0
        hits: list[dict[str, Any]] = []
        if n >= NO_INDEX_MIN_EXEC and no_index / n > NO_INDEX_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "no_index_used",
                    "warning",
                    "Statement runs without a usable index",
                    f"{no_index / n:.0%} of {int(n)} executions used no index.",
                )
            )
        if n >= ROWS_PER_SENT_MIN_EXEC and sent > 0 and examined / sent > ROWS_PER_SENT_LIMIT:
            hits.append(
                _digest_finding(
                    r,
                    "rows_examined_per_sent",
                    "warning",
                    "Statement examines far more rows than it returns",
                    f"{examined / sent:.0f} rows examined per row sent over {int(n)} executions.",
                )
            )
        if n >= RATIO_MIN_EXEC and tmp_disk / n > TMP_DISK_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "tmp_disk_tables",
                    "warning",
                    "Statement spills temporary tables to disk",
                    f"{tmp_disk / n:.1f} on-disk temporary tables per execution "
                    f"({int(n)} executions).",
                )
            )
        if n >= SORT_MERGE_MIN_EXEC and merge > 0:
            hits.append(
                _digest_finding(
                    r,
                    "sort_merge_passes",
                    "info",
                    "Statement sorts need merge passes",
                    f"{int(merge)} sort merge passes over {int(n)} executions.",
                )
            )
        if n >= RATIO_MIN_EXEC and errors / n > ERROR_RATIO:
            hits.append(
                _digest_finding(
                    r,
                    "errors",
                    "warning",
                    "Statement fails often",
                    f"{errors / n:.1%} of {int(n)} executions returned an error.",
                )
            )
        if total > 0 and latency / total > DOMINANT_SHARE:
            hits.append(
                _digest_finding(
                    r,
                    "dominant_statement",
                    "info",
                    "Dominant statement",
                    f"{latency / total:.0%} of total statement time ({latency:.1f}s of "
                    f"{total:.1f}s).",
                )
            )
        found += [(latency, h) for h in hits]
    found.sort(key=lambda t: (_RANK[t[1]["severity"]], -t[0]))
    return [f for _, f in found[: max(0, int(limit))]]


_STATUS_DUPLICATES = {
    "tmp_disk_tables": "status_tmp_disk_tables",
    "no_index_used": "status_select_full_join",
}


def _query_review_health(
    qr: dict[str, Any], findings: list[Finding], skipped: list[dict[str, str]]
) -> list[Finding]:
    """Top digest findings for health_check; they replace the generic status counter findings."""
    reason = _unavailable_reason(qr)
    if reason:
        skipped.append(_skipped("query_review", reason))
        return []
    out: list[Finding] = []
    covered: set[str] = set()
    for f in (qr.get("findings") or [])[:5]:
        covered.add(str(f.get("rule")))
        digest = str(f.get("digest") or "")
        out.append(
            make_finding(
                f"{f['id']}:{digest[:16]}",
                str(f["severity"]),
                "queries",
                f"{f['title']} (digest {digest[:8]})",
                f"{f.get('detail', '')} {f.get('query', '')}".strip(),
                str(f.get("recommendation", "")),
            )
        )
    dupes = {_STATUS_DUPLICATES[r] for r in covered if r in _STATUS_DUPLICATES}
    if dupes:
        findings[:] = [f for f in findings if f["id"] not in dupes]
    return out


def query_review_thresholds() -> dict[str, Any]:
    return {
        "no_index_used": f">{NO_INDEX_RATIO:.0%} of executions, exec_count >= {NO_INDEX_MIN_EXEC}",
        "rows_examined_per_sent": f">{ROWS_PER_SENT_LIMIT}, exec_count >= {ROWS_PER_SENT_MIN_EXEC}",
        "tmp_disk_tables": f">{TMP_DISK_RATIO} per execution, exec_count >= {RATIO_MIN_EXEC}",
        "sort_merge_passes": f">0, exec_count >= {SORT_MERGE_MIN_EXEC}",
        "errors": f">{ERROR_RATIO:.0%} of executions, exec_count >= {RATIO_MIN_EXEC}",
        "dominant_statement": f">{DOMINANT_SHARE:.0%} of total latency",
    }


# ---------------------------------------------------------------------------
# index_advice: candidate indexes from EXPLAIN FORMAT=JSON (pure)

INDEX_ADVICE_MAX_COLUMNS = 5
INDEX_ADVICE_CAVEAT = (
    "Advisory only: verify with EXPLAIN after creating the index, and compare write cost and "
    "size before keeping it. This server never creates indexes."
)
_COL = r"(?:\w+\.){0,2}\w+"
_COL_RE = re.compile(rf"^{_COL}$")
_EQ_LHS = re.compile(rf"^({_COL})\s*(?:<=>|=)\s*(.+)$", re.S)
_EQ_RHS = re.compile(rf"^(.+?)\s*(?:<=>|=)\s*({_COL})$", re.S)
_RANGE_LHS = re.compile(rf"^({_COL})\s*(?:>=|<=|>|<)\s*(.+)$", re.S)
_RANGE_RHS = re.compile(rf"^(.+?)\s*(?:>=|<=|>|<)\s*({_COL})$", re.S)
_BETWEEN = re.compile(rf"^({_COL})\s+between\s+", re.I)
_IN_LIST = re.compile(rf"^({_COL})\s+in\s*\(", re.I)
_IS_NULL = re.compile(rf"^({_COL})\s+is\s+null$", re.I)
_LIKE_PREFIX = re.compile(rf"^({_COL})\s+like\s+'[^'%_]", re.I)
_ALIAS_STOP = frozenset(
    "where join inner left right cross natural straight_join on using order group limit having "
    "union for lock set window partition force use ignore outer full".split()
)
_TABLE_REF = re.compile(r"\b(?:from|join)\s+((?:\w+\.)?\w+)(?:\s+(?:as\s+)?(\w+))?", re.I)


def normalize_sql_text(text: str) -> str:
    """Digest text with backticks removed and ' . ' joined, for the light parsers below."""
    return re.sub(r"\s*\.\s*", ".", text.replace("`", ""))


def _strip_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        depth, i, n = 0, 0, len(expr)
        while i < n:
            ch = expr[i]
            if ch in "'\"":
                j = i + 1
                while j < n and expr[j] != ch:
                    j += 2 if expr[j] == "\\" else 1
                i = j + 1
                continue
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < n - 1:
                return expr
            i += 1
        expr = expr[1:-1].strip()
    return expr


def _split_top_level(expr: str, word: str) -> list[str]:
    """Split on a top-level keyword (and/or) outside parentheses and quotes; BETWEEN safe."""
    protected = re.sub(r"(\bbetween\s+\S+(?:\([^)]*\))?)\s+and\s+", "\\1 \x01 ", expr, flags=re.I)
    parts: list[str] = []
    depth, start, i, n = 0, 0, 0, len(protected)
    kw = re.compile(rf"\s+{word}\s+", re.I)
    while i < n:
        ch = protected[i]
        if ch in "'\"":
            j = i + 1
            while j < n and protected[j] != ch:
                j += 2 if protected[j] == "\\" else 1
            i = j + 1
            continue
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and ch.isspace():
            m = kw.match(protected, i)
            if m:
                parts.append(protected[start:i])
                start = i = m.end()
                continue
        i += 1
    parts.append(protected[start:])
    return [p.replace("\x01", "and").strip() for p in parts]


def split_conjuncts(condition: str | None) -> list[str]:
    """Top-level AND terms of a condition; OR terms and anything unparsable are left whole."""
    if not condition:
        return []
    out: list[str] = []
    for part in _split_top_level(_strip_parens(normalize_sql_text(condition)), "and"):
        inner = _strip_parens(part)
        pieces = _split_top_level(inner, "and")
        if len(pieces) > 1:
            out += split_conjuncts(inner)
        else:
            out.append(inner)
    return [c for c in out if c]


def _owned_column(operand: str, table: str, sole_table: bool) -> str | None:
    """Column name when ``operand`` is a plain column of ``table`` (by alias), else None."""
    operand = _strip_parens(operand)
    if not _COL_RE.match(operand) or re.match(r"^(?:\d|(?:null|true|false)$)", operand, re.I):
        return None
    parts = operand.split(".")
    if len(parts) == 1:
        return parts[0] if sole_table else None
    return parts[-1] if parts[-2].lower() == table.lower() else None


def condition_columns(
    conditions: Iterable[str | None], table: str, sole_table: bool = False
) -> dict[str, list[str]]:
    """Columns of ``table`` used in equality and range predicates (pure).

    ``eq`` holds ``col = const``, ``IN (...)``, ``IS NULL`` and joins to another table's
    column; ``range`` holds ``< <= > >= BETWEEN`` and ``LIKE 'prefix%'``. OR terms, functions
    over the column, ``<>`` and ``IS NOT NULL`` are ignored because an index cannot serve them.
    Column names are lower-cased, in order of first appearance.
    """
    eq: list[str] = []
    rng: list[str] = []

    def add(bucket: list[str], col: str | None) -> None:
        if col and col.lower() not in bucket:
            bucket.append(col.lower())

    for cond in conditions:
        for term in split_conjuncts(cond):
            if len(_split_top_level(term, "or")) > 1 or re.search(r"<>|!=", term):
                continue
            if _IS_NULL.match(term):
                add(eq, _owned_column(term.split()[0], table, sole_table))
            elif m := _IN_LIST.match(term):
                add(eq, _owned_column(m.group(1), table, sole_table))
            elif m := _BETWEEN.match(term):
                add(rng, _owned_column(m.group(1), table, sole_table))
            elif m := _LIKE_PREFIX.match(term):
                add(rng, _owned_column(m.group(1), table, sole_table))
            elif m := _EQ_LHS.match(term):
                left = _owned_column(m.group(1), table, sole_table)
                right = _owned_column(m.group(2), table, sole_table)
                if left and not right:
                    add(eq, left)
                elif not left and (m2 := _EQ_RHS.match(term)):
                    add(eq, _owned_column(m2.group(2), table, sole_table))
            elif m := _RANGE_LHS.match(term):
                left = _owned_column(m.group(1), table, sole_table)
                if left and not _owned_column(m.group(2), table, sole_table):
                    add(rng, left)
            elif m := _RANGE_RHS.match(term):
                add(rng, _owned_column(m.group(2), table, sole_table))
    return {"eq": eq, "range": rng}


def parse_order_by(sql: str | None) -> list[tuple[str | None, str]]:
    """Plain columns of the outermost ORDER BY as (qualifier, column); [] if any term is not one."""
    if not sql:
        return []
    text = normalize_sql_text(sql)
    depth, found = 0, -1
    for m in re.finditer(r"[()]|\border\s+by\b", text, re.I):
        if m.group(0) == "(":
            depth += 1
        elif m.group(0) == ")":
            depth -= 1
        elif depth == 0:
            found = m.end()
    if found < 0:
        return []
    tail = re.split(
        r"\b(?:limit|for|lock|into|procedure)\b|[)]", text[found:], maxsplit=1, flags=re.I
    )[0]
    out: list[tuple[str | None, str]] = []
    for term in tail.split(","):
        word = re.sub(r"\s+(?:asc|desc)\s*$", "", term.strip(), flags=re.I)
        if not _COL_RE.match(word):
            return []
        parts = word.split(".")
        out.append((parts[-2] if len(parts) > 1 else None, parts[-1].lower()))
    return out


def resolve_tables(
    sql: str | None, default_schema: str | None
) -> dict[str, tuple[str | None, str]]:
    """alias-or-name (lower case) -> (schema, real table) from FROM / JOIN references."""
    out: dict[str, tuple[str | None, str]] = {}
    for m in _TABLE_REF.finditer(normalize_sql_text(sql or "")):
        ref, alias = m.group(1), m.group(2)
        schema, _, name = ref.rpartition(".")
        entry = (schema or default_schema, name)
        out.setdefault(name.lower(), entry)
        if alias and alias.lower() not in _ALIAS_STOP:
            out[alias.lower()] = entry
    return out


def plan_table_nodes(plan: Any) -> list[dict[str, Any]]:
    """Table nodes of an EXPLAIN FORMAT=JSON tree (MySQL and MariaDB) with their conditions.

    Each result has ``node`` (the table dict), ``conditions`` (its attached_condition plus any
    on an enclosing join-buffer node, as MariaDB's ``block-nl-join`` carries the join
    condition) and ``refs`` (columns of other tables it is looked up by).
    """
    found: list[dict[str, Any]] = []

    def walk(node: Any, inherited: tuple[str, ...]) -> None:
        if isinstance(node, dict):
            if "table_name" in node and "access_type" in node:
                own = node.get("attached_condition")
                found.append(
                    {
                        "node": node,
                        "conditions": [*inherited, *([own] if isinstance(own, str) else [])],
                    }
                )
            carry = inherited
            cond = node.get("attached_condition")
            if isinstance(cond, str) and "table_name" not in node:
                carry = (*inherited, cond)
            for value in node.values():
                walk(value, carry)
        elif isinstance(node, list):
            for value in node:
                walk(value, inherited)

    walk(plan, ())
    return found


def _ref_columns(nodes: Sequence[dict[str, Any]], table: str) -> list[str]:
    """Columns of ``table`` that other tables are joined to (the ``ref`` of their access)."""
    cols: list[str] = []
    for entry in nodes:
        node = entry["node"]
        if str(node.get("table_name", "")).lower() == table.lower():
            continue
        for ref in node.get("ref") or []:
            parts = str(ref).split(".")
            if len(parts) >= 2 and parts[-2].lower() == table.lower():
                col = parts[-1].lower()
                if col not in cols:
                    cols.append(col)
    return cols


def _index_covering(
    columns: list[str], indexes: dict[str, dict[str, Any]]
) -> tuple[str | None, str | None]:
    """(index that starts with all columns, index that only starts with the first column)."""
    full: str | None = None
    partial: str | None = None
    for name in sorted(indexes):
        idx = indexes[name]
        if idx["type"] in ("FULLTEXT", "SPATIAL"):
            continue
        have = [c[0].lower() for c in idx["cols"]]
        if have[: len(columns)] == columns:
            full = full or name
        elif have[:1] == columns[:1]:
            partial = partial or name
    return full, partial


def suggest_for_table(
    entry: dict[str, Any],
    all_nodes: Sequence[dict[str, Any]],
    order_by: list[tuple[str | None, str]],
    sole_table: bool,
) -> dict[str, Any] | None:
    """Column order for one scanned table: equality, then range, then ORDER BY. None if empty."""
    table = str(entry["node"]["table_name"])
    cols = condition_columns(entry["conditions"], table, sole_table)
    eq = list(cols["eq"])
    for col in _ref_columns(all_nodes, table):
        if col not in eq:
            eq.append(col)
    rng = [c for c in cols["range"] if c not in eq]
    suggested = list(eq)
    if rng:
        suggested.append(rng[0])
    ordering: list[str] = []
    if order_by and all(
        (q is None and sole_table) or (q is not None and q.lower() == table.lower())
        for q, _ in order_by
    ):
        ordering = [c for _, c in order_by]
        suggested += [c for c in ordering if c not in suggested]
    if not suggested:
        return None
    parts = []
    if eq:
        parts.append(f"equality/join on {', '.join(eq)}")
    if rng:
        parts.append(f"range on {rng[0]}")
    if ordering:
        parts.append(f"ORDER BY {', '.join(ordering)}")
    notes = []
    if len(rng) > 1:
        notes.append(
            f"other range columns ({', '.join(rng[1:])}) cannot extend the key after a range column"
        )
    if rng and ordering:
        notes.append("a sort after a range column usually still needs a filesort")
    return {
        "columns": suggested[:INDEX_ADVICE_MAX_COLUMNS],
        "reason": "; ".join(parts),
        "notes": notes,
    }


HISTOGRAM_STALE_DAYS = 30


def stale_histograms(
    histograms: list[dict[str, Any]],
    now: datetime | None,
    days: int = HISTOGRAM_STALE_DAYS,
    parse: Callable[[Any], datetime | None] | None = None,
) -> list[dict[str, Any]]:
    """Histograms last built more than ``days`` days before ``now`` (pure). Histograms without a
    build time (MariaDB) are never reported: their age is unknown, not old."""
    out: list[dict[str, Any]] = []
    if now is None:
        return out
    for h in histograms:
        raw = h.get("last_updated")
        built = parse(raw) if parse else None
        if built is None:
            continue
        age = (now - built).total_seconds() / 86400
        if age > days:
            out.append(
                {
                    "table_schema": h.get("table_schema"),
                    "table_name": h.get("table_name"),
                    "column_name": h.get("column_name"),
                    "histogram_type": h.get("histogram_type"),
                    "last_updated": raw,
                    "age_days": round(age, 1),
                    "severity": "info",
                    "advice": "Rebuild with ANALYZE TABLE ... UPDATE HISTOGRAM ON <column> "
                    "if the data distribution changed (this server never runs it).",
                }
            )
    out.sort(key=lambda r: -r["age_days"])
    return out


def histogram_notes(columns: list[str], histograms: dict[str, dict[str, Any]]) -> list[str]:
    """What the optimizer histograms say about the suggested index columns (pure)."""
    notes: list[str] = []
    for col in columns:
        h = histograms.get(col.lower())
        if not h:
            continue
        kind, buckets = h.get("histogram_type"), h.get("buckets")
        if h.get("low_selectivity"):
            notes.append(
                f"Column {col} has a singleton histogram ({buckets} buckets): few distinct "
                "values, so an index on it alone is unlikely to be selective"
            )
        else:
            notes.append(
                f"Column {col} already has a {kind} histogram ({buckets} buckets): the optimizer "
                "knows its value distribution, so a scan here is not a missing-statistics problem"
            )
    return notes


def index_advice_for_plan(
    digest: str,
    schema: str | None,
    query_text: str | None,
    plan: Any,
    indexes_of: Callable[[str, str], dict[str, dict[str, Any]]],
    histogram_of: Callable[[str, str], dict[str, dict[str, Any]]] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Advice for every scanned table of one plan (pure; ``indexes_of`` reads STATISTICS,
    ``histogram_of`` returns the lower-cased column to histogram info of one table).

    Returns ``advice`` (new index suggested), ``already_indexed`` (an existing index starts with
    the suggested columns) and ``skipped`` (nothing indexable, or table not resolvable).
    """
    nodes = [e for e in plan_table_nodes(plan) if not str(e["node"]["table_name"]).startswith("<")]
    sole = len(nodes) == 1
    aliases = resolve_tables(query_text, schema)
    order_by = parse_order_by(query_text)
    out: dict[str, list[dict[str, Any]]] = {"advice": [], "already_indexed": [], "skipped": []}
    scanned = False
    for entry in nodes:
        node = entry["node"]
        access = str(node.get("access_type", ""))
        if access.upper() not in ("ALL", "INDEX") and node.get("possible_keys"):
            continue
        if access.lower() in ("system", "const"):
            continue
        scanned = True
        alias = str(node["table_name"])
        rows = node.get("rows_examined_per_scan", node.get("rows"))
        base: dict[str, Any] = {
            "digest": digest,
            "table": alias,
            "access_type": access,
            "rows_estimate": int(rows) if isinstance(rows, (int, float)) else None,
        }
        t_schema, real = aliases.get(alias.lower(), (schema, alias))
        if not t_schema:
            out["skipped"].append(
                {
                    **base,
                    "reason": "default schema of the digest is unknown, cannot look up indexes",
                }
            )
            continue
        base.update({"schema": t_schema, "table": real, "plan_alias": alias})
        suggestion = suggest_for_table(entry, nodes, order_by, sole)
        if suggestion is None:
            out["skipped"].append(
                {
                    **base,
                    "reason": "no equality, range or ORDER BY column of this table that an "
                    "index could serve (functions, OR terms or SELECT-only access)",
                }
            )
            continue
        cols = suggestion["columns"]
        full, partial = _index_covering(cols, indexes_of(t_schema, real))
        base["suggested_columns"] = cols
        base["histogram_notes"] = (
            histogram_notes(cols, histogram_of(t_schema, real)) if histogram_of else []
        )
        if full:
            out["already_indexed"].append(
                {
                    **base,
                    "existing_index": full,
                    "rationale": f"Index {full} already starts with ({', '.join(cols)}); no new "
                    "index suggested. The optimizer still scanned: check selectivity, stale "
                    "statistics (ANALYZE TABLE) and data type or collation mismatches.",
                }
            )
            continue
        rationale = suggestion["reason"] + ". " + " ".join(n + "." for n in suggestion["notes"])
        if partial:
            rationale += f" Index {partial} starts with {cols[0]} but is not selective enough."
        ident = ", ".join(f"`{c}`" for c in cols)
        name = "idx_" + "_".join(cols)[:50]
        out["advice"].append(
            {
                **base,
                "rationale": rationale.strip(),
                "advisory_ddl": (
                    f"-- advisory, not executed: CREATE INDEX `{name}` ON "
                    f"`{t_schema}`.`{real}` ({ident})"
                ),
                "caveat": INDEX_ADVICE_CAVEAT,
            }
        )
    if not scanned:
        out["skipped"].append(
            {
                "digest": digest,
                "reason": "plan has no full table or index scan (access ALL/index or no "
                "possible_keys)",
            }
        )
    return out
