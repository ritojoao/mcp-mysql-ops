"""Advisor rules: config. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from ..collectors import tls as tls_posture
from ..compat import ServerInfo, support_status
from ._core import _SKIP, GIB, Finding, Rule, _Ctx, _is_on, _mib, _to_float, make_finding
from .replication import REPLICATION_RULES, managed_binlog_hint

# ---------------------------------------------------------------------------
# Configuration review

CONFIG_VARIABLES = (
    "time_zone",
    "default_time_zone",
    "character_set_server",
    "collation_server",
    "tls_version",
    "have_ssl",
    "ssl_cipher",
    "bind_address",
    "innodb_temp_data_file_path",
    "max_heap_table_size",
    "tmp_table_size",
    "binlog_do_db",
    "binlog_ignore_db",
    "replicate_do_db",
    "replicate_ignore_db",
    "replicate_do_table",
    "replicate_ignore_table",
    "replicate_wild_do_table",
    "replicate_wild_ignore_table",
    "replicate_rewrite_db",
    "table_open_cache",
    "table_definition_cache",
    "thread_cache_size",
    "thread_handling",
    "thread_pool_size",
    "thread_pool_max_threads",
    "optimizer_switch",
    "open_files_limit",
    "query_cache_type",
    "query_cache_size",
    "local_infile",
    "skip_name_resolve",
    "secure_file_priv",
    "innodb_file_per_table",
    "transaction_isolation",
    "tx_isolation",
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
    "default_table_encryption",
    "binlog_encryption",
    "innodb_redo_log_encrypt",
    "innodb_undo_log_encrypt",
    "innodb_encrypt_tables",
    "innodb_encrypt_log",
    "encrypt_binlog",
)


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


def _version_lifecycle(c: _Ctx) -> Any:
    life = support_status(c.info)
    where = f"{c.info.flavor} {life['series']}"
    if life["status"] == "eol":
        return make_finding(
            "version_eol",
            "warning",
            "lifecycle",
            f"{where} is end of life",
            f"{c.info.raw} belongs to a series that no longer gets security fixes.",
            "Plan an upgrade to a supported LTS series (run upgrade_check for MySQL).",
        )
    if life["status"] == "innovation":
        return make_finding(
            "version_innovation",
            "info",
            "lifecycle",
            f"{where} is an innovation / short-term series",
            f"{c.info.raw} has a short support window: each release is replaced by the next one.",
            "Use the LTS series for long-lived production, or commit to upgrading with every "
            "release.",
        )
    return None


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
            managed_binlog_hint(
                c.platform,
                "Set binlog_expire_logs_seconds to at least the backup interval plus the replica "
                "lag budget (for example 604800).",
            ),
        )
    if effective < 86400:
        return make_finding(
            "binlog_retention_short",
            "warning",
            "storage",
            "Binary log retention is under one day",
            f"Binlogs are purged after {effective:.0f}s; a replica that is down for a few "
            "hours or a delayed backup restore cannot catch up.",
            managed_binlog_hint(c.platform, "Keep at least a few days of binlogs."),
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


# ---------------------------------------------------------------------------
# Cache sizing and security rule pack (status counters and variables already collected)

CACHE_RULE_MIN_UPTIME_SECONDS = 600  # rates over a shorter window mean nothing
OPENED_TABLES_PER_SECOND = 1.0  # sustained table (re)opens per second
OPENED_DEFINITIONS_PER_SECOND = 0.5
THREAD_CACHE_MISS_PCT = 1.0  # Threads_created / Connections
THREAD_CACHE_MIN_UPTIME_SECONDS = 3600
THREAD_CACHE_MIN_CONNECTIONS = 1000
DEFAULT_ISOLATION = "REPEATABLE-READ"


def _status_num(c: _Ctx, name: str) -> float | None:
    return _to_float(c.status.get(name))


def _rate(c: _Ctx, counter: str) -> float | None:
    """Per-second rate of a status counter over the server uptime, None when unknown."""
    value, uptime = _status_num(c, counter), _status_num(c, "Uptime")
    if value is None or not uptime or uptime < CACHE_RULE_MIN_UPTIME_SECONDS:
        return None
    return value / uptime


def _table_open_cache(c: _Ctx) -> Any:
    overflows = _status_num(c, "Table_open_cache_overflows")
    opened_rate = _rate(c, "Opened_tables")
    if overflows is None and opened_rate is None:
        return _SKIP
    cache = c.v.get("table_open_cache")
    if overflows and overflows > 0:
        why = f"Table_open_cache_overflows = {int(overflows)}"
    elif opened_rate is not None and opened_rate > OPENED_TABLES_PER_SECOND:
        why = f"Opened_tables grows {opened_rate:.2f}/s"
    else:
        return None
    return make_finding(
        "table_open_cache_small",
        "warning",
        "capacity",
        "table_open_cache is too small for the workload",
        f"{why} with table_open_cache = {cache if cache not in (None, '') else 'unknown'}: "
        "tables are closed and reopened to make room, which costs file opens and mutex time.",
        "Raise table_open_cache (and open_files_limit with it) until Table_open_cache_overflows "
        "stops growing.",
    )


def _table_definition_cache(c: _Ctx) -> Any:
    rate = _rate(c, "Opened_table_definitions")
    if rate is None:
        return _SKIP
    if rate <= OPENED_DEFINITIONS_PER_SECOND:
        return None
    size = c.v.get("table_definition_cache")
    open_defs = _status_num(c, "Open_table_definitions")
    return make_finding(
        "table_definition_cache_small",
        "warning",
        "capacity",
        "table_definition_cache is too small for the number of tables",
        f"Opened_table_definitions grows {rate:.2f}/s"
        + (f", Open_table_definitions = {int(open_defs)}" if open_defs is not None else "")
        + f", table_definition_cache = {size if size not in (None, '') else 'unknown'}: "
        ".frm/dictionary entries are being evicted and reread.",
        "Raise table_definition_cache above the number of tables in active use "
        "(SELECT COUNT(*) FROM information_schema.TABLES gives the total).",
    )


def _thread_cache(c: _Ctx) -> Any:
    created, conns = _status_num(c, "Threads_created"), _status_num(c, "Connections")
    uptime = _status_num(c, "Uptime")
    if created is None or not conns or uptime is None:
        return _SKIP
    if str(c.v.get("thread_handling", "")).lower() == "pool-of-threads":
        return _SKIP  # the pool replaces the thread cache
    if uptime < THREAD_CACHE_MIN_UPTIME_SECONDS or conns < THREAD_CACHE_MIN_CONNECTIONS:
        return None
    pct = created / conns * 100
    if pct <= THREAD_CACHE_MISS_PCT:
        return None
    return make_finding(
        "thread_cache_small",
        "info",
        "capacity",
        "thread_cache_size is too small: new threads are created for many connections",
        f"Threads_created / Connections = {pct:.1f}% over {int(conns)} connections "
        f"(thread_cache_size = {c.v.get('thread_cache_size', 'unknown')}).",
        "Raise thread_cache_size (for example to max_connections / 8, up to 100) or use a "
        "connection pool.",
    )


def _open_files_limit(c: _Ctx) -> Any:
    if not c.has("open_files_limit", "table_open_cache", "max_connections"):
        return _SKIP
    limit = c.num("open_files_limit")
    need = (c.num("table_open_cache") or 0) * 2 + (c.num("max_connections") or 0)
    if limit is None or limit <= 0 or limit >= need:
        return None
    return make_finding(
        "open_files_limit_low",
        "warning",
        "capacity",
        "open_files_limit is below what table_open_cache and max_connections need",
        f"open_files_limit = {int(limit)} < table_open_cache * 2 + max_connections = {int(need)}. "
        "The server lowers table_open_cache silently at startup, or fails with error 24 (too "
        "many open files) under load.",
        "Raise LimitNOFILE in the service unit (or ulimit -n) and open_files_limit, or lower "
        "table_open_cache and max_connections.",
    )


def _query_cache(c: _Ctx) -> Any:
    # MySQL 8.0 removed the query cache; the variables only exist on 5.7 and MariaDB.
    if not c.has("query_cache_type", "query_cache_size"):
        return _SKIP
    kind = str(c.v["query_cache_type"]).strip().upper()
    size = c.num("query_cache_size") or 0
    if kind in ("OFF", "0") or size <= 0:
        return None
    return make_finding(
        "query_cache_enabled",
        "warning",
        "performance",
        "The query cache is enabled",
        f"query_cache_type = {c.v['query_cache_type']} with query_cache_size = {int(size)} bytes: "
        "every write invalidates cached results under a single mutex, which serialises "
        "concurrent queries on multi-core servers. It was removed in MySQL 8.0.",
        "Set query_cache_type = 0 and query_cache_size = 0; cache in the application or with "
        "ProxySQL instead.",
    )


def _local_infile(c: _Ctx) -> Any:
    if not c.has("local_infile"):
        return _SKIP
    if not c.on("local_infile"):
        return None
    return make_finding(
        "local_infile_on",
        "warning",
        "security",
        "local_infile is ON",
        "LOAD DATA LOCAL INFILE lets the server ask a client to send any file the client "
        "process can read; a malicious or compromised server, or an injected statement, can "
        "use it to read client-side files.",
        "Set local_infile = OFF unless an import job needs it, and enable it per client.",
    )


def _skip_name_resolve(c: _Ctx) -> Any:
    if not c.has("skip_name_resolve"):
        return _SKIP
    if c.on("skip_name_resolve"):
        return None
    return make_finding(
        "skip_name_resolve_off",
        "info",
        "security",
        "Client host names are resolved through DNS on every new connection",
        "skip_name_resolve is OFF: a slow or failing DNS server delays or fails logins, and "
        "host-name accounts can be spoofed through DNS.",
        "Set skip_name_resolve = ON, after checking that every account host is an IP address, "
        "a netmask or localhost (host-name accounts stop matching).",
    )


def _secure_file_priv(c: _Ctx) -> Any:
    # NULL (import/export disabled) or a directory is fine; only the empty string is open.
    if "secure_file_priv" not in c.v or c.v["secure_file_priv"] is None:
        return _SKIP
    if str(c.v["secure_file_priv"]).strip() != "":
        return None
    return make_finding(
        "secure_file_priv_empty",
        "warning",
        "security",
        "secure_file_priv is empty",
        "Accounts with the FILE privilege can read and write any file the server process can "
        "reach (LOAD_FILE, SELECT ... INTO OUTFILE).",
        "Set secure_file_priv to a dedicated directory, or to NULL to disable file import and "
        "export (restart required).",
    )


def _file_per_table(c: _Ctx) -> Any:
    if not c.has("innodb_file_per_table"):
        return _SKIP
    if c.on("innodb_file_per_table"):
        return None
    return make_finding(
        "innodb_file_per_table_off",
        "info",
        "storage",
        "innodb_file_per_table is OFF",
        "New tables go into the shared system tablespace, which never shrinks after deletes "
        "and cannot be reclaimed by OPTIMIZE TABLE or DROP TABLE.",
        "Set innodb_file_per_table = ON; existing tables move with ALTER TABLE ... ENGINE=InnoDB "
        "as a planned change by the operator.",
    )


def _isolation(c: _Ctx) -> Any:
    name = "transaction_isolation" if c.has("transaction_isolation") else "tx_isolation"
    if not c.has(name):
        return _SKIP
    value = str(c.v[name]).strip().upper().replace("_", "-")
    if value == DEFAULT_ISOLATION:
        return None
    return make_finding(
        "transaction_isolation_non_default",
        "info",
        "configuration",
        f"Default transaction isolation is {value}, not {DEFAULT_ISOLATION}",
        f"{name} = {c.v[name]}. Statement-based binary logging is unsafe below REPEATABLE-READ "
        "and applications are usually tested against the default.",
        "Keep it if it is deliberate; otherwise set it back to REPEATABLE-READ.",
    )


CACHE_AND_SECURITY_RULES: tuple[tuple[str, Rule], ...] = (
    ("table_open_cache_small", _table_open_cache),
    ("table_definition_cache_small", _table_definition_cache),
    ("thread_cache_small", _thread_cache),
    ("open_files_limit_low", _open_files_limit),
    ("query_cache_enabled", _query_cache),
    ("local_infile_on", _local_infile),
    ("skip_name_resolve_off", _skip_name_resolve),
    ("secure_file_priv_empty", _secure_file_priv),
    ("innodb_file_per_table_off", _file_per_table),
    ("transaction_isolation_non_default", _isolation),
)


# ---------------------------------------------------------------------------
# Optimizer and thread-handling rule pack (text-only advice; nothing is ever SET)


def parse_optimizer_switch(value: Any) -> dict[str, bool]:
    """``index_merge=on,mrr=off,...`` into ``{"index_merge": True, "mrr": False}``.

    Entries without ``=`` and values other than on/off (``default``) are ignored.
    """
    flags: dict[str, bool] = {}
    for part in str(value or "").split(","):
        name, sep, val = part.strip().partition("=")
        val = val.strip().lower()
        if sep and name.strip() and val in ("on", "off"):
            flags[name.strip().lower()] = val == "on"
    return flags


# Flags that are ON by default and whose removal is almost never intended.
_MYSQL_DEFAULT_ON = ("index_merge", "mrr", "hash_join")
_MARIADB_DEFAULT_ON = ("index_merge", "index_condition_pushdown", "rowid_filter")
# MariaDB defaults (10.6 to 11.8) for the flags worth reporting when they were changed.
_MARIADB_DEFAULTS: dict[str, bool] = {
    "index_merge_union": True,
    "index_merge_sort_union": True,
    "index_merge_intersection": True,
    "index_merge_sort_intersection": False,
    "engine_condition_pushdown": False,
    "derived_merge": True,
    "derived_with_keys": True,
    "firstmatch": True,
    "loosescan": True,
    "materialization": True,
    "in_to_exists": True,
    "semijoin": True,
    "subquery_cache": True,
    "mrr": False,
    "mrr_cost_based": False,
    "mrr_sort_keys": False,
    "join_cache_hashed": True,
    "join_cache_bka": True,
    "table_elimination": True,
    "extended_keys": True,
    "exists_to_in": True,
    "split_materialized": True,
    "condition_pushdown_for_derived": True,
    "not_null_range_scan": False,
}
OPTIMIZER_MAX_LISTED = 12


def _flags(c: _Ctx) -> dict[str, bool] | None:
    if not c.has("optimizer_switch"):
        return None
    return parse_optimizer_switch(c.v["optimizer_switch"]) or None


def _optimizer_disabled(c: _Ctx) -> Any:
    flags = _flags(c)
    if flags is None:
        return _SKIP
    names = _MARIADB_DEFAULT_ON if c.info.is_mariadb else _MYSQL_DEFAULT_ON
    off = [
        n
        for n in names
        if flags.get(n) is False and (n != "hash_join" or c.info.at_least(8, 0, 18))
    ]
    if not off:
        return None
    return make_finding(
        "optimizer_flag_disabled",
        "warning",
        "performance",
        "Optimizer strategies that are on by default are switched off",
        f"optimizer_switch has {', '.join(f'{n}=off' for n in off)} (default on). Queries lose "
        "access paths the optimizer normally picks (index merge on OR conditions, multi-range "
        "reads, hash joins instead of nested loops without an index).",
        "Check why it was set: SELECT @@GLOBAL.optimizer_switch. If it was a workaround for one "
        "query, restore the default in the configuration file and use SET_VAR hints or a "
        "session setting for that query.",
    )


def _mariadb_nondefault(c: _Ctx) -> Any:
    if not c.info.is_mariadb:
        return _SKIP
    flags = _flags(c)
    if flags is None:
        return _SKIP
    covered = set(_MARIADB_DEFAULT_ON)
    changed = [
        f"{n}={'on' if flags[n] else 'off'}"
        for n, default in _MARIADB_DEFAULTS.items()
        if n in flags and n not in covered and flags[n] != default
    ]
    if not changed:
        return None
    shown = ", ".join(changed[:OPTIMIZER_MAX_LISTED])
    more = len(changed) - OPTIMIZER_MAX_LISTED
    return make_finding(
        "mariadb_optimizer_non_default",
        "info",
        "configuration",
        f"{len(changed)} MariaDB optimizer_switch flag(s) differ from the default",
        shown + (f" and {more} more" if more > 0 else "") + ".",
        "Confirm each one is deliberate: SELECT @@GLOBAL.optimizer_switch. Flags left from an "
        "old tuning round often hurt after a version upgrade.",
    )


def _invisible_indexes(c: _Ctx) -> Any:
    flags = _flags(c)
    if flags is None or "use_invisible_indexes" not in flags:
        return _SKIP
    if not flags["use_invisible_indexes"]:
        return None
    return make_finding(
        "use_invisible_indexes_global",
        "warning",
        "configuration",
        "use_invisible_indexes is ON for every session",
        "optimizer_switch has use_invisible_indexes=on globally, so indexes marked INVISIBLE "
        "are used anyway and the safe drop test (make invisible, watch, then drop) shows nothing.",
        "Remove it from the global value: SELECT @@GLOBAL.optimizer_switch. Enable it in a "
        "session or with SET_VAR for one query when testing an invisible index.",
    )


def _derived_merge(c: _Ctx) -> Any:
    flags = _flags(c)
    if flags is None or "derived_merge" not in flags:
        return _SKIP
    if flags["derived_merge"] or (not c.info.is_mariadb and not c.info.at_least(5, 7)):
        return None
    return make_finding(
        "derived_merge_off",
        "warning",
        "performance",
        "derived_merge is switched off",
        "optimizer_switch has derived_merge=off, so every view and derived table is "
        "materialised into a temporary table before the outer query runs (the 5.6 behaviour); "
        "filters are no longer pushed into it and large intermediate results are written out.",
        "Check: SELECT @@GLOBAL.optimizer_switch. Restore derived_merge=on in the configuration "
        "file; keep it off only per query (a NO_MERGE hint) where a merged plan is wrong.",
    )


def _pool_active(c: _Ctx) -> bool:
    return "pool" in str(c.v.get("thread_handling") or "").lower()


def _mariadb_pool_size(c: _Ctx) -> Any:
    if not c.info.is_mariadb or not c.has("thread_handling", "thread_pool_size"):
        return _SKIP
    size = c.num("thread_pool_size")
    if not _pool_active(c) or size is None or size > 2:
        return None
    return make_finding(
        "thread_pool_size_tiny",
        "warning",
        "performance",
        "The thread pool has only a few groups",
        f"thread_handling = {c.v['thread_handling']} with thread_pool_size = {int(size)}: each "
        "group runs one active statement at a time, so the whole server executes at most that "
        "many statements in parallel, whatever the CPU count.",
        "Compare with the CPU count (nproc on the host): SELECT @@thread_pool_size. The default "
        "is one group per CPU; set thread_pool_size to the number of cores unless it was "
        "deliberate.",
    )


def _pool_size_other(c: _Ctx) -> Any:
    # Percona Server and MySQL Enterprise: the CPU count is not visible from SQL, so only the
    # values that are wrong on any hardware are flagged.
    if c.info.is_mariadb or not c.has("thread_pool_size"):
        return _SKIP
    size = c.num("thread_pool_size")
    if size is None or (c.has("thread_handling") and not _pool_active(c)):
        return None
    if 1 < size <= 64:
        return None
    shape = "a single group serialises statement execution" if size <= 1 else "more than 64 groups"
    return make_finding(
        "thread_pool_size_suspect",
        "info",
        "performance",
        "thread_pool_size looks unrelated to the CPU count",
        f"thread_pool_size = {int(size)}: {shape} is rarely right. The CPU count is not visible "
        "from SQL, so this is a plausibility check only.",
        "Compare with the CPU count of the host (nproc): SELECT @@thread_pool_size. Aim for one "
        "group per core (Percona and MySQL Enterprise default to 16 groups).",
    )


def _max_conn_vs_pool_threads(c: _Ctx) -> Any:
    if not c.has("max_connections", "thread_pool_max_threads"):
        return _SKIP
    conn, threads = c.num("max_connections"), c.num("thread_pool_max_threads")
    if conn is None or threads is None or not _pool_active(c):
        return None
    if conn < 2 * threads:
        return None
    return make_finding(
        "max_connections_over_pool_threads",
        "info",
        "performance",
        "max_connections is far above thread_pool_max_threads",
        f"max_connections = {int(conn)} but thread_pool_max_threads = {int(threads)}: once the "
        "pool has that many threads, statements wait for a free thread while connections still "
        "get accepted, which looks like a hang rather than a refusal.",
        "Check: SELECT @@max_connections, @@thread_pool_max_threads. Lower max_connections or "
        "raise thread_pool_max_threads so the two limits agree.",
    )


OPTIMIZER_RULES: tuple[tuple[str, Rule], ...] = (
    ("optimizer_flag_disabled", _optimizer_disabled),
    ("mariadb_optimizer_non_default", _mariadb_nondefault),
    ("use_invisible_indexes_global", _invisible_indexes),
    ("derived_merge_off", _derived_merge),
    ("thread_pool_size_tiny", _mariadb_pool_size),
    ("thread_pool_size_suspect", _pool_size_other),
    ("max_connections_over_pool_threads", _max_conn_vs_pool_threads),
)


def _ibtmp_unbounded(c: _Ctx) -> Any:
    if not c.has("innodb_temp_data_file_path"):
        return _SKIP
    path = str(c.v["innodb_temp_data_file_path"])
    if "autoextend" not in path.lower() or ":max:" in path.lower():
        return None
    return make_finding(
        "ibtmp1_unbounded_autoextend",
        "warning",
        "innodb",
        "The InnoDB temporary tablespace can grow without a limit",
        f"innodb_temp_data_file_path = {path[:120]} has no max size. A runaway sort or temporary "
        "table grows ibtmp1 until the data disk is full, and the file only shrinks on restart.",
        "Set a cap such as ibtmp1:12M:autoextend:max:20G (needs a restart) and watch the disk "
        "holding the data directory.",
    )


def _tmp_table_size_vs_heap(c: _Ctx) -> Any:
    if not c.has("tmp_table_size", "max_heap_table_size"):
        return _SKIP
    tmp, heap = c.num("tmp_table_size"), c.num("max_heap_table_size")
    disk = _to_float(c.status.get("Created_tmp_disk_tables"))
    if tmp is None or heap is None or disk is None:
        return _SKIP
    if tmp <= heap or disk <= 0:
        return None
    return make_finding(
        "tmp_table_size_exceeds_heap",
        "info",
        "config",
        "tmp_table_size is larger than max_heap_table_size",
        f"tmp_table_size = {_mib(tmp)} but max_heap_table_size = {_mib(heap)}; the smaller value "
        f"is the real in-memory limit, and {int(disk)} temporary tables have already gone to "
        "disk since startup.",
        "Set both to the same value, sized for the largest intermediate result you accept in "
        "memory, or fix the queries that spill.",
    )


CONFIG_RULES: tuple[tuple[str, Rule], ...] = (
    ("version_lifecycle", _version_lifecycle),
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
    *CACHE_AND_SECURITY_RULES,
    *OPTIMIZER_RULES,
    ("ibtmp1_unbounded_autoextend", _ibtmp_unbounded),
    ("tmp_table_size_exceeds_heap", _tmp_table_size_vs_heap),
)


# ---------------------------------------------------------------------------
# Plugin and component rules (need the plugin_review inventory; text-only advice)

_AUDIT_NAMES = ("audit_log", "server_audit", "audit_log_filter")
_MYSQL_PWD_NAMES = ("validate_password",)
_MARIADB_PWD_NAMES = ("simple_password_check", "cracklib_password_check")
_PLUGIN_MAX_LISTED = 12


def _plugin_names(c: _Ctx) -> set[str]:
    plugins = c.plugins or {}
    names = {
        str(p["name"]).lower() for p in plugins.get("plugins", []) if p.get("status") == "ACTIVE"
    }
    names |= {str(u).lower() for u in (plugins.get("components") or [])}
    return names


def _have_any(names: set[str], wanted: tuple[str, ...]) -> bool:
    return any(w in n for n in names for w in wanted)


def _plugins_ready(c: _Ctx) -> bool:
    return bool(c.plugins and c.plugins.get("available"))


def _components_unreadable(c: _Ctx) -> bool:
    return (
        not c.info.is_mariadb
        and c.info.at_least(8, 0)
        and (c.plugins or {}).get("components") is None
    )


def _audit_missing(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    remote = c.plugins.get("remote_superusers")
    if not remote:
        return None
    if _have_any(_plugin_names(c), _AUDIT_NAMES):
        return None
    if _components_unreadable(c):
        return _SKIP  # the audit log may be a component that could not be read
    return make_finding(
        "audit_plugin_missing",
        "warning" if remote >= 3 else "info",
        "security",
        "No audit plugin while remote superuser accounts exist",
        f"{remote} account(s) with SUPER can connect from outside localhost and no audit plugin "
        "or component is active, so their activity leaves no trail.",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS WHERE "
        "PLUGIN_NAME LIKE '%audit%'. Install the audit plugin for your flavor (MySQL Enterprise "
        "audit_log or audit_log_filter, Percona audit_log, MariaDB server_audit) following its "
        "manual, or restrict the superuser accounts to localhost.",
    )


def _password_validation_missing(c: _Ctx) -> Any:
    if not _plugins_ready(c):
        return _SKIP
    names = _plugin_names(c)
    if c.info.is_mariadb:
        if _have_any(names, _MARIADB_PWD_NAMES):
            return None
        advice = "simple_password_check or cracklib_password_check"
    else:
        if _components_unreadable(c):
            return _SKIP
        if _have_any(names, _MYSQL_PWD_NAMES):
            return None
        advice = "the validate_password component (8.0+) or plugin (5.7)"
    return make_finding(
        "password_validation_missing",
        "info",
        "security",
        "No password validation is active",
        "Nothing checks password strength when accounts are created or changed.",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS. Enable "
        f"{advice} following the manual for your version.",
    )


def _plugin_deprecated(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    active = {str(p["name"]).lower() for p in c.plugins["plugins"] if p.get("status") == "ACTIVE"}
    hits: list[str] = []
    if c.info.is_mariadb:
        if "mysql_old_password" in active:
            hits.append("mysql_old_password (insecure pre-4.1 hash)")
        if "query_cache_info" in active:
            hits.append("QUERY_CACHE_INFO (the query cache is deprecated)")
    elif c.info.at_least(8, 4) and "mysql_native_password" in active:
        hits.append("mysql_native_password (deprecated in 8.4, removed in 9.0)")
    if not hits:
        return None
    return make_finding(
        "plugin_deprecated",
        "info",
        "configuration",
        "Deprecated plugin still active",
        "; ".join(hits) + ".",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS. Move accounts "
        "to caching_sha2_password (MySQL) or ed25519/unix_socket (MariaDB), and stop loading the "
        "plugin once nothing depends on it.",
    )


def _plugin_not_active(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    bad = [
        f"{p['name']} ({p['status']})"
        for p in c.plugins["plugins"]
        if p.get("library") and p.get("status") != "ACTIVE"
    ]
    if not bad:
        return None
    shown = ", ".join(bad[:_PLUGIN_MAX_LISTED])
    more = len(bad) - _PLUGIN_MAX_LISTED
    return make_finding(
        "plugin_not_active",
        "warning",
        "configuration",
        f"{len(bad)} loaded plugin(s) are not ACTIVE",
        shown
        + (f" and {more} more" if more > 0 else "")
        + ". A plugin that is installed but failed to initialise or was disabled does not do "
        "its job (audit, password checks, authentication).",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS, LOAD_OPTION FROM information_schema.PLUGINS "
        "WHERE PLUGIN_LIBRARY IS NOT NULL AND PLUGIN_STATUS <> 'ACTIVE', then read the error log "
        "from startup.",
    )


PLUGIN_RULES: tuple[tuple[str, Rule], ...] = (
    ("audit_plugin_missing", _audit_missing),
    ("password_validation_missing", _password_validation_missing),
    ("plugin_deprecated", _plugin_deprecated),
    ("plugin_not_active", _plugin_not_active),
)


# ---------------------------------------------------------------------------
# Encryption at rest and keyring posture (policy advice: info or warning, never critical)
#
# Version gates (a rule is skipped, not guessed, where the variable does not exist):
#   MySQL   default_table_encryption 8.0.16+; binlog_encryption 8.0.14+;
#           innodb_redo_log_encrypt and innodb_undo_log_encrypt 8.0.1+; keyring plugin 5.7.11+
#   MariaDB innodb_encrypt_tables, innodb_encrypt_log, encrypt_binlog and a key management plugin
#           (file_key_management and others) on every supported 10.x and 11.x release
# The plugin inventory (config_review only) and the encrypted table count are needed; without them
# the rules are skipped, so health_check, which collects neither, is unchanged.

_MYSQL_LOG_ENCRYPT_VARS = (
    ("binlog_encryption", (8, 0, 14), "log_bin"),
    ("innodb_redo_log_encrypt", (8, 0, 1), None),
    ("innodb_undo_log_encrypt", (8, 0, 1), None),
)
_MARIADB_LOG_ENCRYPT_VARS = (
    ("innodb_encrypt_log", (10, 1, 0), None),
    ("encrypt_binlog", (10, 1, 3), "log_bin"),
)
_MARIADB_KEY_PLUGINS = (
    "file_key_management",
    "aws_key_management",
    "hashicorp_key_management",
    "simple_key_management",
)
_FILE_KEY_PROVIDERS = ("keyring_file", "keyring_encrypted_file", "file_key_management")


def _keyring_loaded(c: _Ctx) -> bool | None:
    """True/False when the plugin inventory is readable, None when it is not."""
    if c.managed or not _plugins_ready(c):
        return None  # managed services hide the keyring; storage encryption is theirs
    names = _plugin_names(c)
    wanted = _MARIADB_KEY_PLUGINS if c.info.is_mariadb else ("keyring",)
    if _have_any(names, wanted):
        return True
    if not c.info.is_mariadb and _components_unreadable(c):
        return None  # a keyring component may be loaded; mysql.component was not readable
    return False


def _encrypted_count(c: _Ctx) -> int | None:
    enc = c.encryption
    if not enc or not enc.get("available"):
        return None
    return int(enc.get("count") or 0)


def _enc_default_off(c: _Ctx) -> Any:
    if c.info.is_mariadb:
        name = "innodb_encrypt_tables"
    elif c.info.at_least(8, 0, 16):
        name = "default_table_encryption"
    else:
        return _SKIP
    if not c.has(name):
        return _SKIP
    loaded = _keyring_loaded(c)
    if loaded is None:
        return _SKIP
    if not loaded or str(c.v[name]).strip().upper() not in ("OFF", "0", "FALSE"):
        return None
    where = "key management plugin" if c.info.is_mariadb else "keyring"
    return make_finding(
        "encryption_default_off_with_keyring",
        "info",
        "security",
        "A keyring is loaded but new tables are not encrypted by default",
        f"{name} is OFF while a {where} is available, so tables are created unencrypted unless "
        "each CREATE TABLE asks for encryption.",
        f"If policy requires encryption at rest, set {name} = ON (MariaDB: ON or FORCE) in the "
        "server config; existing tables stay as they are until rebuilt. Skip it if "
        "encryption is handled at the volume level.",
    )


def _enc_logs_off(c: _Ctx) -> Any:
    specs = _MARIADB_LOG_ENCRYPT_VARS if c.info.is_mariadb else _MYSQL_LOG_ENCRYPT_VARS
    if not c.info.is_mariadb and not c.info.at_least(8, 0, 1):
        return _SKIP  # 5.7 can encrypt tables only
    present = [(n, gate, dep) for n, gate, dep in specs if c.has(n) and c.info.at_least(*gate)]
    if not present:
        return _SKIP
    loaded = _keyring_loaded(c)
    count = _encrypted_count(c)
    if loaded is None and count is None:
        return _SKIP
    if not loaded and not count:
        return None  # encryption at rest is not in use here; nothing to complete
    off = [
        n
        for n, _gate, dep in present
        if not _is_on(c.v[n]) and (dep is None or _is_on(c.v.get(dep)))
    ]
    if not off:
        return None
    severity = "warning" if count else "info"
    return make_finding(
        "encryption_logs_unencrypted",
        severity,
        "security",
        "Encryption at rest is in use but server logs are not encrypted",
        f"{', '.join(off)} is OFF while a keyring is loaded or encrypted tables exist, so row "
        "data can still reach disk in the binary log, redo log or undo log in clear text.",
        "Enable them as a planned change (binlog_encryption and the log variables need the "
        "keyring working first; some are static and need a restart). Skip them if volume-level "
        "encryption covers the log files.",
    )


def _enc_keyring_missing(c: _Ctx) -> Any:
    count = _encrypted_count(c)
    loaded = _keyring_loaded(c)
    if count is None or loaded is None:
        return _SKIP
    if not count or loaded:
        return None
    return make_finding(
        "encryption_keyring_missing",
        "warning",
        "security",
        "Encrypted tables exist but no keyring or key management plugin is loaded",
        f"{count} encrypted table(s) or tablespace(s) were found and the plugin inventory shows "
        "no keyring plugin, keyring component or key management plugin. After a restart the "
        "tables may not open and the keys may be gone.",
        "Confirm which plugin or component provides the keys (SHOW PLUGINS; mysql.component) "
        "and load it in the server config before the next restart. Back up the key file or "
        "key server together with the data.",
    )


def _enc_key_in_file(c: _Ctx) -> Any:
    if c.managed or not _plugins_ready(c):
        return _SKIP
    names = _plugin_names(c)
    found = sorted(n for n in names if any(k in n for k in _FILE_KEY_PROVIDERS))
    if not found:
        return None
    return make_finding(
        "encryption_key_in_file",
        "info",
        "security",
        "Encryption keys are kept in a file on the database host",
        f"Key provider(s) {', '.join(found)} read keys from a file on the same host as the data, "
        "so anyone who copies the data directory and that file can read the data.",
        "Keep the key file on a separate protected path, back it up apart from the data, and "
        "consider a key server provider (keyring_okv, keyring_aws, HashiCorp or AWS key "
        "management plugin).",
    )


ENCRYPTION_RULES: tuple[tuple[str, Rule], ...] = (
    ("encryption_default_off_with_keyring", _enc_default_off),
    ("encryption_logs_unencrypted", _enc_logs_off),
    ("encryption_keyring_missing", _enc_keyring_missing),
    ("encryption_key_in_file", _enc_key_in_file),
)


# ---------------------------------------------------------------------------
# TLS server posture (variables and status counters already fetched; text-only advice)
#
# Ssl_server_not_after is empty without TLS and absent on RDS and some old releases: no finding
# then. tls_version has the same name on MySQL 5.7+ and MariaDB; a server without it is skipped.

TLS_CERT_EXPIRY_WARN_DAYS = 30
_TLS_CONFIG_HINT = "in the server config (or the parameter group on a managed service)"


def _tls_cert_expired(c: _Ctx) -> Any:
    days = tls_posture.cert_days_left(c.status)
    if days is None:
        return _SKIP
    if days >= 0:
        return None
    return make_finding(
        "tls_cert_expired",
        "critical",
        "security",
        "The server TLS certificate has expired",
        f"Ssl_server_not_after is {c.status.get('Ssl_server_not_after')} "
        f"({-days} day(s) ago). Clients that verify the certificate fail to connect, and clients "
        "that do not verify it get no real protection.",
        f"Issue a new certificate and install it {_TLS_CONFIG_HINT} (ssl_cert, ssl_key, "
        "ssl_ca), then restart or reload TLS on the server; clients that pin the CA keep working "
        "when the same CA signs the new certificate.",
    )


def _tls_cert_expiring(c: _Ctx) -> Any:
    days = tls_posture.cert_days_left(c.status)
    if days is None:
        return _SKIP
    if days < 0 or days > TLS_CERT_EXPIRY_WARN_DAYS:
        return None
    return make_finding(
        "tls_cert_expiring",
        "warning",
        "security",
        "The server TLS certificate expires soon",
        f"Ssl_server_not_after is {c.status.get('Ssl_server_not_after')}: {days} day(s) left "
        f"(warning at {TLS_CERT_EXPIRY_WARN_DAYS:g} days).",
        f"Renew the certificate before it expires and install it {_TLS_CONFIG_HINT}; "
        "put the expiry date in your certificate calendar.",
    )


def _tls_legacy(c: _Ctx) -> Any:
    if not c.has("tls_version"):
        return _SKIP
    legacy = tls_posture.legacy_protocols(c.v["tls_version"])
    if not legacy:
        return None
    return make_finding(
        "tls_legacy_protocols",
        "warning",
        "security",
        "Legacy TLS protocol versions are enabled",
        f"tls_version = {c.v['tls_version']}; {', '.join(legacy)} is deprecated and weak.",
        f"Limit tls_version to TLSv1.2,TLSv1.3 {_TLS_CONFIG_HINT}, after checking that no "
        "old client library still needs TLS 1.0 or 1.1; the change needs a restart.",
    )


def _tls_not_configured(c: _Ctx) -> Any:
    have_ssl = c.v.get("have_ssl")
    cipher = c.v.get("ssl_cipher")
    if have_ssl is None and cipher is None:
        return _SKIP
    if tls_posture.loopback_only(c.v.get("bind_address")):
        return None
    disabled = str(have_ssl or "").strip().upper() == "DISABLED"
    # ssl_cipher is empty by default even when TLS works (auto-generated certificates); an empty
    # Ssl_server_not_after counter next to it confirms TLS is off. Missing counter: unknown.
    counter = c.status.get("Ssl_server_not_after")
    no_cert = counter is not None and not str(counter).strip()
    cipher_empty = cipher is not None and not str(cipher).strip()
    if not disabled and not (cipher_empty and no_cert):
        return None
    return make_finding(
        "tls_not_configured",
        "info",
        "security",
        "TLS is not configured on a network-facing server",
        "The server listens beyond loopback but has no TLS certificate loaded "
        f"(have_ssl = {have_ssl or 'n/a'}, ssl_cipher empty), so client traffic and "
        "passwords on the wire are not encrypted.",
        f"Provide ssl_cert, ssl_key and ssl_ca {_TLS_CONFIG_HINT} and restart; then consider "
        "require_secure_transport = ON once every client connects with TLS.",
    )


TLS_RULES: tuple[tuple[str, Rule], ...] = (
    ("tls_cert_expired", _tls_cert_expired),
    ("tls_cert_expiring", _tls_cert_expiring),
    ("tls_legacy_protocols", _tls_legacy),
    ("tls_not_configured", _tls_not_configured),
)


# ---------------------------------------------------------------------------
# Session defaults: time zone tables, sql_mode and character set defaults (text-only advice)
#
# sql_mode without STRICT_TRANS_TABLES / STRICT_ALL_TABLES is already reported as
# sql_mode_not_strict; sql_mode_weak covers the part that rule does not: ONLY_FULL_GROUP_BY missing
# on a MySQL primary. Divergence between source and replica is sql_mode_divergent (config_drift).

_TZ_OFFSET = re.compile(r"^[+-]\d{1,2}:\d{2}$")

# Server defaults per flavor: (first version, character_set_server, collation_server).
# MySQL 5.7 and MariaDB before 11.6 default to latin1, so nothing is compared there.
_CHARSET_DEFAULTS: dict[str, tuple[tuple[int, int, int], str, str]] = {
    "mysql": ((8, 0, 0), "utf8mb4", "utf8mb4_0900_ai_ci"),
    "mariadb": ((11, 6, 0), "utf8mb4", "utf8mb4_uca1400_ai_ci"),
}


def _tz_tables_not_loaded(c: _Ctx) -> Any:
    tz = c.tz_tables
    if not tz or not tz.get("available") or tz.get("count") is None:
        return _SKIP
    if tz["count"] > 0:
        return None
    configured = ""
    for name in ("default_time_zone", "time_zone"):
        value = str(c.v.get(name) or "").strip()
        if value and value.upper() != "SYSTEM":
            configured = value
            break
    if configured and not _TZ_OFFSET.match(configured):
        detail = (
            f"time_zone is the named zone '{configured}' but mysql.time_zone_name is empty, so "
            "the server cannot resolve it and SET time_zone or CONVERT_TZ with zone names "
            "fails or returns NULL."
        )
    else:
        detail = (
            "mysql.time_zone_name is empty, so CONVERT_TZ(..., 'Europe/Berlin') and "
            "SET time_zone = 'Europe/Berlin' return NULL or fail; offsets such as '+01:00' "
            "still work."
        )
    return make_finding(
        "tz_tables_not_loaded",
        "info",
        "config",
        "Time zone tables are not loaded",
        detail,
        "Load the zoneinfo data once with the server's tzinfo loader (mysql_tzinfo_to_sql, "
        "mariadb-tzinfo-to-sql on MariaDB) run by the operator, or use numeric offsets in the "
        "applications. Managed services usually load the tables for you.",
    )


def _sql_mode_weak(c: _Ctx) -> Any:
    if c.info.is_mariadb or not c.info.at_least(5, 7, 5) or not c.has("sql_mode"):
        return _SKIP
    if not c.role or c.role.get("replica") is not False:
        return _SKIP  # only a primary: a replica must follow its source
    modes = {m.strip().upper() for m in str(c.v["sql_mode"]).split(",")}
    if "ONLY_FULL_GROUP_BY" in modes:
        return None
    return make_finding(
        "sql_mode_weak",
        "warning",
        "correctness",
        "sql_mode lacks ONLY_FULL_GROUP_BY on a primary",
        f"sql_mode = '{c.v['sql_mode']}': GROUP BY queries may return an arbitrary value for "
        "non-grouped columns instead of failing.",
        "Add ONLY_FULL_GROUP_BY back to sql_mode (the default since MySQL 5.7.5) in the server "
        "config after fixing the queries that rely on the loose behavior; test on a replica "
        "or staging first.",
    )


def _charset_default_mismatch(c: _Ctx) -> Any:
    entry = _CHARSET_DEFAULTS.get("mariadb" if c.info.is_mariadb else "mysql")
    if entry is None or not c.info.at_least(*entry[0]) or not c.has("character_set_server"):
        return _SKIP
    _first, charset, collation = entry
    have_cs = str(c.v["character_set_server"]).strip().lower()
    have_co = str(c.v.get("collation_server") or "").strip().lower()
    if have_cs == charset and (not have_co or have_co == collation):
        return None
    flavor = "MariaDB" if c.info.is_mariadb else "MySQL"
    return make_finding(
        "charset_server_non_default",
        "info",
        "config",
        "Server character set or collation differs from the default",
        f"character_set_server = {have_cs}, collation_server = {have_co or 'n/a'}; the "
        f"{flavor} {c.info.version_str} default is {charset} / {collation}. Mixed defaults "
        "across servers or schemas cause collation mismatch errors in joins and replication.",
        "If the difference is deliberate, suppress this finding. Otherwise set "
        f"character_set_server = {charset} and collation_server = {collation} in the server "
        "config for new schemas; existing tables keep their own collation until converted.",
    )


SESSION_DEFAULT_RULES: tuple[tuple[str, Rule], ...] = (
    ("tz_tables_not_loaded", _tz_tables_not_loaded),
    ("sql_mode_weak", _sql_mode_weak),
    ("charset_server_non_default", _charset_default_mismatch),
)


# Rules whose advice (edit the server config, set super_read_only, ...) cannot be followed on a
# managed service; they are reported under skipped_checks, not as findings.
MANAGED_INAPPLICABLE_RULES = frozenset(
    {
        "local_infile_on",
        "secure_file_priv_empty",
        "replica_not_read_only",
        "ibtmp1_unbounded_autoextend",
    }
)
MANAGED_SKIP_REASON = "managed platform"


def run_config_rules(
    variables: dict[str, Any],
    status: dict[str, Any],
    info: ServerInfo,
    user_data_bytes: int | None = None,
    role: dict[str, Any] | None = None,
    platform: dict[str, Any] | None = None,
    skipped: list[dict[str, str]] | None = None,
    plugins: dict[str, Any] | None = None,
    encryption: dict[str, Any] | None = None,
    tz_tables: dict[str, Any] | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return (findings, ids of the rules that could be evaluated on this server).

    ``role`` ({"replica": bool|None, "source": bool|None}) enables the replication rules; without
    it they are skipped. ``status`` only feeds the write-rate check of binlog_row_image.
    """
    ctx = _Ctx(
        variables, info, user_data_bytes, role, status, platform, plugins, encryption, tz_tables
    )
    findings: list[Finding] = []
    checked: list[str] = []
    for rule_id, rule in (
        *CONFIG_RULES,
        *PLUGIN_RULES,
        *ENCRYPTION_RULES,
        *TLS_RULES,
        *SESSION_DEFAULT_RULES,
        *REPLICATION_RULES,
    ):
        if ctx.managed and rule_id in MANAGED_INAPPLICABLE_RULES:
            if skipped is not None:
                skipped.append(
                    {
                        "check": f"config_review.{rule_id}",
                        "reason": f"{MANAGED_SKIP_REASON} ({ctx.managed})",
                    }
                )
            continue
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
    platform: dict[str, Any] | None = None,
    skipped: list[dict[str, str]] | None = None,
    plugins: dict[str, Any] | None = None,
) -> list[Finding]:
    return run_config_rules(
        variables, status, info, user_data_bytes, role, platform, skipped, plugins
    )[0]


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
# config_drift: global variables compared across targets (source vs replicas, cluster members)

# Instance identity and volatile values: they differ on every healthy member.
DRIFT_IGNORED = frozenset(
    {
        "server_id",
        "server_uuid",
        "hostname",
        "report_host",
        "report_port",
        "report_password",
        "port",
        "socket",
        "pid_file",
        "datadir",
        "basedir",
        "tmpdir",
        "plugin_dir",
        "lc_messages_dir",
        "character_sets_dir",
        "secure_file_priv",
        "log_error",
        "general_log_file",
        "slow_query_log_file",
        "log_bin_basename",
        "log_bin_index",
        "relay_log",
        "relay_log_basename",
        "relay_log_index",
        "relay_log_info_file",
        "innodb_data_home_dir",
        "innodb_log_group_home_dir",
        "innodb_undo_directory",
        "innodb_directories",
        "innodb_buffer_pool_filename",
        "gtid_executed",
        "gtid_purged",
        "gtid_binlog_pos",
        "gtid_slave_pos",
        "gtid_current_pos",
        "gtid_binlog_state",
        "timestamp",
        "pseudo_thread_id",
        "version",
        "version_comment",
        "version_compile_os",
        "version_compile_machine",
        "wsrep_node_address",
        "wsrep_node_name",
        "group_replication_local_address",
    }
)
# Role differences that are normal: a replica is read only, a source is not.
DRIFT_ROLE_EXPECTED = frozenset({"read_only", "super_read_only", "innodb_read_only"})
# Replication or durability critical: drift is a warning.
DRIFT_CRITICAL = frozenset(
    {
        "binlog_format",
        "binlog_row_image",
        "gtid_mode",
        "enforce_gtid_consistency",
        "sync_binlog",
        "innodb_flush_log_at_trx_commit",
        "sql_mode",
        "character_set_server",
        "collation_server",
        "lower_case_table_names",
        "transaction_isolation",
        "tx_isolation",
        # replication filters: a source/replica mismatch silently drops or adds changes
        "replicate_do_db",
        "replicate_ignore_db",
        "replicate_do_table",
        "replicate_ignore_table",
        "replicate_wild_do_table",
        "replicate_wild_ignore_table",
        "replicate_rewrite_db",
        "binlog_do_db",
        "binlog_ignore_db",
    }
)
DRIFT_PACKET_VARIABLE = "max_allowed_packet"
_DRIFT_SECRET_NAME = re.compile(r"password|passwd|secret|token|_auth$|_key$|^wsrep_sst_auth", re.I)
_DRIFT_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}")
DRIFT_MAX_OTHER_LISTED = 20


def _drift_equal(a: Any, b: Any) -> bool:
    if str(a).strip().lower() == str(b).strip().lower():
        return True
    fa, fb = _to_float(a), _to_float(b)
    return fa is not None and fb is not None and fa == fb


def _drift_shown(name: str, value: Any) -> Any:
    return "<redacted>" if _DRIFT_SECRET_NAME.search(name) else value


def compare_variables(
    values: dict[str, dict[str, Any]], roles: dict[str, dict[str, Any] | None]
) -> dict[str, Any]:
    """Differences between the global variables of several targets. Pure.

    ``values``: target name to ``{variable: value}`` (reachable targets only). Only variables
    present on every target are compared; identity and volatile ones (``DRIFT_IGNORED``, values
    that start with the target's own datadir, timestamps) are skipped. Read-only differences
    where the read-only side is a replica are ``kind="expected"``; the rest is ``"drift"``.
    """
    names = sorted(values)
    common: set[str] | None = None
    union: set[str] = set()
    for v in values.values():
        keys = set(v)
        union |= keys
        common = keys if common is None else common & keys
    common = common or set()
    ignored = 0
    differences: list[dict[str, Any]] = []
    for var in sorted(common):
        if var in DRIFT_IGNORED:
            ignored += 1
            continue
        per = {t: values[t][var] for t in names}
        if any(_DRIFT_TIMESTAMP.match(str(x)) for x in per.values()):
            ignored += 1
            continue
        if all(
            (dd := str(values[t].get("datadir") or "")) and str(per[t]).startswith(dd)
            for t in names
        ):
            ignored += 1
            continue
        first = per[names[0]]
        if all(_drift_equal(first, per[t]) for t in names[1:]):
            continue
        kind = "drift"
        highlight = var == "sql_mode" and _source_replica_split({"values": per}, roles)
        if var in DRIFT_ROLE_EXPECTED:
            on = [t for t in names if _is_on(per[t])]
            if on and all((roles.get(t) or {}).get("replica") is True for t in on):
                kind = "expected"
        entry: dict[str, Any] = {
            "variable": var,
            "kind": kind,
            "values": {t: _drift_shown(var, per[t]) for t in names},
        }
        if highlight:
            entry["highlight"] = "sql_mode differs between source and replica"
        differences.append(entry)
    return {
        "differences": differences,
        "ignored_count": ignored,
        "partial_count": len(union - common),
    }


def _source_replica_split(item: dict[str, Any], roles: dict[str, dict[str, Any] | None]) -> bool:
    """True when the differing variable is on at least one replica and one non-replica target."""
    flags = {(roles.get(t) or {}).get("replica") for t in item["values"]}
    return True in flags and False in flags


def _packet_drift(item: dict[str, Any], roles: dict[str, dict[str, Any] | None]) -> bool:
    """max_allowed_packet smaller on a replica than on a non-replica (the source)."""
    vals = {t: _to_float(v) for t, v in item["values"].items()}
    reps = [x for t, x in vals.items() if (roles.get(t) or {}).get("replica") is True and x]
    srcs = [x for t, x in vals.items() if (roles.get(t) or {}).get("replica") is False and x]
    return bool(reps and srcs and min(reps) < max(srcs))


def drift_findings(
    differences: Sequence[dict[str, Any]], roles: dict[str, dict[str, Any] | None]
) -> list[Finding]:
    """Advisor findings for ``compare_variables`` output: a warning per drifted critical
    variable (and max_allowed_packet smaller on a replica), one info for the rest. A sql_mode
    that differs between a source and a replica also gets ``sql_mode_divergent`` next to the
    generic ``config_drift_sql_mode``."""
    out: list[Finding] = []
    others: list[str] = []
    for item in differences:
        if item["kind"] != "drift":
            continue
        var = item["variable"]
        shown = ", ".join(f"{t}={v}" for t, v in item["values"].items())
        if var == "sql_mode" and _source_replica_split(item, roles):
            out.append(
                make_finding(
                    "sql_mode_divergent",
                    "warning",
                    "replication",
                    "sql_mode differs between source and replica",
                    f"sql_mode: {shown}.",
                    "A statement valid on the source can fail or behave differently on the "
                    "replica. Align sql_mode through the server config on both sides after "
                    "deciding which value is intended.",
                )
            )
        if var in DRIFT_CRITICAL:
            out.append(
                make_finding(
                    f"config_drift_{var}",
                    "warning",
                    "replication",
                    f"{var} differs between targets",
                    f"{var}: {shown}.",
                    "This variable affects replication or durability; align it across the "
                    "members through the configuration file (and SET PERSIST on MySQL 8.0+, "
                    "or a restart) after checking which value is intended.",
                )
            )
        elif var == DRIFT_PACKET_VARIABLE and _packet_drift(item, roles):
            out.append(
                make_finding(
                    "config_drift_max_allowed_packet_replica",
                    "warning",
                    "replication",
                    "max_allowed_packet is smaller on a replica than on the source",
                    f"max_allowed_packet: {shown}.",
                    "A row event larger than the replica's limit stops the applier with error "
                    "1153. Raise the replica to at least the source value.",
                )
            )
        else:
            others.append(var)
    if others:
        listed = ", ".join(others[:DRIFT_MAX_OTHER_LISTED])
        more = len(others) - DRIFT_MAX_OTHER_LISTED
        out.append(
            make_finding(
                "config_drift_other",
                "info",
                "config",
                f"{len(others)} other variable(s) differ between targets",
                listed + (f" and {more} more" if more > 0 else "") + ".",
                "Check that the differences are intended (different hardware sizing is "
                "normal); see differences for the value per target.",
            )
        )
    return out
