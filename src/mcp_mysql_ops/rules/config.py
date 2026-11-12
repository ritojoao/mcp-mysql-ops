"""Advisor rules: config. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from ..compat import ServerInfo
from ._core import _SKIP, GIB, Finding, Rule, _Ctx, _is_on, _mib, _to_float, make_finding
from .replication import REPLICATION_RULES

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
        if var in DRIFT_ROLE_EXPECTED:
            on = [t for t in names if _is_on(per[t])]
            if on and all((roles.get(t) or {}).get("replica") is True for t in on):
                kind = "expected"
        differences.append(
            {
                "variable": var,
                "kind": kind,
                "values": {t: _drift_shown(var, per[t]) for t in names},
            }
        )
    return {
        "differences": differences,
        "ignored_count": ignored,
        "partial_count": len(union - common),
    }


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
    variable (and max_allowed_packet smaller on a replica), one info for the rest."""
    out: list[Finding] = []
    others: list[str] = []
    for item in differences:
        if item["kind"] != "drift":
            continue
        var = item["variable"]
        shown = ", ".join(f"{t}={v}" for t, v in item["values"].items())
        if var in DRIFT_CRITICAL:
            out.append(
                make_finding(
                    f"config_drift_{var}",
                    "warning",
                    "replication",
                    f"{var} differs between targets",
                    f"{var}: {shown}.",
                    "This variable affects replication or durability; align it across the "
                    "members through the configuration file and SET PERSIST (or a restart) "
                    "after checking which value is intended.",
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
