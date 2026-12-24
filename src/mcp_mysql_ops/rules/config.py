"""Advisor rules: config. Pure functions; no I/O."""

from __future__ import annotations

import re
from typing import Any

from ..collectors import tls as tls_posture
from ..compat import ServerInfo, support_status
from ._core import _SKIP, GIB, Finding, Rule, _Ctx, _mib, _to_float, make_finding
from .config_drift import (  # noqa: F401
    _DRIFT_SECRET_NAME as _DRIFT_SECRET_NAME,
    _DRIFT_TIMESTAMP as _DRIFT_TIMESTAMP,
    DRIFT_CRITICAL as DRIFT_CRITICAL,
    DRIFT_IGNORED as DRIFT_IGNORED,
    DRIFT_MAX_OTHER_LISTED as DRIFT_MAX_OTHER_LISTED,
    DRIFT_PACKET_VARIABLE as DRIFT_PACKET_VARIABLE,
    DRIFT_ROLE_EXPECTED as DRIFT_ROLE_EXPECTED,
    _drift_equal as _drift_equal,
    _drift_shown as _drift_shown,
    _packet_drift as _packet_drift,
    _source_replica_split as _source_replica_split,
    compare_variables as compare_variables,
    drift_findings as drift_findings,
)
from .config_memory import (  # noqa: F401
    CACHE_AND_SECURITY_RULES as CACHE_AND_SECURITY_RULES,
    CACHE_RULE_MIN_UPTIME_SECONDS as CACHE_RULE_MIN_UPTIME_SECONDS,
    DEFAULT_ISOLATION as DEFAULT_ISOLATION,
    GLOBAL_BUFFERS as GLOBAL_BUFFERS,
    MEMORY_FORMULA as MEMORY_FORMULA,
    MEMORY_VARIABLES as MEMORY_VARIABLES,
    OPENED_DEFINITIONS_PER_SECOND as OPENED_DEFINITIONS_PER_SECOND,
    OPENED_TABLES_PER_SECOND as OPENED_TABLES_PER_SECOND,
    PER_CONNECTION_BUFFERS as PER_CONNECTION_BUFFERS,
    THREAD_CACHE_MIN_CONNECTIONS as THREAD_CACHE_MIN_CONNECTIONS,
    THREAD_CACHE_MIN_UPTIME_SECONDS as THREAD_CACHE_MIN_UPTIME_SECONDS,
    THREAD_CACHE_MISS_PCT as THREAD_CACHE_MISS_PCT,
    _file_per_table as _file_per_table,
    _isolation as _isolation,
    _local_infile as _local_infile,
    _open_files_limit as _open_files_limit,
    _query_cache as _query_cache,
    _rate as _rate,
    _secure_file_priv as _secure_file_priv,
    _skip_name_resolve as _skip_name_resolve,
    _status_num as _status_num,
    _table_definition_cache as _table_definition_cache,
    _table_open_cache as _table_open_cache,
    _thread_cache as _thread_cache,
    memory_estimate as memory_estimate,
)
from .config_optimizer import (  # noqa: F401
    _MARIADB_DEFAULT_ON as _MARIADB_DEFAULT_ON,
    _MARIADB_DEFAULTS as _MARIADB_DEFAULTS,
    _MYSQL_DEFAULT_ON as _MYSQL_DEFAULT_ON,
    OPTIMIZER_MAX_LISTED as OPTIMIZER_MAX_LISTED,
    OPTIMIZER_RULES as OPTIMIZER_RULES,
    _derived_merge as _derived_merge,
    _flags as _flags,
    _ibtmp_unbounded as _ibtmp_unbounded,
    _invisible_indexes as _invisible_indexes,
    _mariadb_nondefault as _mariadb_nondefault,
    _mariadb_pool_size as _mariadb_pool_size,
    _max_conn_vs_pool_threads as _max_conn_vs_pool_threads,
    _optimizer_disabled as _optimizer_disabled,
    _pool_active as _pool_active,
    _pool_size_other as _pool_size_other,
    _tmp_table_size_vs_heap as _tmp_table_size_vs_heap,
    parse_optimizer_switch as parse_optimizer_switch,
)
from .config_plugins import (  # noqa: F401
    _AUDIT_NAMES as _AUDIT_NAMES,
    _FILE_KEY_PROVIDERS as _FILE_KEY_PROVIDERS,
    _MARIADB_KEY_PLUGINS as _MARIADB_KEY_PLUGINS,
    _MARIADB_LOG_ENCRYPT_VARS as _MARIADB_LOG_ENCRYPT_VARS,
    _MARIADB_PWD_NAMES as _MARIADB_PWD_NAMES,
    _MYSQL_LOG_ENCRYPT_VARS as _MYSQL_LOG_ENCRYPT_VARS,
    _MYSQL_PWD_NAMES as _MYSQL_PWD_NAMES,
    _PLUGIN_MAX_LISTED as _PLUGIN_MAX_LISTED,
    ENCRYPTION_RULES as ENCRYPTION_RULES,
    PLUGIN_RULES as PLUGIN_RULES,
    _audit_missing as _audit_missing,
    _components_unreadable as _components_unreadable,
    _enc_default_off as _enc_default_off,
    _enc_key_in_file as _enc_key_in_file,
    _enc_keyring_missing as _enc_keyring_missing,
    _enc_logs_off as _enc_logs_off,
    _encrypted_count as _encrypted_count,
    _have_any as _have_any,
    _keyring_loaded as _keyring_loaded,
    _password_validation_missing as _password_validation_missing,
    _plugin_deprecated as _plugin_deprecated,
    _plugin_names as _plugin_names,
    _plugin_not_active as _plugin_not_active,
    _plugins_ready as _plugins_ready,
)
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
    "binlog_expire_logs_auto_purge",
    "slave_connections_needed_for_purge",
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
    if c.has("binlog_expire_logs_auto_purge") and not c.on("binlog_expire_logs_auto_purge"):
        return make_finding(
            "binlog_never_purged",
            "warning",
            "storage",
            "Binary logs are never purged automatically",
            "binlog_expire_logs_auto_purge is OFF, so the expiry settings are ignored and binlog "
            "files grow until the disk is full.",
            managed_binlog_hint(
                c.platform,
                "Set binlog_expire_logs_auto_purge = ON, or make sure an external job purges the "
                "binary logs.",
            ),
        )
    seconds = c.num("binlog_expire_logs_seconds") or 0.0
    days = c.num("expire_logs_days") or 0.0
    effective = seconds if seconds > 0 else days * 86400
    if effective == 0:
        # binlog_expire_logs_seconds: MySQL 8.0.1+, MariaDB 10.6.1+. Older servers only have days.
        has_seconds_var = (
            c.info.at_least(10, 6, 1) if c.info.is_mariadb else c.info.at_least(8, 0, 1)
        )
        if has_seconds_var:
            detail = (
                "Both binlog_expire_logs_seconds and expire_logs_days are 0, so binlog files grow "
                "until the disk is full."
            )
            advice = (
                "Set binlog_expire_logs_seconds to at least the backup interval plus the replica "
                "lag budget (for example 604800)."
            )
        else:
            detail = "expire_logs_days is 0, so binlog files grow until the disk is full."
            advice = (
                "Set expire_logs_days to at least the backup interval plus the replica lag budget, "
                "in days (for example 7)."
            )
        return make_finding(
            "binlog_never_purged",
            "warning",
            "storage",
            "Binary logs are never purged automatically",
            detail,
            managed_binlog_hint(c.platform, advice),
        )
    needed = c.num("slave_connections_needed_for_purge") if c.info.is_mariadb else None
    connected = _to_float(c.status.get("Slaves_connected"))
    if needed and connected is not None and connected < needed:
        return make_finding(
            "binlog_never_purged",
            "warning",
            "storage",
            "Binary logs are never purged automatically",
            f"Automatic purge waits for slave_connections_needed_for_purge = {needed:.0f} "
            f"connected replica(s) and {connected:.0f} are connected, so binlog files grow until "
            "the disk is full.",
            "Set slave_connections_needed_for_purge = 0 if this server has no replicas; otherwise "
            "reconnect them.",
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
    # MySQL 5.7.8+ and MariaDB 10.5.2+ have it; an older MariaDB lacks the variable.
    too_old = not c.info.is_mariadb and not c.info.at_least(5, 7, 8)
    if too_old or not c.has("require_secure_transport"):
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
_RDS_RETENTION_REASON = (
    "binary log retention is set by 'binlog retention hours', which this tool cannot see; an "
    "administrator can read it with CALL mysql.rds_show_configuration"
)
# Rules that read a setting the platform replaces with its own: (platform, rule id) -> reason.
PLATFORM_INAPPLICABLE_RULES = {
    ("aurora", "binlog_disabled"): (
        "point-in-time recovery comes from cluster storage, not the binary log"
    ),
    ("aurora", "binlog_retention"): _RDS_RETENTION_REASON,
    ("rds", "binlog_retention"): _RDS_RETENTION_REASON,
}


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
        blind = PLATFORM_INAPPLICABLE_RULES.get((ctx.managed or "", rule_id))
        if blind:
            if skipped is not None:
                skipped.append(
                    {
                        "check": f"config_review.{rule_id}",
                        "reason": f"{MANAGED_SKIP_REASON} ({ctx.managed}): {blind}",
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
