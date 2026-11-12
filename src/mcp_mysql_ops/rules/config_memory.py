"""Advisor rules: config memory and cache. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import _SKIP, Rule, _Ctx, _to_float, make_finding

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
