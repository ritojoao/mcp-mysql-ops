"""Pure rule engines: configuration review, schema review helpers and the health report.

Nothing here does I/O. tools.py gathers the inputs (variables, status, catalog rows)
and these functions turn them into findings, so every rule can be unit tested with
plain dict fixtures.
"""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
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
)

_SKIP = object()  # rule cannot be evaluated on this server (variable does not exist)


class _Ctx:
    def __init__(
        self, variables: dict[str, Any], info: ServerInfo, user_data_bytes: int | None
    ) -> None:
        self.v = variables
        self.info = info
        self.data = user_data_bytes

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


def run_config_rules(
    variables: dict[str, Any],
    status: dict[str, Any],
    info: ServerInfo,
    user_data_bytes: int | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return (findings, ids of the rules that could be evaluated on this server).

    ``status`` is accepted for symmetry with the other inputs; no current rule needs a counter.
    """
    ctx = _Ctx(variables, info, user_data_bytes)
    findings: list[Finding] = []
    checked: list[str] = []
    for rule_id, rule in CONFIG_RULES:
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
) -> list[Finding]:
    return run_config_rules(variables, status, info, user_data_bytes)[0]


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


def review_schema(
    tables: Sequence[dict[str, Any]],
    pk_less: Sequence[dict[str, Any]],
    stats: Sequence[dict[str, Any]],
    autoinc: Sequence[dict[str, Any]],
    limit: int = 200,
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
        "redundant_indexes": section(find_redundant_indexes(stats)),
        "non_utf8mb4_tables": {**section(charset), "severity": "info"},
        "auto_increment_near_limit": {
            **section(auto_increment_risks(autoinc)),
            "threshold_pct": AUTO_INCREMENT_THRESHOLD_PCT,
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


def _replication_findings(rep: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    out: list[Finding] = []
    for section in ("replica", "binlog", "appliers"):
        reason = _unavailable_reason(rep.get(section))
        if reason:
            skipped.append(_skipped(f"replication.{section}", reason))
    for key, msg in (rep.get("errors") or {}).items():
        skipped.append(_skipped(f"replication.{key}", msg))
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
    return out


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


def _account_findings(users: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    reason = _unavailable_reason(users)
    if reason:
        skipped.append(_skipped("users", reason))
        return []
    out: list[Finding] = []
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
    return out


def evaluate_health(inputs: dict[str, Any]) -> dict[str, Any]:
    """Build the ranked health report from gathered inputs. Pure.

    Every key is optional; a missing key means that check was not run. A value shaped
    ``{"available": False, "reason": ...}`` moves the check to ``skipped_checks``.
    Keys: server, info, variables, status, user_data_bytes, replication, innodb, long_transactions,
    lock_waits, users, error_log, query_review, skipped_checks.
    """
    skipped: list[dict[str, str]] = list(inputs.get("skipped_checks") or [])
    findings: list[Finding] = []
    variables = inputs.get("variables") or {}

    if inputs.get("status") is not None:
        findings += status_findings(inputs["status"], variables)
    if inputs.get("info") is not None and variables:
        findings += review_config(
            variables, inputs.get("status") or {}, inputs["info"], inputs.get("user_data_bytes")
        )
    if inputs.get("replication") is not None:
        findings += _replication_findings(inputs["replication"], skipped)
    if inputs.get("innodb") is not None:
        findings += innodb_findings(inputs["innodb"], skipped)
    if inputs.get("long_transactions") is not None:
        findings += _transaction_findings(inputs["long_transactions"], skipped)
    if inputs.get("lock_waits") is not None:
        findings += _lock_findings(inputs["lock_waits"], skipped)
    if inputs.get("users") is not None:
        findings += _account_findings(inputs["users"], skipped)
    if inputs.get("error_log") is not None:
        findings += _error_log_findings(inputs["error_log"], skipped)
    if inputs.get("query_review") is not None:
        findings += _query_review_health(inputs["query_review"], findings, skipped)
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
