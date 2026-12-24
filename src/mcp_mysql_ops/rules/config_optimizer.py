"""Advisor rules: config optimizer and concurrency. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import _SKIP, Rule, _Ctx, _mib, _to_float, make_finding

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
_MYSQL_DEFAULT_ON = ("index_merge", "mrr", "hash_join", "block_nested_loop")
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
    # hash_join only has an effect on 8.0.18; from 8.0.20 block_nested_loop controls hash joins.
    applies = {
        "hash_join": c.info.version == (8, 0, 18),
        "block_nested_loop": c.info.at_least(8, 0, 20),
    }
    off = [n for n in names if flags.get(n) is False and applies.get(n, True)]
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
