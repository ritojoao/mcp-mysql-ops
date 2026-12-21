"""Advisor rules: schema. Pure functions; no I/O."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from ..compat import ServerInfo
from ._core import Finding, make_finding
from .schema_columns import (  # noqa: F401
    _STATS_OPTION_RE as _STATS_OPTION_RE,
    _UTF8MB3_NAMES as _UTF8MB3_NAMES,
    STATS_DRIFT_MIN_ROWS as STATS_DRIFT_MIN_ROWS,
    STATS_DRIFT_PCT as STATS_DRIFT_PCT,
    STATS_HOT_OPERATIONS as STATS_HOT_OPERATIONS,
    _column_ref as _column_ref,
    _is_unsigned as _is_unsigned,
    column_collation_drift_items as column_collation_drift_items,
    column_collation_sections as column_collation_sections,
    fk_mismatch_findings as fk_mismatch_findings,
    fk_type_mismatch_items as fk_type_mismatch_items,
    fk_type_mismatch_section as fk_type_mismatch_section,
    index_stats_drift as index_stats_drift,
    parse_stats_options as parse_stats_options,
    scan_truncated_finding as scan_truncated_finding,
    table_stats_drift_findings as table_stats_drift_findings,
    utf8mb3_column_items as utf8mb3_column_items,
)
from .schema_indexes import (  # noqa: F401
    _COLTYPE_RE as _COLTYPE_RE,
    AUTO_INCREMENT_THRESHOLD_PCT as AUTO_INCREMENT_THRESHOLD_PCT,
    INT_MAX as INT_MAX,
    _bq as _bq,
    _col_label as _col_label,
    _index_groups as _index_groups,
    _is_left_prefix as _is_left_prefix,
    _redundant_section as _redundant_section,
    auto_increment_max as auto_increment_max,
    auto_increment_risks as auto_increment_risks,
    auto_increment_usage_pct as auto_increment_usage_pct,
    find_redundant_indexes as find_redundant_indexes,
    fk_backing_indexes as fk_backing_indexes,
    index_removal_advice as index_removal_advice,
    safer_step as safer_step,
    tables_with_unique_not_null as tables_with_unique_not_null,
    with_safer_step as with_safer_step,
)
from .schema_objects import (  # noqa: F401
    _EVENTS_OFF as _EVENTS_OFF,
    _OSC_SHADOW_RE as _OSC_SHADOW_RE,
    _OSC_SUFFIX_TOOL as _OSC_SUFFIX_TOOL,
    _OSC_TRIGGER_RE as _OSC_TRIGGER_RE,
    CAPACITY_DOMINANCE_PCT as CAPACITY_DOMINANCE_PCT,
    CAPACITY_MIN_TOTAL_BYTES as CAPACITY_MIN_TOTAL_BYTES,
    CAPACITY_RECLAIM_MIN_BYTES as CAPACITY_RECLAIM_MIN_BYTES,
    CAPACITY_RECLAIM_MIN_PCT as CAPACITY_RECLAIM_MIN_PCT,
    OSC_CHECK_HINT as OSC_CHECK_HINT,
    REDACTED_DEFAULT as REDACTED_DEFAULT,
    SCHEMA_DIFF_MAX_ITEMS as SCHEMA_DIFF_MAX_ITEMS,
    SYSTEM_DEFINER_USERS as SYSTEM_DEFINER_USERS,
    _capped as _capped,
    _gib as _gib,
    _host_regex as _host_regex,
    _is_super as _is_super,
    _norm_default as _norm_default,
    _object_names as _object_names,
    _show_default as _show_default,
    capacity_findings as capacity_findings,
    diff_schema_snapshots as diff_schema_snapshots,
    find_account as find_account,
    review_osc_leftovers as review_osc_leftovers,
    review_stored_objects as review_stored_objects,
    split_definer as split_definer,
    stored_object_findings as stored_object_findings,
)
from .schema_partitions import (  # noqa: F401
    _TO_DAYS_OFFSET as _TO_DAYS_OFFSET,
    FRAGMENTATION_MIN_FREE_BYTES as FRAGMENTATION_MIN_FREE_BYTES,
    FRAGMENTATION_MIN_FREE_PCT as FRAGMENTATION_MIN_FREE_PCT,
    PARTITION_COUNT_WARNING as PARTITION_COUNT_WARNING,
    PARTITION_DETAIL_LIMIT as PARTITION_DETAIL_LIMIT,
    PARTITION_HARD_LIMIT as PARTITION_HARD_LIMIT,
    PARTITION_SKEW_MIN_PARTITIONS as PARTITION_SKEW_MIN_PARTITIONS,
    PARTITION_SKEW_MIN_ROWS as PARTITION_SKEW_MIN_ROWS,
    PARTITION_SKEW_PCT as PARTITION_SKEW_PCT,
    STALE_STATS_AGE_DAYS as STALE_STATS_AGE_DAYS,
    STALE_STATS_ROWS_DIFF_PCT as STALE_STATS_ROWS_DIFF_PCT,
    _is_maxvalue as _is_maxvalue,
    _partition_item as _partition_item,
    _section as _section,
    boundary_datetime as boundary_datetime,
    fragmentation_items as fragmentation_items,
    next_range_boundary_gap as next_range_boundary_gap,
    partition_items as partition_items,
    partition_list as partition_list,
    range_window_item as range_window_item,
    review_partitions as review_partitions,
    review_storage as review_storage,
    stale_stats_items as stale_stats_items,
    storage_thresholds as storage_thresholds,
)

ENGINE_SYSTEM_SCHEMAS = frozenset({"mysql", "information_schema", "performance_schema", "sys"})
NON_TRANSACTIONAL_ENGINES = {  # engine (lower case) -> (display name, severity)
    "myisam": ("MyISAM", "warning"),
    "aria": ("Aria", "warning"),
    "memory": ("MEMORY", "info"),
    "heap": ("MEMORY", "info"),
    "archive": ("ARCHIVE", "info"),
    "csv": ("CSV", "info"),
}
OLD_ROW_FORMATS = ("redundant", "compact")
ENGINE_FINDING_SAMPLE = 5  # table names quoted in a finding; the section holds the rest


def _table_names(rows: Sequence[dict[str, Any]]) -> str:
    names = [f"{r['TABLE_SCHEMA']}.{r['TABLE_NAME']}" for r in rows[:ENGINE_FINDING_SAMPLE]]
    more = len(rows) - len(names)
    return ", ".join(names) + (f" and {more} more" if more > 0 else "")


def engine_review_findings(
    tables: Sequence[dict[str, Any]],
    info: ServerInfo | None = None,
    binlog: dict[str, Any] | None = None,
) -> list[Finding]:
    """Engine and row-format findings from information_schema.TABLES rows. Pure.

    ``tables`` rows carry TABLE_SCHEMA, TABLE_NAME, ENGINE and (optionally) ROW_FORMAT.
    ``binlog`` is ``{"log_bin": ..., "binlog_format": ..., "read_only": ...}`` from the variables;
    None skips the replication rule. Aria is the MariaDB system-table engine, so it is info-level
    in system schemas and a warning in user schemas.
    """
    out: list[Finding] = []
    user: list[dict[str, Any]] = []
    for r in tables:
        spec = NON_TRANSACTIONAL_ENGINES.get(str(r.get("ENGINE") or "").lower())
        if spec is None:
            continue
        if str(r.get("TABLE_SCHEMA")).lower() in ENGINE_SYSTEM_SCHEMAS:
            continue  # system tables are the server's own business
        user.append({**r, "_name": spec[0], "_sev": spec[1]})
    if user:
        counts: dict[str, int] = defaultdict(int)
        for r in user:
            counts[r["_name"]] += 1
        worst = "warning" if any(r["_sev"] == "warning" for r in user) else "info"
        kinds = ", ".join(f"{n} x{c}" for n, c in sorted(counts.items()))
        out.append(
            make_finding(
                "schema_non_innodb_user_tables",
                worst,
                "schema",
                f"{len(user)} user table(s) use a non-transactional engine",
                f"{kinds}: {_table_names(user)}.",
                "These engines have no crash recovery or row-level locking (MyISAM and Aria "
                "lock the whole table on writes). Plan a move to InnoDB per table, rehearsed on a "
                "replica; ddl_advice(operation='optimize') explains the rebuild cost.",
            )
        )
    modern = info is None or (
        info.at_least(10, 2, 0) if info.is_mariadb else info.at_least(8, 0, 0)
    )
    if modern:
        old = [
            r
            for r in tables
            if str(r.get("ENGINE") or "").lower() == "innodb"
            and str(r.get("ROW_FORMAT") or "").lower() in OLD_ROW_FORMATS
            and str(r.get("TABLE_SCHEMA")).lower() not in ENGINE_SYSTEM_SCHEMAS
        ]
        if old:
            fmts = sorted({str(r["ROW_FORMAT"]).upper() for r in old})
            out.append(
                make_finding(
                    "schema_old_row_format",
                    "info",
                    "schema",
                    f"{len(old)} InnoDB table(s) use the {'/'.join(fmts)} row format",
                    f"{_table_names(old)}.",
                    "DYNAMIC is the default row format and stores long columns off page with a "
                    "smaller on-page footprint. Switch with ALTER TABLE ... ROW_FORMAT=DYNAMIC as "
                    "a "
                    "planned operator change (it rebuilds the table; ddl_advice covers the cost).",
                )
            )
    if binlog is not None and user and _is_on_value(binlog.get("log_bin")):
        replica_hint = (
            " read_only is on, so this server looks like a replica."
            if _is_on_value(binlog.get("read_only"))
            else ""
        )
        out.append(
            make_finding(
                "schema_myisam_with_replication",
                "warning",
                "schema",
                "Non-transactional tables are written through the binary log",
                f"log_bin is on (binlog_format = {binlog.get('binlog_format', 'unknown')}) and "
                f"{len(user)} table(s) are non-transactional: {_table_names(user)}. Their changes "
                "are not rolled back with a failed transaction and are not crash-safe, so a "
                f"replica can diverge after a crash or a failed multi-statement transaction."
                f"{replica_hint}",
                "Move the tables that take writes to InnoDB; keep MEMORY tables only for data "
                "that may be lost (they are empty after a restart on every server).",
            )
        )
    return out


def _is_on_value(value: Any) -> bool:
    return str(value).strip().upper() in ("ON", "1", "YES", "TRUE")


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
    by_engine: dict[str, int] = defaultdict(int)
    for r in pk_less:
        by_engine[str(r.get("ENGINE") or "unknown")] += 1
    return {
        "tables_without_primary_key": {
            **section(no_pk),
            "by_engine": dict(sorted(by_engine.items())),
        },
        "non_innodb_tables": section(non_innodb),
        "redundant_indexes": _redundant_section(find_redundant_indexes(stats), limit, info),
        "non_utf8mb4_tables": {**section(charset), "severity": "info"},
        "auto_increment_near_limit": {
            **section(auto_increment_risks(autoinc)),
            "threshold_pct": AUTO_INCREMENT_THRESHOLD_PCT,
        },
    }
