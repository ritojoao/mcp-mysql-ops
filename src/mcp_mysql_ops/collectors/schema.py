"""Schema and storage collectors: sizes, unused indexes, schema review, table detail (read-only)."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime
from typing import Any

import pymysql

from .. import advisor
from ..db import Session
from ._common import (
    _ACCESS_DENIED,
    _SYS_PLACEHOLDERS,
    QUERY_TEXT_MAX,
    SYSTEM_SCHEMAS,
    _ms,
    _num,
    _perf_schema_on,
    _unavailable,
    clamp,
    fmt_bytes,
    is_timeout,
    scan_cap,
    timeout_reason,
    truncation_note,
)
from .histograms import histograms_by_column, parse_timestamp, read_histograms
from .innodb import _server_now


def table_sizes(
    s: Session, schema: str | None = None, limit: int = 20, fresh_stats: bool = False
) -> dict[str, Any]:
    if fresh_stats and s.info.has_stats_expiry:
        s.try_set("SET SESSION information_schema_stats_expiry = 0")
    where = ["TABLE_TYPE = 'BASE TABLE'", f"TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})"]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("TABLE_SCHEMA = %s")
        args.append(schema)
    limit = clamp(limit, 1, 1000)
    args.append(limit)
    try:
        rows = _table_sizes_rows(s, where, args)
    except pymysql.err.MySQLError as exc:
        if not is_timeout(exc):
            raise
        return _unavailable(timeout_reason(exc))
    return _table_sizes_result(s, rows, schema, limit, fresh_stats)


def _table_sizes_rows(s: Session, where: list[str], args: list[Any]) -> list[dict[str, Any]]:
    return s.all(
        f"""SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, ENGINE AS engine,
                   ROW_FORMAT AS row_format, TABLE_ROWS AS rows_estimate,
                   DATA_LENGTH AS data_bytes, INDEX_LENGTH AS index_bytes,
                   DATA_FREE AS free_bytes, DATA_LENGTH + INDEX_LENGTH AS total_bytes,
                   UPDATE_TIME AS update_time
            FROM information_schema.TABLES
            WHERE {" AND ".join(where)}
            ORDER BY total_bytes DESC
            LIMIT %s""",
        args,
    )


def _table_sizes_result(
    s: Session, rows: list[dict[str, Any]], schema: str | None, limit: int, fresh_stats: bool
) -> dict[str, Any]:
    for r in rows:
        r["total_size"] = fmt_bytes(r["total_bytes"])
        total = _num(r["total_bytes"]) + _num(r["free_bytes"])
        r["free_pct"] = round(_num(r["free_bytes"]) / total * 100, 1) if total else 0.0
    note = None
    if s.info.has_stats_expiry and not fresh_stats:
        note = (
            "MySQL 8 caches these statistics (information_schema_stats_expiry); "
            "pass fresh_stats=true for current values."
        )
    out: dict[str, Any] = {"tables": rows, "note": note}
    trunc = truncation_note(s, "table_sizes", limit, len(rows), schema)
    if trunc:
        out["truncated"] = True
        out["truncation"] = trunc
    return out


def index_sizes(s: Session, schema: str | None = None, limit: int = 30) -> dict[str, Any]:
    where = ["s.stat_name = 'size'", f"s.database_name NOT IN ({_SYS_PLACEHOLDERS})"]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("s.database_name = %s")
        args.append(schema)
    limit = clamp(limit, 1, 1000)
    args.append(limit)
    try:
        rows = s.all(
            f"""SELECT s.database_name AS table_schema, s.table_name, s.index_name,
                       s.stat_value AS pages, s.stat_value * @@innodb_page_size AS size_bytes
                FROM mysql.innodb_index_stats s
                WHERE {" AND ".join(where)}
                ORDER BY size_bytes DESC
                LIMIT %s""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        if is_timeout(exc):
            return _unavailable(timeout_reason(exc))
        return _unavailable(f"mysql.innodb_index_stats not readable: {exc.args[-1]}")
    for r in rows:
        r["size"] = fmt_bytes(r["size_bytes"])
    out: dict[str, Any] = {
        "available": True,
        "indexes": rows,
        "note": "Sizes come from persistent InnoDB stats.",
    }
    trunc = truncation_note(s, "index_sizes", limit, len(rows), schema)
    if trunc:
        out["truncated"] = True
        out["truncation"] = trunc
    return out


def unused_indexes(s: Session, schema: str | None = None, limit: int = 50) -> dict[str, Any]:
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    where = [
        "u.INDEX_NAME IS NOT NULL",
        "u.INDEX_NAME <> 'PRIMARY'",
        "u.COUNT_READ = 0",
        "st.NON_UNIQUE = 1",  # UNIQUE indexes enforce constraints; never suggest dropping them
        f"u.OBJECT_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("u.OBJECT_SCHEMA = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 1000))
    rows = s.all(
        f"""SELECT u.OBJECT_SCHEMA AS table_schema, u.OBJECT_NAME AS table_name,
                   u.INDEX_NAME AS index_name, u.COUNT_WRITE AS writes_since_start
            FROM performance_schema.table_io_waits_summary_by_index_usage u
            JOIN information_schema.STATISTICS st
              ON st.TABLE_SCHEMA = u.OBJECT_SCHEMA AND st.TABLE_NAME = u.OBJECT_NAME
             AND st.INDEX_NAME = u.INDEX_NAME AND st.SEQ_IN_INDEX = 1
            WHERE {" AND ".join(where)}
            ORDER BY u.OBJECT_SCHEMA, u.OBJECT_NAME, u.INDEX_NAME
            LIMIT %s""",
        args,
    )
    uptime = int(_num(s.status(["Uptime"]).get("Uptime")))
    for row in rows:
        advisor.with_safer_step(s.info, row)
    result: dict[str, Any] = {
        "available": True,
        "indexes": rows,
        "observed_for_seconds": uptime,
        "note": "Non-unique indexes never read since server start (writes still cost). UNIQUE "
        "indexes are never listed because they enforce constraints. Counters reset on "
        "restart; an index used only by monthly jobs can look unused.",
    }
    removal_note = advisor.index_removal_advice(s.info)[1]
    if removal_note and rows:
        result["safer_step_note"] = removal_note
    return result


# ---------------------------------------------------------------------------
# Configuration and accounts


def schema_review(s: Session, schema: str | None = None, limit: int = 200) -> dict[str, Any]:
    """Design problems visible in information_schema alone (no performance_schema needed)."""
    limit = clamp(limit, 1, 1000)
    if s.info.has_stats_expiry:
        s.try_set("SET SESSION information_schema_stats_expiry = 0")  # fresh AUTO_INCREMENT
    flt_t, flt_c = "", ""
    sch_args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        flt_t, flt_c = " AND t.TABLE_SCHEMA = %s", " AND c.TABLE_SCHEMA = %s"
        sch_args.append(schema)
    notes: list[dict[str, Any]] = []
    skipped: list[dict[str, str]] = []
    tcap, scap = scan_cap(s, "tables"), scan_cap(s, "statistics")

    def scan(name: str, cap: int, sql: str) -> list[dict[str, Any]]:
        try:
            rows = s.all(sql, sch_args)
        except pymysql.err.MySQLError as exc:
            if not is_timeout(exc):
                raise
            skipped.append({"check": f"schema_review.{name}", "reason": timeout_reason(exc)})
            notes.append({"collector": name, "truncated": True, "cap": cap, "timed_out": True})
            return []
        note = truncation_note(s, name, cap, len(rows), schema)
        if note:
            notes.append(note)
        return rows

    tables = scan(
        "tables",
        tcap,
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                   t.ENGINE AS ENGINE, t.TABLE_COLLATION AS TABLE_COLLATION,
                   t.TABLE_ROWS AS TABLE_ROWS, t.DATA_LENGTH AS DATA_LENGTH,
                   t.INDEX_LENGTH AS INDEX_LENGTH, t.DATA_FREE AS DATA_FREE
            FROM information_schema.TABLES t
            WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME LIMIT {tcap}""",
    )
    pk_less = scan(
        "pk_less_tables",
        tcap,
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME, t.ENGINE AS ENGINE
            FROM information_schema.TABLES t
            WHERE t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
              AND NOT EXISTS (
                  SELECT 1 FROM information_schema.TABLE_CONSTRAINTS k
                  WHERE k.TABLE_SCHEMA = t.TABLE_SCHEMA AND k.TABLE_NAME = t.TABLE_NAME
                    AND k.CONSTRAINT_TYPE = 'PRIMARY KEY')
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME LIMIT {tcap}""",
    )
    stats = scan(
        "statistics",
        scap,
        f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                   t.INDEX_NAME AS INDEX_NAME, t.NON_UNIQUE AS NON_UNIQUE,
                   t.SEQ_IN_INDEX AS SEQ_IN_INDEX, t.COLUMN_NAME AS COLUMN_NAME,
                   t.SUB_PART AS SUB_PART, t.INDEX_TYPE AS INDEX_TYPE, t.NULLABLE AS NULLABLE
            FROM information_schema.STATISTICS t
            WHERE t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME, t.INDEX_NAME, t.SEQ_IN_INDEX LIMIT {scap}""",
    )
    autoinc = scan(
        "auto_increment",
        tcap,
        f"""SELECT c.TABLE_SCHEMA AS TABLE_SCHEMA, c.TABLE_NAME AS TABLE_NAME,
                   c.COLUMN_NAME AS COLUMN_NAME, c.COLUMN_TYPE AS COLUMN_TYPE,
                   t.AUTO_INCREMENT AS AUTO_INCREMENT
            FROM information_schema.COLUMNS c
            JOIN information_schema.TABLES t
              ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
            WHERE c.EXTRA LIKE '%%auto_increment%%' AND t.AUTO_INCREMENT IS NOT NULL
              AND c.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_c}
            LIMIT {tcap}""",
    )
    report = advisor.review_schema(tables, pk_less, stats, autoinc, limit, s.info)
    report.update(_storage_report(s, tables, schema, limit))
    report["partitions"] = _partition_report(s, flt_t, sch_args, limit, notes, schema)
    report["fk_type_mismatch"] = fk_type_mismatch_report(s, schema, limit, skipped)
    report.update(column_collation_report(s, schema, limit, skipped))
    report["stale_histograms"] = _stale_histogram_report(s, schema, limit, skipped)
    report["stored_objects"] = stored_objects_report(s, schema, limit, skipped)
    for section in ("fk_type_mismatch", "column_collation_drift"):
        if report[section].get("scan_note"):
            notes.append(report[section]["scan_note"])
    return {
        "schema": schema,
        "tables_checked": len(tables),
        "truncated": bool(notes),
        "truncation": notes,
        "skipped_checks": skipped,
        **report,
    }


def _missing_section(name: str, reason: str, skipped: list[dict[str, str]]) -> dict[str, Any]:
    skipped.append({"check": name, "reason": reason})
    return {"available": False, "reason": reason, "count": 0, "truncated": False, "items": []}


def fk_type_mismatch_report(
    s: Session, schema: str | None, limit: int, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    """Foreign keys whose child and parent columns differ in type, signedness or collation.

    One catalog query (KEY_COLUMN_USAGE joined to COLUMNS for the child and the parent
    column); fail-soft into ``skipped``.
    """
    args: list[Any] = list(SYSTEM_SCHEMAS)
    flt = ""
    if schema:
        flt = " AND k.TABLE_SCHEMA = %s"
        args.append(schema)
    cap = scan_cap(s, "columns")
    try:
        rows = s.all(
            f"""SELECT k.TABLE_SCHEMA AS child_schema, k.TABLE_NAME AS child_table,
                       k.COLUMN_NAME AS child_column, k.CONSTRAINT_NAME AS constraint_name,
                       k.REFERENCED_TABLE_SCHEMA AS parent_schema,
                       k.REFERENCED_TABLE_NAME AS parent_table,
                       k.REFERENCED_COLUMN_NAME AS parent_column,
                       cc.DATA_TYPE AS child_data_type, cc.COLUMN_TYPE AS child_column_type,
                       cc.CHARACTER_MAXIMUM_LENGTH AS child_length,
                       cc.COLLATION_NAME AS child_collation,
                       pc.DATA_TYPE AS parent_data_type, pc.COLUMN_TYPE AS parent_column_type,
                       pc.CHARACTER_MAXIMUM_LENGTH AS parent_length,
                       pc.COLLATION_NAME AS parent_collation
                FROM information_schema.KEY_COLUMN_USAGE k
                JOIN information_schema.COLUMNS cc
                  ON cc.TABLE_SCHEMA = k.TABLE_SCHEMA AND cc.TABLE_NAME = k.TABLE_NAME
                 AND cc.COLUMN_NAME = k.COLUMN_NAME
                JOIN information_schema.COLUMNS pc
                  ON pc.TABLE_SCHEMA = k.REFERENCED_TABLE_SCHEMA
                 AND pc.TABLE_NAME = k.REFERENCED_TABLE_NAME
                 AND pc.COLUMN_NAME = k.REFERENCED_COLUMN_NAME
                WHERE k.REFERENCED_TABLE_NAME IS NOT NULL
                  AND k.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt}
                ORDER BY k.TABLE_SCHEMA, k.TABLE_NAME, k.CONSTRAINT_NAME, k.ORDINAL_POSITION
                LIMIT {cap}""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        return _missing_section(
            "fk_type_mismatch",
            timeout_reason(exc)
            if is_timeout(exc)
            else f"information_schema.KEY_COLUMN_USAGE: {exc.args[-1] if exc.args else exc}",
            skipped,
        )
    section = advisor.fk_type_mismatch_section(rows, limit)
    note = truncation_note(s, "fk_type_mismatch", cap, len(rows), schema)
    if note:
        section["scan_note"] = note
    return section


def column_collation_report(
    s: Session, schema: str | None, limit: int, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    """column_collation_drift and utf8mb3_columns sections from one COLUMNS query."""
    args: list[Any] = list(SYSTEM_SCHEMAS)
    flt = ""
    if schema:
        flt = " AND c.TABLE_SCHEMA = %s"
        args.append(schema)
    cap = scan_cap(s, "columns")
    try:
        rows = s.all(
            f"""SELECT c.TABLE_SCHEMA AS TABLE_SCHEMA, c.TABLE_NAME AS TABLE_NAME,
                       c.COLUMN_NAME AS COLUMN_NAME, c.COLUMN_TYPE AS COLUMN_TYPE,
                       c.CHARACTER_SET_NAME AS CHARACTER_SET_NAME,
                       c.COLLATION_NAME AS COLLATION_NAME, t.TABLE_COLLATION AS TABLE_COLLATION
                FROM information_schema.COLUMNS c
                JOIN information_schema.TABLES t
                  ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
                WHERE t.TABLE_TYPE = 'BASE TABLE' AND c.COLLATION_NAME IS NOT NULL
                  AND (c.COLLATION_NAME <> t.TABLE_COLLATION
                       OR c.CHARACTER_SET_NAME IN ('utf8', 'utf8mb3'))
                  AND c.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt}
                ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION
                LIMIT {cap}""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        reason = (
            timeout_reason(exc)
            if is_timeout(exc)
            else f"information_schema.COLUMNS: {exc.args[-1] if exc.args else exc}"
        )
        return {
            "column_collation_drift": _missing_section("column_collation_drift", reason, skipped),
            "utf8mb3_columns": _missing_section("utf8mb3_columns", reason, skipped),
        }
    sections = advisor.column_collation_sections(rows, limit)
    note = truncation_note(s, "column_collation_drift", cap, len(rows), schema)
    if note:
        sections["column_collation_drift"]["scan_note"] = note
    return sections


def _stale_histogram_report(
    s: Session, schema: str | None, limit: int, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    """Histograms older than advisor.HISTOGRAM_STALE_DAYS (info only). Fail-soft."""
    hist = read_histograms(s, schema)
    if not hist.get("available"):
        reason = str(hist.get("reason"))
        skipped.append({"check": "histograms", "reason": reason})
        return {"available": False, "reason": reason, "count": 0, "items": []}
    rows = hist["histograms"]
    now = _server_now(s) if any(h.get("last_updated") for h in rows) else None
    items = advisor.stale_histograms(rows, now, parse=parse_timestamp)
    return {
        "available": True,
        "threshold_days": advisor.HISTOGRAM_STALE_DAYS,
        "histograms": len(rows),
        "count": len(items),
        "items": items[:limit],
    }


def _partition_report(
    s: Session,
    flt_t: str,
    sch_args: list[Any],
    limit: int,
    notes: list[dict[str, Any]],
    schema: str | None = None,
) -> dict[str, Any]:
    cap = scan_cap(s, "columns")
    try:
        rows = s.all(
            f"""SELECT t.TABLE_SCHEMA AS TABLE_SCHEMA, t.TABLE_NAME AS TABLE_NAME,
                       t.PARTITION_NAME AS PARTITION_NAME, t.SUBPARTITION_NAME AS SUBPARTITION_NAME,
                       t.PARTITION_METHOD AS PARTITION_METHOD,
                       t.PARTITION_ORDINAL_POSITION AS PARTITION_ORDINAL_POSITION,
                       t.PARTITION_DESCRIPTION AS PARTITION_DESCRIPTION, t.TABLE_ROWS AS TABLE_ROWS
                FROM information_schema.PARTITIONS t
                WHERE t.PARTITION_NAME IS NOT NULL
                  AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt_t}
                ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME, t.PARTITION_ORDINAL_POSITION
                LIMIT {cap}""",
            sch_args,
        )
    except pymysql.err.MySQLError as exc:
        if is_timeout(exc):
            return {"available": False, "reason": timeout_reason(exc)}
        return {"available": False, "reason": f"information_schema.PARTITIONS: {exc.args[-1]}"}
    note = truncation_note(s, "partitions", cap, len(rows), schema)
    if note:
        notes.append(note)
    return advisor.review_partitions(rows, limit)


def _file_per_table_names(
    s: Session, tables: list[dict[str, Any]]
) -> tuple[set[str] | None, str | None]:
    """(names that own a tablespace file or None, note). None means assume file-per-table."""
    if not any(advisor._to_float(t.get("DATA_FREE")) for t in tables):
        return None, None  # nothing to attribute, skip the catalog query
    modern = not s.info.is_mariadb and s.info.at_least(8, 0, 0)
    catalog = "INNODB_TABLESPACES" if modern else "INNODB_SYS_TABLESPACES"
    try:
        rows = s.all(f"SELECT NAME FROM information_schema.{catalog} WHERE SPACE_TYPE = 'Single'")
        return {str(r["NAME"]) for r in rows}, None
    except pymysql.err.MySQLError as exc:
        why = f"information_schema.{catalog} unreadable ({exc.args[-1] if exc.args else exc})"
    value = s.variables(["innodb_file_per_table"]).get("innodb_file_per_table")
    if advisor._is_on(value):
        return None, f"{why}; assumed file-per-table because innodb_file_per_table=ON"
    return set(), f"{why}; innodb_file_per_table is not ON, so fragmentation was not assessed"


def _storage_report(
    s: Session, tables: list[dict[str, Any]], schema: str | None, limit: int
) -> dict[str, Any]:
    names, note = _file_per_table_names(s, tables)
    stats: list[dict[str, Any]] | None = None
    reason: str | None = None
    where = f"database_name NOT IN ({_SYS_PLACEHOLDERS})"
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where += " AND database_name = %s"
        args.append(schema)
    cap = scan_cap(s, "columns")
    try:
        stats = s.all(
            f"""SELECT database_name, table_name, last_update, n_rows
                FROM mysql.innodb_table_stats WHERE {where} LIMIT {cap}""",
            args,
        )
    except pymysql.err.MySQLError as exc:
        if not (exc.args and exc.args[0] in (*_ACCESS_DENIED, 1146)):
            raise
        reason = (
            f"mysql.innodb_table_stats is not readable by this account ({exc.args[-1]}); "
            "see access_check"
        )
    persistent = advisor._is_on(
        s.variables(["innodb_stats_persistent"]).get("innodb_stats_persistent")
    )
    return advisor.review_storage(
        tables, names, note, stats, reason, persistent, _server_now(s), limit
    )


# ---------------------------------------------------------------------------
# table_detail: everything the catalogs know about one table

TABLE_DIGEST_SCAN = 5000  # digests read (by total time) before matching the table name in Python
TABLE_DIGEST_TOP = 5


def _guarded(label: str, fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except pymysql.err.MySQLError as exc:
        return _unavailable(f"{label} not readable: {exc.args[-1] if exc.args else exc}")


def _table_indexes_detail(s: Session, schema: str, table: str, rows: int | None) -> dict[str, Any]:
    stats = s.all(
        """SELECT INDEX_NAME AS index_name, NON_UNIQUE AS non_unique, SEQ_IN_INDEX AS seq,
                  COLUMN_NAME AS column_name, SUB_PART AS sub_part, INDEX_TYPE AS index_type,
                  CARDINALITY AS cardinality
           FROM information_schema.STATISTICS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
           ORDER BY INDEX_NAME, SEQ_IN_INDEX LIMIT 2000""",
        [schema, table],
    )
    sizes: dict[str, int] = {}
    size_note: str | None = None
    try:
        page = int(_num(s.variables(["innodb_page_size"]).get("innodb_page_size")) or 16384)
        for r in s.all(
            """SELECT index_name, stat_value FROM mysql.innodb_index_stats
               WHERE database_name = %s AND table_name = %s AND stat_name = 'size'""",
            [schema, table],
        ):
            sizes[str(r["index_name"])] = int(_num(r["stat_value"])) * page
    except pymysql.err.MySQLError as exc:
        size_note = f"mysql.innodb_index_stats not readable: {exc.args[-1] if exc.args else exc}"
    usage: dict[str, dict[str, Any]] = {}
    usage_note: str | None = None
    if _perf_schema_on(s):
        try:
            for r in s.all(
                """SELECT INDEX_NAME AS index_name, COUNT_READ AS reads, COUNT_WRITE AS writes
                   FROM performance_schema.table_io_waits_summary_by_index_usage
                   WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s AND INDEX_NAME IS NOT NULL""",
                [schema, table],
            ):
                usage[str(r["index_name"])] = r
        except pymysql.err.MySQLError as exc:
            usage_note = f"index usage not readable: {exc.args[-1] if exc.args else exc}"
    else:
        usage_note = "performance_schema is OFF"
    grouped: dict[str, dict[str, Any]] = {}
    for r in stats:
        name = str(r["index_name"])
        g = grouped.setdefault(
            name,
            {
                "name": name,
                "unique": not int(_num(r["non_unique"])),
                "type": r["index_type"],
                "columns": [],
                "cardinality": None,
            },
        )
        col = str(r["column_name"]) if r["column_name"] is not None else "(expression)"
        g["columns"].append(col + (f"({r['sub_part']})" if r["sub_part"] else ""))
        g["cardinality"] = r["cardinality"]  # last column carries the whole-key cardinality
    uptime = int(_num(s.status(["Uptime"]).get("Uptime"))) if usage else None
    out: list[dict[str, Any]] = []
    for name, g in grouped.items():
        card = advisor._to_float(g["cardinality"])
        g["selectivity"] = round(card / rows, 4) if card is not None and rows else None
        if name in sizes:
            g["size_bytes"] = sizes[name]
        if name in usage:
            reads, writes = usage[name]["reads"], usage[name]["writes"]
            g["reads"], g["writes"] = reads, writes
            # same rule as unused_indexes: never UNIQUE, never PRIMARY
            g["unused_candidate"] = name != "PRIMARY" and not g["unique"] and int(_num(reads)) == 0
            if g["unused_candidate"]:
                step = advisor.safer_step(s.info, schema, table, name)
                if step:
                    g["safer_step"] = step
        out.append(g)
    result: dict[str, Any] = {"available": True, "indexes": out, "observed_for_seconds": uptime}
    notes = [n for n in (size_note, usage_note) if n]
    if notes:
        result["notes"] = notes
    result["_stats"] = stats
    return result


def _fk_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    cols = (
        "CONSTRAINT_NAME AS name, TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, "
        "COLUMN_NAME AS column_name, REFERENCED_TABLE_SCHEMA AS referenced_schema, "
        "REFERENCED_TABLE_NAME AS referenced_table, REFERENCED_COLUMN_NAME AS referenced_column"
    )
    outgoing = s.all(
        f"""SELECT {cols} FROM information_schema.KEY_COLUMN_USAGE
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND REFERENCED_TABLE_NAME IS NOT NULL
            ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION LIMIT 500""",
        [schema, table],
    )
    incoming = s.all(
        f"""SELECT {cols} FROM information_schema.KEY_COLUMN_USAGE
            WHERE REFERENCED_TABLE_SCHEMA = %s AND REFERENCED_TABLE_NAME = %s
            ORDER BY TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION LIMIT 500""",
        [schema, table],
    )
    return {"outgoing": outgoing, "incoming": incoming}


def _partitions_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    rows = s.all(
        """SELECT TABLE_SCHEMA, TABLE_NAME, PARTITION_NAME, SUBPARTITION_NAME, PARTITION_METHOD,
                  PARTITION_EXPRESSION, PARTITION_ORDINAL_POSITION, PARTITION_DESCRIPTION,
                  TABLE_ROWS
           FROM information_schema.PARTITIONS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s AND PARTITION_NAME IS NOT NULL
           ORDER BY PARTITION_ORDINAL_POSITION LIMIT 8192""",
        [schema, table],
    )
    if not rows:
        return {"partitioned": False}
    names = {r["PARTITION_NAME"] for r in rows}
    return {
        "partitioned": True,
        "method": rows[0]["PARTITION_METHOD"],
        "expression": rows[0].get("PARTITION_EXPRESSION"),
        "partitions": len(names),
        "findings": advisor.partition_items(rows),
    }


def _table_digests(s: Session, schema: str, table: str) -> dict[str, Any]:
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query, DIGEST_TEXT AS full_text,
                   COUNT_STAR AS exec_count, SUM_TIMER_WAIT AS total_wait,
                   SUM_ROWS_EXAMINED AS rows_examined
            FROM performance_schema.events_statements_summary_by_digest
            WHERE DIGEST_TEXT IS NOT NULL AND SCHEMA_NAME = %s
            ORDER BY SUM_TIMER_WAIT DESC LIMIT {TABLE_DIGEST_SCAN}""",
        [schema],
    )
    needle = f"`{table}`".lower()
    top: list[dict[str, Any]] = []
    for r in rows:
        if needle in str(r.get("full_text") or "").lower():
            top.append(
                {
                    "db": r["db"],
                    "digest": r["digest"],
                    "query": r["query"],
                    "exec_count": r["exec_count"],
                    "total_time_ms": _ms(r["total_wait"]),
                    "rows_examined": r["rows_examined"],
                }
            )
            if len(top) == TABLE_DIGEST_TOP:
                break
    return {"available": True, "digests": top, "scanned": len(rows)}


def table_detail(s: Session, schema: str, table: str) -> dict[str, Any]:
    """One table in depth. Names are only ever bind parameters, after being found in
    information_schema.TABLES. Read-only."""
    for label, value in (("schema", schema), ("table", table)):
        if not isinstance(value, str) or not value.strip() or len(value) > 256:
            raise ValueError(f"{label} must be a non-empty string")
    head = s.all(
        """SELECT TABLE_SCHEMA AS table_schema, TABLE_NAME AS table_name, TABLE_TYPE AS table_type,
                  ENGINE AS engine, ROW_FORMAT AS row_format, TABLE_COLLATION AS collation,
                  TABLE_ROWS AS table_rows, DATA_LENGTH AS data_length,
                  INDEX_LENGTH AS index_length, DATA_FREE AS data_free,
                  AUTO_INCREMENT AS auto_increment, CREATE_TIME AS create_time,
                  UPDATE_TIME AS update_time
           FROM information_schema.TABLES
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s""",
        [schema, table],
    )
    if not head:
        return {"found": False, "schema": schema, "table": table}
    t = head[0]
    schema, table = str(t["table_schema"]), str(t["table_name"])  # canonical spelling
    data, index, free = (int(_num(t[k])) for k in ("data_length", "index_length", "data_free"))
    total = data + index + free
    rows = int(_num(t["table_rows"])) if t["table_rows"] is not None else None
    out: dict[str, Any] = {
        "found": True,
        "schema": schema,
        "table": table,
        "table_type": t["table_type"],
        "engine": t["engine"],
        "row_format": t["row_format"],
        "collation": t["collation"],
        "rows_estimate": rows,
        "data_bytes": data,
        "index_bytes": index,
        "free_bytes": free,
        "data_size": fmt_bytes(data),
        "index_size": fmt_bytes(index),
        "fragmentation_pct": round(free / total * 100, 1) if total else 0.0,
        "created": t["create_time"],
        "updated": t["update_time"],
    }
    cols = s.all(
        """SELECT COLUMN_NAME AS name, COLUMN_TYPE AS type, IS_NULLABLE AS nullable,
                  COLUMN_KEY AS `key`, EXTRA AS extra, CHARACTER_SET_NAME AS charset,
                  COLLATION_NAME AS collation
           FROM information_schema.COLUMNS
           WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s
           ORDER BY ORDINAL_POSITION LIMIT 2000""",
        [schema, table],
    )
    for c in cols:
        if "auto_increment" in str(c["extra"] or "").lower():
            pct = advisor.auto_increment_usage_pct(str(c["type"]), t["auto_increment"])
            c["auto_increment_next"] = t["auto_increment"]
            c["auto_increment_usage_pct"] = round(pct, 2) if pct is not None else None
    skipped: list[dict[str, str]] = []
    hist = read_histograms(s, schema, table)
    if hist.get("available"):
        by_col = histograms_by_column(hist)
        for c in cols:
            h = by_col.get(str(c["name"]).lower())
            if h:
                c["histogram"] = {
                    k: h[k] for k in ("histogram_type", "buckets", "last_updated", "sampling_rate")
                }
        out["histograms"] = {
            "available": True,
            "count": len(hist["histograms"]),
            "items": hist["histograms"],
        }
    else:
        out["histograms"] = hist
        skipped.append({"check": "histograms", "reason": str(hist.get("reason"))})
    out["skipped_checks"] = skipped
    out["columns"] = cols
    idx = _table_indexes_detail(s, schema, table, rows)
    stats = idx.pop("_stats")
    out["indexes"] = idx
    out["foreign_keys"] = _guarded("foreign keys", lambda: _fk_detail(s, schema, table))
    out["triggers"] = _guarded(
        "triggers",
        lambda: {
            "available": True,
            "count": int(
                _num(
                    s.scalar(
                        "SELECT COUNT(*) FROM information_schema.TRIGGERS "
                        "WHERE EVENT_OBJECT_SCHEMA = %s AND EVENT_OBJECT_TABLE = %s",
                        [schema, table],
                    )
                )
            ),
        },
    )
    out["partitions"] = _guarded("partitions", lambda: _partitions_detail(s, schema, table))

    def stats_age() -> dict[str, Any]:
        r = s.all(
            """SELECT last_update, n_rows FROM mysql.innodb_table_stats
               WHERE database_name = %s AND table_name = %s""",
            [schema, table],
        )
        if not r:
            return {"available": True, "present": False}
        age = None
        now = _server_now(s)
        try:
            last = r[0]["last_update"]
            last = last if isinstance(last, datetime) else datetime.fromisoformat(str(last))
            age = (now - last).total_seconds() / 86400 if now else None
        except ValueError:
            pass
        return {
            "available": True,
            "present": True,
            "last_update": r[0]["last_update"],
            "age_days": round(age, 1) if age is not None else None,
            "n_rows": r[0]["n_rows"],
        }

    out["innodb_stats"] = _guarded("mysql.innodb_table_stats", stats_age)
    if _perf_schema_on(s):
        out["io"] = _guarded(
            "table I/O summary",
            lambda: {
                "available": True,
                **(
                    s.all(
                        """SELECT COUNT_STAR AS operations, COUNT_FETCH AS fetches,
                                  COUNT_INSERT AS inserts, COUNT_UPDATE AS updates,
                                  COUNT_DELETE AS deletes, SUM_TIMER_WAIT AS timer_wait
                           FROM performance_schema.table_io_waits_summary_by_table
                           WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s""",
                        [schema, table],
                    )
                    or [{}]
                )[0],
            },
        )
        out["lock_waits"] = _guarded(
            "table lock wait summary",
            lambda: {
                "available": True,
                **(
                    s.all(
                        """SELECT COUNT_STAR AS operations, COUNT_READ AS reads,
                                  COUNT_WRITE AS writes, SUM_TIMER_READ AS timer_read,
                                  SUM_TIMER_WRITE AS timer_write
                           FROM performance_schema.table_lock_waits_summary_by_table
                           WHERE OBJECT_SCHEMA = %s AND OBJECT_NAME = %s""",
                        [schema, table],
                    )
                    or [{}]
                )[0],
            },
        )
        out["top_digests"] = _guarded("statement digests", lambda: _table_digests(s, schema, table))
    else:
        for key in ("io", "lock_waits", "top_digests"):
            out[key] = _unavailable("performance_schema is OFF")
    has_pk = any(r["index_name"] == "PRIMARY" for r in stats)
    s_rows = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "INDEX_NAME": r["index_name"],
            "NON_UNIQUE": r["non_unique"],
            "SEQ_IN_INDEX": r["seq"],
            "COLUMN_NAME": r["column_name"],
            "SUB_PART": r["sub_part"],
            "INDEX_TYPE": r["index_type"],
            "NULLABLE": "",
        }
        for r in stats
    ]
    autoinc = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "COLUMN_NAME": c["name"],
            "COLUMN_TYPE": c["type"],
            "AUTO_INCREMENT": t["auto_increment"],
        }
        for c in cols
        if "auto_increment" in str(c["extra"] or "").lower() and t["auto_increment"] is not None
    ]
    base = [
        {
            "TABLE_SCHEMA": schema,
            "TABLE_NAME": table,
            "ENGINE": t["engine"],
            "TABLE_COLLATION": t["collation"],
        }
    ]
    report = advisor.review_schema(base, [] if has_pk else [base[0]], s_rows, autoinc, 50, s.info)
    out["findings"] = {k: v["items"] for k, v in report.items() if v.get("items")}
    return out


def _definer_rows(s: Session, sql: str, args: list[Any], object_type: str) -> list[dict[str, Any]]:
    rows = s.all(sql, args)
    return [{"object_type": object_type, **r} for r in rows]


def stored_objects_report(
    s: Session, schema: str | None, limit: int, skipped: list[dict[str, str]]
) -> dict[str, Any]:
    """Definer audit of views, routines, triggers and events (fixed SELECTs, fail-soft).

    Reads DEFINER and SECURITY_TYPE from information_schema, the user/host pairs and the SUPER
    flag from mysql.user and ``event_scheduler``. Without SELECT on mysql.user the definer rules
    are not evaluated and ``skipped`` says so; the events-versus-scheduler rule still runs.
    """
    args: list[Any] = list(SYSTEM_SCHEMAS)
    where = f"NOT IN ({_SYS_PLACEHOLDERS})"
    if schema:
        args.append(schema)

    def flt(column: str) -> str:
        return f"{column} {where}" + (f" AND {column} = %s" if schema else "")

    queries = (
        (
            "view",
            f"""SELECT TABLE_SCHEMA AS object_schema, TABLE_NAME AS object_name,
                       DEFINER AS definer, SECURITY_TYPE AS security_type
                FROM information_schema.VIEWS
                WHERE {flt("TABLE_SCHEMA")}
                ORDER BY TABLE_SCHEMA, TABLE_NAME LIMIT 20000""",
        ),
        (
            "routine",
            f"""SELECT ROUTINE_SCHEMA AS object_schema, ROUTINE_NAME AS object_name,
                       DEFINER AS definer, SECURITY_TYPE AS security_type
                FROM information_schema.ROUTINES
                WHERE {flt("ROUTINE_SCHEMA")}
                ORDER BY ROUTINE_SCHEMA, ROUTINE_NAME LIMIT 20000""",
        ),
        (
            "trigger",
            f"""SELECT TRIGGER_SCHEMA AS object_schema, TRIGGER_NAME AS object_name,
                       DEFINER AS definer
                FROM information_schema.TRIGGERS
                WHERE {flt("TRIGGER_SCHEMA")}
                ORDER BY TRIGGER_SCHEMA, TRIGGER_NAME LIMIT 20000""",
        ),
        (
            "event",
            f"""SELECT EVENT_SCHEMA AS object_schema, EVENT_NAME AS object_name,
                       DEFINER AS definer, STATUS AS status
                FROM information_schema.EVENTS
                WHERE {flt("EVENT_SCHEMA")}
                ORDER BY EVENT_SCHEMA, EVENT_NAME LIMIT 20000""",
        ),
    )
    objects: list[dict[str, Any]] = []
    failures: list[str] = []
    for kind, sql in queries:
        try:
            objects += _definer_rows(s, sql, args, kind)
        except pymysql.err.MySQLError as exc:
            failures.append(f"information_schema {kind}s: {exc.args[-1] if exc.args else exc}")
    if len(failures) == len(queries):
        return _missing_section("schema_objects", "; ".join(failures), skipped)
    for reason in failures:
        skipped.append({"check": "schema_objects", "reason": reason})

    accounts: list[dict[str, Any]] | None
    try:
        if s.info.is_mariadb:
            accounts = s.all(
                "SELECT User AS user, Host AS host, Super_priv AS super, is_role AS is_role "
                "FROM mysql.user LIMIT 100000"
            )
        else:
            accounts = s.all(
                "SELECT User AS user, Host AS host, Super_priv AS super FROM mysql.user "
                "LIMIT 100000"
            )
    except pymysql.err.MySQLError as exc:
        accounts = None
        skipped.append(
            {
                "check": "schema_objects.definers",
                "reason": "definer accounts not checked, mysql.user not readable (needs SELECT "
                f"on mysql.user): {exc.args[-1] if exc.args else exc}",
            }
        )
    scheduler: Any = None
    try:
        scheduler = s.variables(["event_scheduler"]).get("event_scheduler")
    except pymysql.err.MySQLError:
        pass
    return advisor.review_stored_objects(objects, accounts, scheduler, limit)


# ---------------------------------------------------------------------------
# schema_diff: one snapshot of table, column and index definitions per target


def read_schema_snapshot(s: Session, schema: str | None = None) -> dict[str, Any]:
    """Tables, columns and indexes from information_schema (read-only, capped).

    Three bounded queries (caps from MYSQL_SCHEMA_SCAN_LIMIT, statement timeout applies). A scan
    that hits its cap is listed in ``truncation``; a statement timeout raises, so the caller can
    report the target as failed.
    """
    flt = ""
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        flt = " AND t.TABLE_SCHEMA = %s"
        args.append(schema)
    tcap, ccap, scap = scan_cap(s, "tables"), scan_cap(s, "columns"), scan_cap(s, "statistics")
    base = f"t.TABLE_TYPE = 'BASE TABLE' AND t.TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS}){flt}"
    tables = s.all(
        f"""SELECT t.TABLE_SCHEMA AS s, t.TABLE_NAME AS n, t.ENGINE AS engine,
                   t.TABLE_COLLATION AS collation
            FROM information_schema.TABLES t WHERE {base}
            ORDER BY t.TABLE_SCHEMA, t.TABLE_NAME LIMIT {tcap}""",
        args,
    )
    columns = s.all(
        f"""SELECT c.TABLE_SCHEMA AS s, c.TABLE_NAME AS n, c.COLUMN_NAME AS col,
                   c.COLUMN_TYPE AS type, c.IS_NULLABLE AS nullable, c.COLUMN_DEFAULT AS dflt,
                   c.CHARACTER_SET_NAME AS charset, c.COLLATION_NAME AS collation
            FROM information_schema.COLUMNS c
            JOIN information_schema.TABLES t
              ON t.TABLE_SCHEMA = c.TABLE_SCHEMA AND t.TABLE_NAME = c.TABLE_NAME
            WHERE {base}
            ORDER BY c.TABLE_SCHEMA, c.TABLE_NAME, c.ORDINAL_POSITION LIMIT {ccap}""",
        args,
    )
    stats = s.all(
        f"""SELECT x.TABLE_SCHEMA AS s, x.TABLE_NAME AS n, x.INDEX_NAME AS idx,
                   x.NON_UNIQUE AS non_unique, x.SEQ_IN_INDEX AS seq, x.COLUMN_NAME AS col,
                   x.SUB_PART AS sub_part, x.INDEX_TYPE AS type
            FROM information_schema.STATISTICS x
            JOIN information_schema.TABLES t
              ON t.TABLE_SCHEMA = x.TABLE_SCHEMA AND t.TABLE_NAME = x.TABLE_NAME
            WHERE {base}
            ORDER BY x.TABLE_SCHEMA, x.TABLE_NAME, x.INDEX_NAME, x.SEQ_IN_INDEX LIMIT {scap}""",
        args,
    )
    truncation = [
        n
        for n in (
            truncation_note(s, "tables", tcap, len(tables), schema),
            truncation_note(s, "columns", ccap, len(columns), schema),
            truncation_note(s, "statistics", scap, len(stats), schema),
        )
        if n
    ]
    index_map: dict[tuple[str, str], dict[str, Any]] = {}
    for r in stats:
        key = (f"{r['s']}.{r['n']}", str(r["idx"]))
        entry = index_map.setdefault(
            key,
            {
                "table": key[0],
                "index": key[1],
                "unique": not int(_num(r["non_unique"], 1)),
                "type": r.get("type"),
                "columns": [],
            },
        )
        col = str(r["col"]) if r["col"] is not None else "<expression>"
        entry["columns"].append(f"{col}({r['sub_part']})" if r.get("sub_part") else col)
    return {
        "tables": [{"table": f"{r['s']}.{r['n']}", "engine": r["engine"]} for r in tables],
        "columns": [
            {
                "table": f"{r['s']}.{r['n']}",
                "column": r["col"],
                "type": r["type"],
                "nullable": r["nullable"],
                "default": r["dflt"],
                "charset": r["charset"],
                "collation": r["collation"],
            }
            for r in columns
        ],
        "indexes": list(index_map.values()),
        "truncation": truncation,
    }
