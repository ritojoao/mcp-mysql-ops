"""Statement digests, workload, I/O hotspots, EXPLAIN and index advice (read-only)."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Sequence
from typing import Any

import pymysql

from .. import advisor, digest_baseline
from ..db import ReadOnlyViolation, Session, check_read_only
from ._common import (
    _ACCESS_DENIED,
    _PS_TO_MS,
    _SYS_PLACEHOLDERS,
    QUERY_TEXT_MAX,
    SYSTEM_SCHEMAS,
    _mask_sql,
    _ms,
    _num,
    _perf_schema_on,
    _rd,
    _unavailable,
    clamp,
    redact_sql,
)
from .histograms import histograms_by_column, read_histograms

# ---------------------------------------------------------------------------
# Queries

TOP_QUERY_ORDER = {
    "total_latency": "SUM_TIMER_WAIT",
    "avg_latency": "AVG_TIMER_WAIT",
    "max_latency": "MAX_TIMER_WAIT",
    "exec_count": "COUNT_STAR",
    "rows_examined": "SUM_ROWS_EXAMINED",
    "no_index_used": "SUM_NO_INDEX_USED",
    "tmp_disk_tables": "SUM_CREATED_TMP_DISK_TABLES",
    "errors": "SUM_ERRORS",
}


def top_queries(
    s: Session,
    order_by: str = "total_latency",
    limit: int = 10,
    schema: str | None = None,
    store_key: str | None = None,
) -> dict[str, Any]:
    if order_by not in TOP_QUERY_ORDER:
        raise ValueError(f"order_by must be one of {sorted(TOP_QUERY_ORDER)}")
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    where = ["DIGEST_TEXT IS NOT NULL"]
    args: list[Any] = []
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(clamp(limit, 1, 200))
    has_q = _has_digest_quantiles(s)
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                   COUNT_STAR AS exec_count,
                   ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                   ROUND(AVG_TIMER_WAIT / 1e12, 6) AS avg_latency_s,
                   ROUND(MAX_TIMER_WAIT / 1e12, 6) AS max_latency_s,
                   ROUND(SUM_LOCK_TIME / 1e12, 6) AS lock_latency_s,
                   SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                   SUM_ROWS_AFFECTED AS rows_affected, SUM_NO_INDEX_USED AS no_index_used,
                   SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
                   SUM_SORT_MERGE_PASSES AS sort_merge_passes, SUM_ERRORS AS errors,
                   FIRST_SEEN AS first_seen,
                   LAST_SEEN AS last_seen{_QUANTILE_SELECT if has_q else ""}
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY {TOP_QUERY_ORDER[order_by]} DESC
            LIMIT %s""",
        args,
    )
    for r in rows:
        ex, sent = _num(r.get("rows_examined")), _num(r.get("rows_sent"))
        r["rows_examined_per_sent"] = round(ex / sent, 1) if sent else None
    result: dict[str, Any] = {"available": True, "order_by": order_by, "queries": rows}
    if not has_q:
        result["quantiles_note"] = QUANTILES_NOTE
    if store_key is not None:
        digest_baseline.attach(result, f"{store_key}:top_queries:{order_by}:{schema or '*'}", rows)
    return result


QUANTILES_NOTE = (
    "p95_ms / p99_ms are absent: QUANTILE_95 / QUANTILE_99 exist only on MySQL 8.0+ "
    "(not MariaDB or 5.7)."
)
_QUANTILE_SELECT = """,
                   ROUND(QUANTILE_95 / 1e9, 3) AS p95_ms, ROUND(QUANTILE_99 / 1e9, 3) AS p99_ms"""


def _has_digest_quantiles(s: Session) -> bool:
    """QUANTILE_95/99 columns of the digest summary exist on MySQL 8.0+ only."""
    return not s.info.is_mariadb and s.info.at_least(8, 0, 0)


_DIGEST_COUNTERS = ("calls", "timer_ps", "rows_examined", "rows_sent", "no_index_used", "tmp_disk")


def _digest_key(row: dict[str, Any]) -> tuple[Any, Any]:
    return (row.get("schema"), row.get("digest"))


def compute_digest_deltas(
    first: Sequence[dict[str, Any]], second: Sequence[dict[str, Any]], elapsed: float
) -> dict[str, Any]:
    """Per-digest activity between two snapshots of the digest summary. Pure.

    Rows carry ``schema``, ``digest``, ``query``, ``calls``, ``timer_ps`` (SUM_TIMER_WAIT),
    ``rows_examined``, ``rows_sent``, ``no_index_used``, ``tmp_disk`` and optionally ``p95_ps`` /
    ``p99_ps``. A digest only in ``second`` counts from zero; a digest whose counters went down
    (the table was truncated in between) is listed in ``reset_digests`` and dropped; a digest with
    no new calls is left out. Rates are ``None`` when ``elapsed`` is not positive. Result is
    sorted by the delta of ``timer_ps``, highest first.
    """
    before = {_digest_key(r): r for r in first}
    digests: list[dict[str, Any]] = []
    resets: list[dict[str, Any]] = []
    new = 0

    def rate(v: float) -> float | None:
        return round(v / elapsed, 3) if elapsed > 0 else None

    for row in second:
        key = _digest_key(row)
        prev = before.get(key)
        if prev is None:
            new += 1
            base = {c: 0.0 for c in _DIGEST_COUNTERS}
        else:
            base = {c: _num(prev.get(c)) for c in _DIGEST_COUNTERS}
        cur = {c: _num(row.get(c)) for c in _DIGEST_COUNTERS}
        if any(cur[c] < base[c] for c in _DIGEST_COUNTERS):
            resets.append(
                {
                    "digest": row.get("digest"),
                    "schema": row.get("schema"),
                    "reason": "counters decreased between snapshots (digest table truncated)",
                }
            )
            continue
        d = {c: cur[c] - base[c] for c in _DIGEST_COUNTERS}
        if d["calls"] <= 0:
            continue
        out: dict[str, Any] = {
            "schema": row.get("schema"),
            "digest": row.get("digest"),
            "query": row.get("query"),
            "calls": int(d["calls"]),
            "calls_per_s": rate(d["calls"]),
            "avg_latency_ms": round(d["timer_ps"] / d["calls"] / 1e9, 3),
            "total_latency_ms": round(d["timer_ps"] / 1e9, 3),
            "rows_examined_per_s": rate(d["rows_examined"]),
            "rows_sent_per_s": rate(d["rows_sent"]),
            "no_index_used_delta": int(d["no_index_used"]),
            "tmp_disk_tables_delta": int(d["tmp_disk"]),
            "_timer": d["timer_ps"],
        }
        if row.get("p95_ps") is not None:
            out["p95_ms"] = round(_num(row["p95_ps"]) / 1e9, 3)
            out["p99_ms"] = round(_num(row.get("p99_ps")) / 1e9, 3)
        digests.append(out)
    digests.sort(key=lambda r: r["_timer"], reverse=True)
    for r in digests:
        del r["_timer"]
    return {"digests": digests, "reset_digests": resets, "new_digests": new}


def workload_sample(
    s: Session,
    interval_seconds: int = 10,
    limit: int = 20,
    schema: str | None = None,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Digest activity during a short window (two snapshots), ranked by latency added.

    sleep and clock are injectable so tests run instantly.
    """
    interval = clamp(interval_seconds, 1, 60)
    limit = clamp(limit, 1, 200)
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    has_q = _has_digest_quantiles(s)
    where = "DIGEST_TEXT IS NOT NULL"
    args: list[Any] = []
    if schema:
        where += " AND SCHEMA_NAME = %s"
        args.append(schema)
    quant = ", QUANTILE_95 AS p95_ps, QUANTILE_99 AS p99_ps" if has_q else ""
    sql = f"""SELECT SCHEMA_NAME AS `schema`, DIGEST AS digest,
                     LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                     COUNT_STAR AS calls, SUM_TIMER_WAIT AS timer_ps,
                     SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                     SUM_NO_INDEX_USED AS no_index_used,
                     SUM_CREATED_TMP_DISK_TABLES AS tmp_disk{quant}
              FROM performance_schema.events_statements_summary_by_digest
              WHERE {where} LIMIT 20000"""
    first = s.all(sql, args)
    started = clock()
    sleep(interval)
    second = s.all(sql, args)
    elapsed = clock() - started
    if elapsed <= 0:
        elapsed = float(interval)
    result = compute_digest_deltas(first, second, elapsed)
    ranked = result["digests"]
    for r in ranked:
        r["query"] = _rd(s, r["query"])
    out: dict[str, Any] = {
        "available": True,
        "interval_seconds": interval,
        "elapsed_seconds": round(elapsed, 2),
        "digests_active": len(ranked),
        "new_digests": result["new_digests"],
        "reset_digests": result["reset_digests"],
        "digests": ranked[:limit],
    }
    if has_q:
        out["quantiles_note"] = (
            "p95_ms / p99_ms are cumulative since the digest was created or truncated, "
            "not limited to this window."
        )
    else:
        out["quantiles_note"] = QUANTILES_NOTE
    return out


_IO_MISSING = (1054, 1146, 1109)  # unknown column / table / database: not present on this server


def _io_section(s: Session, sql: str, args: list[Any], shape: Any) -> dict[str, Any]:
    """Run one fixed SELECT; privilege or schema gaps become an unavailable section."""
    try:
        rows = s.all(sql, args)
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else None
        if code in (*_ACCESS_DENIED, *_IO_MISSING):
            return _unavailable(str(exc.args[-1]) if exc.args else str(exc))
        raise
    return {"available": True, "rows": [shape(r) for r in rows]}


def _table_io_row(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "table_schema": r["table_schema"],
        "table_name": r["table_name"],
        "read_latency_ms": _ms(r.get("sum_timer_read")),
        "write_latency_ms": _ms(r.get("sum_timer_write")),
        "total_latency_ms": _ms(r.get("sum_timer_wait")),
        "rows_fetched": int(_num(r.get("count_fetch"))),
        "rows_inserted": int(_num(r.get("count_insert"))),
        "rows_updated": int(_num(r.get("count_update"))),
        "rows_deleted": int(_num(r.get("count_delete"))),
    }


def _file_row(r: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {k: r[k] for k in ("file_name", "event_name") if k in r}
    out.update(
        {
            "count_read": int(_num(r.get("count_read"))),
            "count_write": int(_num(r.get("count_write"))),
            "bytes_read": int(_num(r.get("bytes_read"))),
            "bytes_written": int(_num(r.get("bytes_written"))),
            "read_latency_ms": _ms(r.get("sum_timer_read")),
            "write_latency_ms": _ms(r.get("sum_timer_write")),
            "total_latency_ms": _ms(r.get("sum_timer_wait")),
        }
    )
    return out


def _wait_row(r: dict[str, Any]) -> dict[str, Any]:
    count = _num(r.get("count_star"))
    total = _num(r.get("sum_timer_wait"))
    return {
        "event_name": r["event_name"],
        "count": int(count),
        "total_latency_ms": _ms(total),
        "avg_latency_ms": round(total / count / _PS_TO_MS, 3) if count else 0.0,
        "max_latency_ms": _ms(r.get("max_timer_wait")),
    }


_FILE_COLUMNS = """COUNT_READ AS count_read, COUNT_WRITE AS count_write,
           SUM_NUMBER_OF_BYTES_READ AS bytes_read, SUM_NUMBER_OF_BYTES_WRITE AS bytes_written,
           SUM_TIMER_READ AS sum_timer_read, SUM_TIMER_WRITE AS sum_timer_write,
           SUM_TIMER_WAIT AS sum_timer_wait"""


def io_hotspots(s: Session, schema: str | None = None, limit: int = 20) -> dict[str, Any]:
    """Hot tables, busiest files and top non-idle waits from performance_schema summaries.

    Fixed SELECTs only. ``schema`` (bound parameter) filters the table section. Counters are
    cumulative since server start or the last TRUNCATE of the summary tables.
    """
    limit = clamp(limit, 1, 200)
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF (set performance_schema = ON and restart)")

    where = [
        "OBJECT_TYPE = 'TABLE'",
        f"OBJECT_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})",
        "COUNT_STAR > 0",
    ]
    targs: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("OBJECT_SCHEMA = %s")
        targs.append(schema)
    targs.append(limit)
    tables = _io_section(
        s,
        f"""SELECT OBJECT_SCHEMA AS table_schema, OBJECT_NAME AS table_name,
                   COUNT_FETCH AS count_fetch, COUNT_INSERT AS count_insert,
                   COUNT_UPDATE AS count_update, COUNT_DELETE AS count_delete,
                   SUM_TIMER_READ AS sum_timer_read, SUM_TIMER_WRITE AS sum_timer_write,
                   SUM_TIMER_WAIT AS sum_timer_wait
            FROM performance_schema.table_io_waits_summary_by_table
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        targs,
        _table_io_row,
    )
    by_event = _io_section(
        s,
        f"""SELECT EVENT_NAME AS event_name, {_FILE_COLUMNS}
            FROM performance_schema.file_summary_by_event_name
            WHERE COUNT_STAR > 0 ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _file_row,
    )
    by_instance = _io_section(
        s,
        f"""SELECT FILE_NAME AS file_name, EVENT_NAME AS event_name, {_FILE_COLUMNS}
            FROM performance_schema.file_summary_by_instance
            WHERE COUNT_STAR > 0
            ORDER BY (SUM_NUMBER_OF_BYTES_READ + SUM_NUMBER_OF_BYTES_WRITE) DESC,
                     SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _file_row,
    )
    waits = _io_section(
        s,
        """SELECT EVENT_NAME AS event_name, COUNT_STAR AS count_star,
                  SUM_TIMER_WAIT AS sum_timer_wait, MAX_TIMER_WAIT AS max_timer_wait
           FROM performance_schema.events_waits_summary_global_by_event_name
           WHERE COUNT_STAR > 0 AND EVENT_NAME NOT LIKE 'idle%%'
           ORDER BY SUM_TIMER_WAIT DESC LIMIT %s""",
        [limit],
        _wait_row,
    )

    diagnostics: dict[str, Any] = {"hints": []}
    try:
        inst = s.one(
            """SELECT COUNT(*) AS total, SUM(ENABLED = 'YES') AS enabled
               FROM performance_schema.setup_instruments WHERE NAME LIKE 'wait/%%'""",
            [],
        )
        total, enabled = (
            int(_num((inst or {}).get("total"))),
            int(_num((inst or {}).get("enabled"))),
        )
        diagnostics["wait_instruments"] = {"total": total, "enabled": enabled}
        consumers = s.all(
            """SELECT NAME AS name FROM performance_schema.setup_consumers
               WHERE ENABLED = 'NO' AND NAME IN ('global_instrumentation', 'thread_instrumentation')
               ORDER BY NAME""",
            [],
        )
        diagnostics["consumers_disabled"] = [c["name"] for c in consumers]
        if enabled == 0:
            diagnostics["hints"].append(
                "No wait/% instruments are enabled; waits and file I/O stay empty. Enable them in "
                "performance_schema.setup_instruments (or --performance-schema-instrument)."
            )
        elif enabled < total:
            diagnostics["hints"].append(
                f"{total - enabled} of {total} wait/% instruments are disabled; "
                "some waits are not counted."
            )
        if diagnostics["consumers_disabled"]:
            diagnostics["hints"].append(
                "Consumers off: "
                + ", ".join(diagnostics["consumers_disabled"])
                + "; wait summaries are not collected."
            )
    except pymysql.err.MySQLError as exc:
        diagnostics["setup"] = _unavailable(str(exc.args[-1]) if exc.args else str(exc))

    return {
        "available": True,
        "schema": schema,
        "limit": limit,
        "table_io": tables,
        "file_io": {"by_event": by_event, "by_instance": by_instance},
        "waits": waits,
        "diagnostics": diagnostics,
        "note": "Latencies in ms; counters are cumulative since startup. The file sections are not "
        "filtered by schema.",
    }


_REVIEW_FETCH = 1000


def query_review(
    s: Session, schema: str | None = None, limit: int = 20, store_key: str | None = None
) -> dict[str, Any]:
    """Ranked workload findings per statement digest (rules in advisor.review_digests)."""
    if not _perf_schema_on(s):
        return _unavailable(
            "performance_schema is OFF (MariaDB default). Enable with performance_schema=ON "
            "in the server config and restart."
        )
    limit = clamp(limit, 1, 200)
    where = [
        "DIGEST_TEXT IS NOT NULL",
        f"(SCHEMA_NAME IS NULL OR SCHEMA_NAME NOT IN ({_SYS_PLACEHOLDERS}))",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(_REVIEW_FETCH)
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                   COUNT_STAR AS exec_count,
                   ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                   ROUND(AVG_TIMER_WAIT / 1e12, 6) AS avg_latency_s,
                   ROUND(MAX_TIMER_WAIT / 1e12, 6) AS max_latency_s,
                   ROUND(SUM_LOCK_TIME / 1e12, 6) AS lock_latency_s,
                   SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                   SUM_ROWS_AFFECTED AS rows_affected, SUM_NO_INDEX_USED AS no_index_used,
                   SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
                   SUM_SORT_MERGE_PASSES AS sort_merge_passes,
                   SUM_SELECT_FULL_JOIN AS full_joins, SUM_ERRORS AS errors,
                   FIRST_SEEN AS first_seen, LAST_SEEN AS last_seen
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC
            LIMIT %s""",
        args,
    )
    findings = advisor.review_digests(rows, limit)
    result: dict[str, Any] = {
        "available": True,
        "digests_examined": len(rows),
        "note": "Computed over the heaviest digests by total latency since the last reset.",
        "thresholds": advisor.query_review_thresholds(),
        "workload_mix": advisor.workload_mix(rows),
        "findings": findings,
    }
    if store_key is not None:
        digest_baseline.attach(result, f"{store_key}:query_review:{schema or '*'}", rows)
    return result


_DIGEST_RE = re.compile(r"^[0-9a-f]{32,64}$")
_BLOCKED_WORDS = (
    (re.compile(r"\binto\b"), "contains INTO (OUTFILE/DUMPFILE/variable)"),
    (re.compile(r"\bfor\s+(update|share)\b"), "contains FOR UPDATE/FOR SHARE"),
    (re.compile(r"\block\s+in\s+share\s+mode\b"), "contains LOCK IN SHARE MODE"),
)
_WRITE_WORDS = re.compile(r"\b(insert|update|delete|replace)\b")


def is_explainable(sql: str | None, max_len: int | None = None) -> tuple[bool, str]:
    """Safety gate for explain_digest. Returns (ok, reason). Pure.

    Accepts one complete SELECT (or WITH ... SELECT) and nothing that writes, locks or
    exports. ``max_len`` is the performance_schema limit on captured statement text; a sample
    that reaches it was cut off.
    """
    if not sql or not sql.strip():
        return False, "empty statement text"
    text = sql.strip()
    if text.endswith("..."):
        return False, "sample text is truncated (ends with '...')"
    if max_len and len(text.encode("utf-8", errors="replace")) >= max_len:
        return False, f"sample text is truncated (length reaches the {max_len} byte limit)"
    masked, error = _mask_sql(text)
    if error or masked is None:
        return False, error or "cannot parse statement"
    low = masked.lower().strip()
    if ";" in low:
        return False, "contains ';' (only a single statement is allowed)"
    if "@" in low:
        return False, "contains '@' (user variable or system variable)"
    m = re.match(r"[\s(]*(select|with)\b", low)
    if not m:
        return False, "only SELECT or WITH ... SELECT statements can be explained"
    if m.group(1) == "with" and (_WRITE_WORDS.search(low) or not re.search(r"\bselect\b", low)):
        return False, "WITH statement is not a plain SELECT"
    for pattern, reason in _BLOCKED_WORDS:
        if pattern.search(low):
            return False, reason
    # The mask above reads backslash as an escape only. The read-only guard reads the quotes in
    # every way the server can (NO_BACKSLASH_ESCAPES, ANSI_QUOTES), so ask it too.
    try:
        check_read_only(text)
    except ReadOnlyViolation as exc:
        return False, f"read-only guard: {exc}"
    return True, "ok"


def summarize_plan(plan: Any) -> dict[str, Any]:
    """Access types, full scans, filesort/temporary flags and row estimate from EXPLAIN JSON."""
    tables: list[dict[str, Any]] = []
    flags = {"filesort": False, "temporary": False}

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "table_name" in node and "access_type" in node:
                rows = node.get("rows_examined_per_scan", node.get("rows"))
                tables.append(
                    {
                        "table": node["table_name"],
                        "access_type": node["access_type"],
                        "key": node.get("key"),
                        "rows": int(_num(rows)) if rows is not None else None,
                        "filtered": node.get("filtered"),
                    }
                )
            if node.get("using_filesort") is True or "filesort" in node:
                flags["filesort"] = True
            if node.get("using_temporary_table") is True or "temporary_table" in node:
                flags["temporary"] = True
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(plan)
    return {
        "tables": tables,
        "full_scans": [t["table"] for t in tables if str(t["access_type"]).upper() == "ALL"],
        "full_index_scans": [
            t["table"] for t in tables if str(t["access_type"]).lower() == "index"
        ],
        "uses_filesort": flags["filesort"],
        "uses_temporary_table": flags["temporary"],
        "rows_estimate": sum(t["rows"] or 0 for t in tables),
    }


_HISTORY_TABLES = ("events_statements_history_long", "events_statements_history")


def _find_digest_sample(s: Session, digest: str) -> tuple[str | None, str, str] | None:
    """(schema, sql, source) of a captured statement for the digest, or None."""
    if not s.info.is_mariadb and s.info.at_least(8, 0, 0):
        try:
            row = s.one(
                """SELECT SCHEMA_NAME AS schema_name, QUERY_SAMPLE_TEXT AS sample
                   FROM performance_schema.events_statements_summary_by_digest
                   WHERE DIGEST = %s AND QUERY_SAMPLE_TEXT IS NOT NULL
                   ORDER BY LAST_SEEN DESC LIMIT 1""",
                [digest],
            )
        except pymysql.err.MySQLError:
            row = None
        if row and row.get("sample"):
            return row.get("schema_name"), row["sample"], "events_statements_summary_by_digest"
    for table in _HISTORY_TABLES:
        try:
            row = s.one(
                f"""SELECT CURRENT_SCHEMA AS schema_name, SQL_TEXT AS sample
                    FROM performance_schema.{table}
                    WHERE DIGEST = %s AND SQL_TEXT IS NOT NULL
                    ORDER BY TIMER_START DESC LIMIT 1""",
                [digest],
            )
        except pymysql.err.MySQLError:
            continue
        if row and row.get("sample"):
            return row.get("schema_name"), row["sample"], table
    return None


# MariaDB prints expressions in sort_key and expression, MySQL lists of them in the others
_PLAN_EXPRESSION_KEYS = frozenset({"sort_key", "expression", "filesort_key", "partitioning_key"})


def _redact_plan(node: Any, expression: bool = False) -> Any:
    """EXPLAIN JSON copy whose condition and expression strings (they embed constants) are
    redacted, alone or inside a list."""
    if isinstance(node, dict):
        return {
            k: _redact_plan(v, "condition" in k or k in _PLAN_EXPRESSION_KEYS)
            for k, v in node.items()
        }
    if isinstance(node, list):
        return [_redact_plan(v, expression) for v in node]
    return redact_sql(node) if expression and isinstance(node, str) else node


def explain_digest(s: Session, digest: str) -> dict[str, Any]:
    """EXPLAIN FORMAT=JSON of a statement captured by performance_schema, never of caller SQL."""
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        raise ValueError("digest must be 32-64 lowercase hex characters (see top_queries)")
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    found = _find_digest_sample(s, digest)
    if found is None:
        return _unavailable(
            "no captured statement for this digest. Enable the consumer "
            "events_statements_history_long (or events_statements_history) in "
            "performance_schema.setup_consumers and run the statement again."
        )
    schema, sample, source = found
    text_row = s.one(
        "SELECT LEFT(DIGEST_TEXT, %s) AS t "
        "FROM performance_schema.events_statements_summary_by_digest WHERE DIGEST = %s LIMIT 1",
        [QUERY_TEXT_MAX, digest],
    )
    redacted = (text_row or {}).get("t")
    limits = s.variables(
        [
            "performance_schema_max_sql_text_length",
            "max_digest_length",
            "performance_schema_max_digest_length",
        ]
    )
    # SQL_TEXT is cut at max_sql_text_length; the digest lengths bound DIGEST_TEXT only and are
    # the fallback for a server that does not expose it.
    text_limit = int(_num(limits.pop("performance_schema_max_sql_text_length", None)))
    positive = [int(_num(v)) for v in limits.values() if _num(v) > 0]
    ok, reason = is_explainable(sample, text_limit or (min(positive) if positive else 1024))
    if text_limit and reason.startswith("sample text is truncated"):
        reason += (
            "; raise performance_schema_max_sql_text_length (needs a server restart) and run "
            "the statement again"
        )
    base = {"digest": digest, "schema": schema, "sample_redacted": redacted}
    if not ok:
        return {
            "available": False,
            "reason": f"captured statement cannot be explained safely: {reason}",
            **base,
        }
    try:
        if schema:
            s.conn.select_db(schema)  # COM_INIT_DB: not SQL text
        # MySQL 9.x defaults to the version 2 JSON tree; the plan readers below read version 1.
        # A server without the variable (5.7, 8.0, MariaDB) refuses the SET, which try_set absorbs.
        s.try_set("SET SESSION explain_json_format_version = 1")
        row = s.one("EXPLAIN FORMAT=JSON " + sample.strip())
    except pymysql.err.MySQLError as exc:
        return {
            "available": False,
            "reason": _rd(s, f"EXPLAIN failed: {exc.args[-1] if exc.args else exc}"),
            **base,
        }
    raw = next(iter(row.values())) if row else None
    try:
        plan = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        return {
            "available": False,
            "reason": "server returned an EXPLAIN result that is not JSON",
            **base,
        }
    return {
        "available": True,
        **base,
        "sample_source": source,
        "plan": _redact_plan(plan) if getattr(s, "redact_sql", True) else plan,
        "summary": summarize_plan(plan),
    }


# ---------------------------------------------------------------------------
# digest_detail

DIGEST_DETAIL_SCHEMAS = 50
HISTOGRAM_BUCKETS_MAX = 500
_DIGEST_SUMS = (
    "exec_count",
    "total_latency_s",
    "lock_latency_s",
    "errors",
    "warnings",
    "rows_affected",
    "rows_sent",
    "rows_examined",
    "tmp_tables",
    "tmp_disk_tables",
    "full_joins",
    "full_range_joins",
    "select_range",
    "select_range_check",
    "select_scan",
    "sort_merge_passes",
    "sort_rows",
    "sort_scan",
    "no_index_used",
    "no_good_index_used",
)


def _iso(value: Any) -> Any:
    return value.isoformat(sep=" ") if hasattr(value, "isoformat") else value


def histogram_percentiles(rows: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """p50/p95/p99 estimates (upper bound of the bucket holding the quantile, in ms) from
    events_statements_histogram_by_digest rows (``bucket``, ``timer_high_ps``, ``count``). Pure.
    Buckets of several schemas with the same number are added."""
    buckets: dict[int, list[float]] = {}
    for r in rows:
        slot = buckets.setdefault(int(_num(r.get("bucket"))), [0.0, 0.0])
        slot[0] = max(slot[0], _num(r.get("timer_high_ps")))
        slot[1] += _num(r.get("count"))
    total = sum(v[1] for v in buckets.values())
    out: dict[str, Any] = {
        "samples": int(total),
        "buckets_used": sum(1 for v in buckets.values() if v[1]),
    }
    for name, q in (("p50_ms", 0.5), ("p95_ms", 0.95), ("p99_ms", 0.99)):
        value = None
        if total > 0:
            running = 0.0
            for _bucket, (high, count) in sorted(buckets.items()):
                running += count
                if running >= q * total:
                    value = round(high / _PS_TO_MS, 3)
                    break
        out[name] = value
    return out


def digest_detail(s: Session, digest: str) -> dict[str, Any]:
    """Everything performance_schema knows about one statement digest: all counters (summed over
    schemas, plus one row per schema), first/last seen, latency percentiles from the histogram
    (MySQL 8.0+), a redacted sample and the query_review findings for it. Read-only: runs no
    EXPLAIN (use explain_digest) and no caller-supplied SQL; the digest is validated first."""
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
        raise ValueError("digest must be 32-64 lowercase hex characters (see top_queries)")
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    skipped: list[dict[str, str]] = [
        {
            "check": "index_advice",
            "reason": "index_advice runs EXPLAIN on a captured sample; call index_advice for "
            "candidate indexes",
        }
    ]
    rows = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query,
                   COUNT_STAR AS exec_count,
                   ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                   ROUND(MIN_TIMER_WAIT / 1e12, 6) AS min_latency_s,
                   ROUND(AVG_TIMER_WAIT / 1e12, 6) AS avg_latency_s,
                   ROUND(MAX_TIMER_WAIT / 1e12, 6) AS max_latency_s,
                   ROUND(SUM_LOCK_TIME / 1e12, 6) AS lock_latency_s,
                   SUM_ERRORS AS errors, SUM_WARNINGS AS warnings,
                   SUM_ROWS_AFFECTED AS rows_affected, SUM_ROWS_SENT AS rows_sent,
                   SUM_ROWS_EXAMINED AS rows_examined,
                   SUM_CREATED_TMP_TABLES AS tmp_tables,
                   SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables,
                   SUM_SELECT_FULL_JOIN AS full_joins,
                   SUM_SELECT_FULL_RANGE_JOIN AS full_range_joins,
                   SUM_SELECT_RANGE AS select_range,
                   SUM_SELECT_RANGE_CHECK AS select_range_check,
                   SUM_SELECT_SCAN AS select_scan,
                   SUM_SORT_MERGE_PASSES AS sort_merge_passes,
                   SUM_SORT_ROWS AS sort_rows, SUM_SORT_SCAN AS sort_scan,
                   SUM_NO_INDEX_USED AS no_index_used,
                   SUM_NO_GOOD_INDEX_USED AS no_good_index_used,
                   FIRST_SEEN AS first_seen, LAST_SEEN AS last_seen
            FROM performance_schema.events_statements_summary_by_digest
            WHERE DIGEST = %s
            ORDER BY SUM_TIMER_WAIT DESC
            LIMIT %s""",
        [digest, DIGEST_DETAIL_SCHEMAS],
    )
    pointer = {
        "tool": "explain_digest",
        "arguments": {"digest": digest},
        "note": "digest_detail does not run EXPLAIN; explain_digest does, on a captured sample "
        "only.",
    }
    if not rows:
        return {
            "available": True,
            "found": False,
            "digest": digest,
            "reason": "no row for this digest in events_statements_summary_by_digest (never "
            "seen, aged out of the table, or the table was truncated)",
            "explain": pointer,
            "skipped_checks": skipped,
        }
    sums: dict[str, float] = {k: 0.0 for k in _DIGEST_SUMS}
    for r in rows:
        for k in _DIGEST_SUMS:
            sums[k] += _num(r.get(k))
    totals: dict[str, Any] = {
        k: (round(v, 6) if k.endswith("_s") else int(v)) for k, v in sums.items()
    }
    n = totals["exec_count"]
    totals["avg_latency_s"] = round(totals["total_latency_s"] / n, 6) if n else 0.0
    totals["max_latency_s"] = max((_num(r.get("max_latency_s")) for r in rows), default=0.0)
    totals["min_latency_s"] = min((_num(r.get("min_latency_s")) for r in rows), default=0.0)
    totals["rows_examined_per_sent"] = (
        round(totals["rows_examined"] / totals["rows_sent"], 1) if totals["rows_sent"] else None
    )
    firsts = [r["first_seen"] for r in rows if r.get("first_seen") is not None]
    lasts = [r["last_seen"] for r in rows if r.get("last_seen") is not None]
    per_schema = [
        {
            "db": r.get("db"),
            "exec_count": int(_num(r.get("exec_count"))),
            "total_latency_s": r.get("total_latency_s"),
            "avg_latency_s": r.get("avg_latency_s"),
            "rows_examined": int(_num(r.get("rows_examined"))),
            "rows_sent": int(_num(r.get("rows_sent"))),
            "errors": int(_num(r.get("errors"))),
            "no_index_used": int(_num(r.get("no_index_used"))),
            "first_seen": _iso(r.get("first_seen")),
            "last_seen": _iso(r.get("last_seen")),
        }
        for r in rows
    ]
    result: dict[str, Any] = {
        "available": True,
        "found": True,
        "digest": digest,
        "query": _rd(s, rows[0].get("query")),
        "schemas": [r.get("db") for r in rows],
        "totals": totals,
        "first_seen": _iso(min(firsts)) if firsts else None,
        "last_seen": _iso(max(lasts)) if lasts else None,
        "per_schema": per_schema,
    }

    # latency histogram: MySQL 8.0+ only
    if s.info.is_mariadb or not s.info.at_least(8, 0, 0):
        result["latency"] = {
            "available": False,
            "reason": "events_statements_histogram_by_digest needs MySQL 8.0+ "
            f"(not {s.info.flavor} {s.info.version_str})",
        }
    else:
        try:
            buckets = s.all(
                """SELECT BUCKET_NUMBER AS bucket, MAX(BUCKET_TIMER_HIGH) AS timer_high_ps,
                          SUM(COUNT_BUCKET) AS count
                   FROM performance_schema.events_statements_histogram_by_digest
                   WHERE DIGEST = %s
                   GROUP BY BUCKET_NUMBER
                   ORDER BY BUCKET_NUMBER
                   LIMIT %s""",
                [digest, HISTOGRAM_BUCKETS_MAX],
            )
            if buckets:
                result["latency"] = {
                    "available": True,
                    "estimate": "upper bound of the histogram bucket holding the quantile",
                    **histogram_percentiles(buckets),
                }
            else:
                result["latency"] = {
                    "available": False,
                    "reason": "the histogram has no buckets for this digest (statement "
                    "histograms are collected only while the digest consumer is on)",
                }
        except pymysql.err.MySQLError as exc:
            result["latency"] = {
                "available": False,
                "reason": str(exc.args[-1]) if exc.args else str(exc),
            }

    sample = _find_digest_sample(s, digest)
    if sample is None:
        result["sample"] = None
        skipped.append(
            {
                "check": "sample",
                "reason": "no captured statement text (consumer events_statements_history_long "
                "or events_statements_history is off, or the statement aged out)",
            }
        )
    else:
        schema, text, source = sample
        result["sample"] = {
            "schema": schema,
            "sql": _rd(s, text),
            "redacted": bool(getattr(s, "redact_sql", True)),
            "source": source,
        }

    # the rows are one digest, so its share of "total" statement time would mean nothing
    result["findings"] = advisor.review_digests(rows, 20, share_rules=False)
    result["explain"] = pointer
    result["skipped_checks"] = skipped
    return result


# ---------------------------------------------------------------------------
# index_advice

INDEX_ADVICE_DEFAULT = 10
INDEX_ADVICE_MAX = 25


def _table_indexes(s: Session, schema: str, table: str) -> dict[str, dict[str, Any]]:
    # an index the optimizer is told not to use: column, value that says so, name of the state
    flag: tuple[str, str, str] | None = None
    if s.info.is_mariadb:
        if s.info.at_least(10, 6, 0):
            flag = ("IGNORED", "YES", "IGNORED")
    elif s.info.at_least(8, 0, 0):
        flag = ("IS_VISIBLE", "NO", "INVISIBLE")
    rows = s.all(
        f"""SELECT TABLE_SCHEMA, TABLE_NAME, INDEX_NAME, NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME,
                   SUB_PART, NULLABLE, INDEX_TYPE{f", {flag[0]}" if flag else ""}
            FROM information_schema.STATISTICS
            WHERE TABLE_SCHEMA = %s AND TABLE_NAME = %s""",
        [schema, table],
    )
    indexes = advisor._index_groups(rows).get((schema, table), {})
    if flag:
        column, value, state = flag
        for r in rows:
            if str(r.get(column) or "").upper() == value:
                indexes[r["INDEX_NAME"]]["disabled"] = state
    return indexes


def _histogram_cache(
    s: Session, cache: dict[tuple[str, str], dict[str, Any]], schema: str, table: str
) -> dict[str, Any]:
    key = (schema, table)
    if key not in cache:
        cache[key] = read_histograms(s, schema, table)
    return cache[key]


def _histogram_skips(cache: dict[tuple[str, str], dict[str, Any]]) -> list[dict[str, str]]:
    reasons = {str(r.get("reason")) for r in cache.values() if not r.get("available")}
    return [{"check": "histograms", "reason": reason} for reason in sorted(reasons)]


def index_advice(
    s: Session, limit: int = INDEX_ADVICE_DEFAULT, schema: str | None = None
) -> dict[str, Any]:
    """Candidate indexes for full-scan digests, from the EXPLAIN JSON of captured samples.

    Each digest goes through explain_digest unchanged (captured, complete, single SELECT;
    never caller SQL, never EXPLAIN ANALYZE). The output is advisory: no DDL is executed.
    """
    if not _perf_schema_on(s):
        return _unavailable("performance_schema is OFF")
    limit = clamp(limit, 1, INDEX_ADVICE_MAX)
    where = [
        "DIGEST_TEXT IS NOT NULL",
        "(SUM_NO_INDEX_USED > 0 OR SUM_NO_GOOD_INDEX_USED > 0)",
        "(DIGEST_TEXT LIKE 'SELECT %%' OR DIGEST_TEXT LIKE 'WITH %%')",
        f"(SCHEMA_NAME IS NULL OR SCHEMA_NAME NOT IN ({_SYS_PLACEHOLDERS}))",
    ]
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where.append("SCHEMA_NAME = %s")
        args.append(schema)
    args.append(limit)
    digests = s.all(
        f"""SELECT SCHEMA_NAME AS db, DIGEST AS digest,
                   LEFT(DIGEST_TEXT, {QUERY_TEXT_MAX}) AS query, COUNT_STAR AS exec_count
            FROM performance_schema.events_statements_summary_by_digest
            WHERE {" AND ".join(where)}
            ORDER BY SUM_TIMER_WAIT DESC
            LIMIT %s""",
        args,
    )
    advice: list[dict[str, Any]] = []
    already: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    cache: dict[tuple[str, str], dict[str, Any]] = {}
    for d in digests:
        digest = d["digest"]
        if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest):
            continue
        result = explain_digest(s, digest)
        if not result.get("available"):
            skipped.append({"digest": digest, "reason": result.get("reason", "not explainable")})
            continue
        found = advisor.index_advice_for_plan(
            digest,
            result.get("schema") or d.get("db"),
            result.get("sample_redacted") or d.get("query"),
            result["plan"],
            lambda sch, tbl: _table_indexes(s, sch, tbl),
            lambda sch, tbl: histograms_by_column(_histogram_cache(s, cache, sch, tbl)),
        )
        for item in found["advice"]:
            item["exec_count"] = d.get("exec_count")
        advice += found["advice"]
        already += found["already_indexed"]
        skipped += found["skipped"]
    return {
        "available": True,
        "digests_examined": len(digests),
        "advice": advice,
        "already_indexed": already,
        "skipped": skipped,
        "skipped_checks": _histogram_skips(cache),
        "note": "Advisory only. Verify each suggestion with EXPLAIN after creating the index; "
        "this server never creates indexes.",
    }


# ---------------------------------------------------------------------------
# Slow query log table (mysql.slow_log)

SLOW_LOG_FETCH_CHARS = 8192  # statement text read per row; the rest is cut by the server
SLOW_LOG_LIMIT_MAX = 500
SLOW_LOG_SINCE_MAX_MINUTES = 7 * 24 * 60
_SLOW_LOG_UNREADABLE = {1044, 1142, 1143, 1146, 1227}  # no privilege / table missing: fail-soft

SLOW_LOG_ADVICE_FILE = (
    "slow_log reads mysql.slow_log, which is filled only when log_output includes TABLE. "
    "To use it, an administrator sets (config file, or SET GLOBAL; this tool never runs SET): "
    "log_output = 'TABLE' (or 'FILE,TABLE') and slow_query_log = 'ON'."
)
SLOW_LOG_ADVICE_OFF = (
    "The slow query log is OFF. An administrator sets (config file, or SET GLOBAL; this tool "
    "never runs SET): slow_query_log = 'ON', log_output = 'TABLE' (or 'FILE,TABLE') and "
    "long_query_time to a value that fits the workload (for example 1)."
)


def _slow_seconds(value: Any) -> float | None:
    """TIME(6) as seconds: pymysql returns timedelta, some drivers a 'HH:MM:SS.ffffff' string."""
    if value is None:
        return None
    if hasattr(value, "total_seconds"):
        return round(float(value.total_seconds()), 6)
    text = str(value).strip()
    m = re.fullmatch(r"(-?)(\d+):(\d{2}):(\d{2}(?:\.\d+)?)", text)
    if m:
        secs = int(m.group(2)) * 3600 + int(m.group(3)) * 60 + float(m.group(4))
        return round(-secs if m.group(1) else secs, 6)
    try:
        return round(float(text), 6)
    except ValueError:
        return None


def _slow_text(value: Any) -> str:
    """sql_text is a BLOB on MySQL and TEXT on MariaDB."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    return str(value)


def _slow_log_unavailable(
    reason: str, variables: dict[str, Any], advice: str | None = None
) -> dict[str, Any]:
    out = _unavailable(reason)
    out.update(variables)
    if advice:
        out["advice"] = advice
    return out


def group_slow_log(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group slow log rows by statement text with literals replaced (always, for the key).

    Rows carry ``statement`` (already redacted text), ``query_time_s``, ``rows_examined``,
    ``rows_sent`` and ``start_time``. Result ordered by total query time, then count.
    """
    groups: dict[str, dict[str, Any]] = {}
    for r in rows:
        key = re.sub(r"\s+", " ", str(r.get("statement") or "")).strip()
        g = groups.setdefault(
            key,
            {
                "statement": key[:QUERY_TEXT_MAX],
                "count": 0,
                "total_query_time_s": 0.0,
                "max_query_time_s": 0.0,
                "rows_examined": 0,
                "rows_sent": 0,
                "last_seen": None,
            },
        )
        qt = _num(r.get("query_time_s"))
        g["count"] += 1
        g["total_query_time_s"] = round(g["total_query_time_s"] + qt, 6)
        g["max_query_time_s"] = max(g["max_query_time_s"], qt)
        g["rows_examined"] += int(_num(r.get("rows_examined")))
        g["rows_sent"] += int(_num(r.get("rows_sent")))
        seen = r.get("start_time")
        if seen is not None and (g["last_seen"] is None or str(seen) > str(g["last_seen"])):
            g["last_seen"] = seen
    out = list(groups.values())
    for g in out:
        g["examined_per_sent"] = (
            round(g["rows_examined"] / g["rows_sent"], 1) if g["rows_sent"] else None
        )
    out.sort(key=lambda g: (-g["total_query_time_s"], -g["count"]))
    return out


def slow_log(
    s: Session, limit: int = 50, since_minutes: int = 60, min_seconds: float = 0.0
) -> dict[str, Any]:
    """Recent statements from ``mysql.slow_log`` (log_output includes TABLE) and a grouped view.

    One fixed SELECT with bound parameters. Checks ``log_output`` and ``slow_query_log`` first and
    answers ``available: false`` with text advice when the log goes to FILE or is OFF; never
    changes a variable. A missing privilege or table is fail-soft (``skipped_checks``).
    Statement text is redacted (``MYSQL_REDACT_SQL``) and cut to ``QUERY_TEXT_MAX``.
    """
    limit = clamp(limit, 1, SLOW_LOG_LIMIT_MAX)
    since_minutes = clamp(since_minutes, 1, SLOW_LOG_SINCE_MAX_MINUTES)
    min_secs = min(max(_num(min_seconds), 0.0), 86400.0)
    cfg = (
        s.one(
            "SELECT @@global.log_output AS log_output, @@global.slow_query_log AS slow_query_log, "
            "@@global.long_query_time AS long_query_time"
        )
        or {}
    )
    variables = {
        "log_output": cfg.get("log_output"),
        "slow_query_log": cfg.get("slow_query_log"),
        "long_query_time": cfg.get("long_query_time"),
    }
    outputs = {p.strip().upper() for p in str(variables["log_output"] or "").split(",")}
    if str(variables["slow_query_log"]).strip().upper() not in ("1", "ON"):
        return _slow_log_unavailable("slow_query_log is OFF", variables, SLOW_LOG_ADVICE_OFF)
    if "TABLE" not in outputs:
        return _slow_log_unavailable(
            f"log_output is {variables['log_output']!s}: the slow log goes to a file, not to "
            "mysql.slow_log",
            variables,
            SLOW_LOG_ADVICE_FILE,
        )
    try:
        rows = s.all(
            f"""SELECT start_time, user_host, query_time, lock_time, rows_sent, rows_examined, db,
                       LEFT(sql_text, {SLOW_LOG_FETCH_CHARS}) AS sql_text
                FROM mysql.slow_log
                WHERE start_time >= NOW(6) - INTERVAL %s MINUTE AND query_time >= SEC_TO_TIME(%s)
                ORDER BY start_time DESC
                LIMIT %s""",
            [since_minutes, min_secs, limit],
        )
    except pymysql.err.MySQLError as exc:
        if exc.args and exc.args[0] in _SLOW_LOG_UNREADABLE:
            msg = str(exc.args[-1]) if exc.args else str(exc)
            out = _slow_log_unavailable(msg, variables)
            out["skipped_checks"] = [{"check": "slow_log", "reason": msg}]
            return out
        raise
    entries: list[dict[str, Any]] = []
    for r in rows:
        text = redact_sql(_slow_text(r.get("sql_text"))) or ""
        shown = _rd(s, _slow_text(r.get("sql_text"))) or ""
        entries.append(
            {
                "start_time": r.get("start_time"),
                "user_host": r.get("user_host"),
                "query_time_s": _slow_seconds(r.get("query_time")),
                "lock_time_s": _slow_seconds(r.get("lock_time")),
                "rows_sent": int(_num(r.get("rows_sent"))),
                "rows_examined": int(_num(r.get("rows_examined"))),
                "db": r.get("db"),
                "sql_text": shown[:QUERY_TEXT_MAX],
                "statement": text,
            }
        )
    statements = group_slow_log(entries)
    for e in entries:
        del e["statement"]  # grouping key only; sql_text is the shown text
    return {
        "available": True,
        **variables,
        "since_minutes": since_minutes,
        "min_seconds": min_secs,
        "limit": limit,
        "returned": len(entries),
        "truncated": len(entries) >= limit,
        "statements": statements,
        "entries": entries,
    }
