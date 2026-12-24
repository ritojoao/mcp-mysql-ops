"""Advisor rules: schema storage and partitions. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from datetime import date, datetime, timedelta
from typing import Any

from ._core import GIB, _to_float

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
    tables = list(tables)
    owners: set[str] | None = None
    if file_per_table is not None:
        # a partitioned table owns only per-partition files: ``schema/table#p#part``
        known = {(str(r["TABLE_SCHEMA"]), str(r["TABLE_NAME"])) for r in tables}
        owners = set()
        for space in file_per_table:
            database, _, rest = space.partition("/")
            owners.add(f"{database}/{stats_owner(database, rest, known)}")
    out = []
    for r in tables:
        if str(r.get("ENGINE") or "").lower() != "innodb":
            continue
        name = f"{r['TABLE_SCHEMA']}/{r['TABLE_NAME']}"
        if owners is not None and name not in owners:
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


_PARTITION_MARKER = re.compile(r"#[pP]#")


def stats_owner(database: str, stat_table_name: str, known: set[tuple[str, str]]) -> str | None:
    """The table a mysql.innodb_table_stats row belongs to, or None when no known table owns it.

    A table's own row is named after it. A partitioned table has no such row: it has one per
    partition, ``tbl#p#part`` (MySQL 8) or ``tbl#P#part`` (5.7, MariaDB), plus ``#sp#`` or
    ``#SP#`` for a subpartition. A table name may itself contain ``#p#``, so a marker only
    counts when the text before it is a real table (``known`` holds ``(schema, table)``) and
    the row name is not itself a table; the longest such prefix wins.
    """
    name = str(stat_table_name)
    if (database, name) in known:
        return name
    for m in reversed(list(_PARTITION_MARKER.finditer(name))):
        head = name[: m.start()]
        if head and (database, head) in known:
            return head
    return None


def stats_by_table(
    stats: Iterable[dict[str, Any]], known: set[tuple[str, str]]
) -> dict[tuple[str, str], dict[str, Any]]:
    """One row per table: the row itself, or for partitions the oldest ``last_update`` and the
    sum of ``n_rows``. Rows no known table owns are dropped."""
    by_name: dict[tuple[str, str], dict[str, Any]] = {}
    merged: set[tuple[str, str]] = set()
    for r in stats:
        owner = stats_owner(r["database_name"], r["table_name"], known)
        if owner is None:
            continue
        key = (r["database_name"], owner)
        prev = by_name.get(key)
        if prev is None:
            by_name[key] = r
            continue
        if key not in merged:
            prev = by_name[key] = dict(prev)
            merged.add(key)
        if hasattr(r.get("last_update"), "year") and (
            not hasattr(prev.get("last_update"), "year") or r["last_update"] < prev["last_update"]
        ):
            prev["last_update"] = r["last_update"]
        prev["n_rows"] = int(_to_float(prev.get("n_rows")) or 0) + int(
            _to_float(r.get("n_rows")) or 0
        )
    return by_name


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
    tables = list(tables)
    known = {(r["TABLE_SCHEMA"], r["TABLE_NAME"]) for r in tables}
    by_name = stats_by_table(stats, known)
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
# table_detail: per-partition detail and the range window

PARTITION_DETAIL_LIMIT = 200  # partitions listed by table_detail; the rest is counted
_TO_DAYS_OFFSET = 365  # TO_DAYS(d) == date.toordinal() + 365


def _is_maxvalue(bound: Any) -> bool:
    return all(x.strip().strip("`'\"").upper() == "MAXVALUE" for x in str(bound or "").split(","))


def boundary_datetime(expression: Any, description: Any) -> tuple[datetime | None, str]:
    """(boundary as a datetime or None, kind). kind: date, integer or unknown. Pure.

    RANGE COLUMNS on a date column carries a quoted literal. RANGE over TO_DAYS, TO_SECONDS,
    YEAR or UNIX_TIMESTAMP carries an integer in that function's unit. A plain integer (an id) is
    ``integer``: it cannot be compared with the server clock.
    """
    text = str(description if description is not None else "").strip()
    first = text.split(",")[0].strip()
    quoted = first.strip("`'\"")
    if first != quoted:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(quoted, fmt), "date"
            except ValueError:
                continue
        return None, "unknown"
    try:
        n = int(first)
    except ValueError:
        return None, "unknown"
    expr = str(expression or "").upper()
    try:
        if "TO_DAYS" in expr:
            return datetime.combine(
                date.fromordinal(n - _TO_DAYS_OFFSET), datetime.min.time()
            ), "date"
        if "TO_SECONDS" in expr:
            return (
                datetime.combine(date.fromordinal(1), datetime.min.time())
                + timedelta(seconds=n - _TO_DAYS_OFFSET * 86400),
                "date",
            )
        if "UNIX_TIMESTAMP" in expr:
            return datetime(1970, 1, 1) + timedelta(seconds=n), "date"
        if re.search(r"\bYEAR\s*\(", expr) and 1 <= n <= 9999:
            return datetime(n, 1, 1), "date"
    except (ValueError, OverflowError):
        return None, "unknown"
    return None, "integer"


def partition_list(
    rows: Sequence[dict[str, Any]], limit: int = PARTITION_DETAIL_LIMIT
) -> dict[str, Any]:
    """Per-partition detail from PARTITIONS rows of one table (subpartitions summed). Pure."""
    parts: dict[str, dict[str, Any]] = {}
    for r in rows:
        name = r.get("PARTITION_NAME")
        if name is None:
            continue
        part = parts.setdefault(
            str(name),
            {
                "name": str(name),
                "position": r.get("PARTITION_ORDINAL_POSITION"),
                "method": r.get("PARTITION_METHOD"),
                "expression": r.get("PARTITION_EXPRESSION"),
                "description": r.get("PARTITION_DESCRIPTION"),
                "rows": 0,
                "data_bytes": 0,
                "index_bytes": 0,
                "subpartitions": 0,
            },
        )
        part["rows"] += int(_to_float(r.get("TABLE_ROWS")) or 0)
        part["data_bytes"] += int(_to_float(r.get("DATA_LENGTH")) or 0)
        part["index_bytes"] += int(_to_float(r.get("INDEX_LENGTH")) or 0)
        if r.get("SUBPARTITION_NAME") is not None:
            part["subpartitions"] += 1
    ordered = sorted(parts.values(), key=lambda p: _to_float(p["position"]) or 0)
    out: dict[str, Any] = {"partition_list": ordered[:limit]}
    if len(ordered) > limit:
        out["partition_list_truncated"] = True
        out["partition_list_note"] = (
            f"{len(ordered)} partitions; the first {limit} are listed (ordered by position)"
        )
    return out


def next_range_boundary_gap(
    rows: Sequence[dict[str, Any]], now: datetime | None
) -> dict[str, Any] | None:
    """Range-window check for a RANGE / RANGE COLUMNS table; None for other methods. Pure.

    ``exhausted`` is true when the highest non-MAXVALUE boundary is not after the server clock, so
    no partition exists for current rows (error 1526 without a MAXVALUE partition, one ever-growing
    catch-all with it). Integer boundaries that are not dates are reported without a verdict.
    """
    ranged = [r for r in rows if str(r.get("PARTITION_METHOD") or "").upper().startswith("RANGE")]
    if not ranged:
        return None
    seen: dict[str, dict[str, Any]] = {}
    for r in ranged:
        seen.setdefault(str(r.get("PARTITION_NAME")), r)
    ordered = sorted(
        seen.values(), key=lambda r: _to_float(r.get("PARTITION_ORDINAL_POSITION")) or 0
    )
    has_max = any(_is_maxvalue(r.get("PARTITION_DESCRIPTION")) for r in ordered)
    bounded = [r for r in ordered if not _is_maxvalue(r.get("PARTITION_DESCRIPTION"))]
    out: dict[str, Any] = {
        "method": ranged[0].get("PARTITION_METHOD"),
        "expression": ranged[0].get("PARTITION_EXPRESSION"),
        "has_maxvalue_partition": has_max,
        "exhausted": None,
    }
    if not bounded:
        out["reason"] = "only a MAXVALUE partition"
        return out
    last = bounded[-1]
    when, kind = boundary_datetime(
        last.get("PARTITION_EXPRESSION"), last.get("PARTITION_DESCRIPTION")
    )
    out.update(
        highest_boundary=last.get("PARTITION_DESCRIPTION"),
        highest_partition=last.get("PARTITION_NAME"),
        boundary_kind=kind,
    )
    if when is None or now is None:
        out["reason"] = (
            "the boundary is an integer that is not a date, so it cannot be compared with the "
            "server clock"
            if kind == "integer"
            else "the boundary or the server clock could not be read as a date"
        )
        return out
    gap = (when - now).total_seconds() / 86400
    out.update(
        boundary_date=when.isoformat(sep=" "),
        server_now=now.isoformat(sep=" "),
        days_until_boundary=round(gap, 1),
        exhausted=gap <= 0,
    )
    return out


def range_window_item(schema: str, table: str, gap: dict[str, Any] | None) -> dict[str, Any] | None:
    """Partition item when the range window is exhausted. Pure; DDL is a comment, never run."""
    if not gap or not gap.get("exhausted"):
        return None
    has_max = bool(gap.get("has_maxvalue_partition"))
    return _partition_item(
        schema,
        table,
        str(gap.get("method")),
        "range_window_exhausted",
        "info" if has_max else "warning",
        f"The highest bounded partition `{gap.get('highest_partition')}` ended at "
        f"{gap.get('boundary_date')}, already before the server time {gap.get('server_now')}. "
        + (
            "Current rows all land in the MAXVALUE partition, so pruning and cheap DROP PARTITION "
            "retention no longer work. "
            if has_max
            else "An INSERT for a current row fails with error 1526. "
        )
        + "Add the next partitions (comment only): ALTER TABLE ... REORGANIZE PARTITION or "
        "ADD PARTITION.",
        boundary_date=gap.get("boundary_date"),
    )
