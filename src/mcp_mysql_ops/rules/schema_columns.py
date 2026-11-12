"""Advisor rules: schema columns and statistics drift. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any

from ._core import Finding, _skipped, _to_float, _unavailable_reason, make_finding
from .schema_partitions import _section

# ---------------------------------------------------------------------------
# schema_review: column-level findings (FK type/collation, collation drift, utf8mb3 columns)

_UTF8MB3_NAMES = ("utf8", "utf8mb3")


def _is_unsigned(column_type: Any) -> bool:
    return "unsigned" in str(column_type or "").lower()


def fk_type_mismatch_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Foreign key column pairs whose child and parent definitions differ (pure).

    ``rows`` carry one FK column pair: child_schema, child_table, child_column, constraint_name,
    parent_schema, parent_table, parent_column and, with prefix ``child_`` / ``parent_``,
    data_type, column_type, length (CHARACTER_MAXIMUM_LENGTH) and collation. Integer display
    widths are ignored; signedness, DATA_TYPE, character length and collation are compared.
    """
    out: list[dict[str, Any]] = []
    for r in rows:
        diffs: list[str] = []
        if (
            str(r.get("child_data_type") or "").lower()
            != str(r.get("parent_data_type") or "").lower()
        ):
            diffs.append("data_type")
        if _is_unsigned(r.get("child_column_type")) != _is_unsigned(r.get("parent_column_type")):
            diffs.append("signedness")
        cl, pl = r.get("child_length"), r.get("parent_length")
        if cl is not None and pl is not None and _to_float(cl) != _to_float(pl):
            diffs.append("length")
        cc, pc = r.get("child_collation"), r.get("parent_collation")
        if cc and pc and str(cc).lower() != str(pc).lower():
            diffs.append("collation")
        if not diffs:
            continue
        out.append(
            {
                "constraint_name": r.get("constraint_name"),
                "child": f"{r['child_schema']}.{r['child_table']}.{r['child_column']}",
                "child_type": r.get("child_column_type"),
                "child_collation": cc,
                "parent": f"{r['parent_schema']}.{r['parent_table']}.{r['parent_column']}",
                "parent_type": r.get("parent_column_type"),
                "parent_collation": pc,
                "differences": diffs,
            }
        )
    return sorted(out, key=lambda i: (i["child"], str(i["constraint_name"])))


def fk_type_mismatch_section(rows: Iterable[dict[str, Any]], limit: int) -> dict[str, Any]:
    return {**_section(fk_type_mismatch_items(rows), limit), "severity": "warning"}


def _column_ref(r: dict[str, Any]) -> dict[str, Any]:
    return {
        "table_schema": r["TABLE_SCHEMA"],
        "table_name": r["TABLE_NAME"],
        "column_name": r["COLUMN_NAME"],
        "column_type": r.get("COLUMN_TYPE"),
        "character_set": r.get("CHARACTER_SET_NAME"),
        "collation": r.get("COLLATION_NAME"),
    }


def column_collation_drift_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Character columns whose collation differs from their table's default (pure)."""
    out = []
    for r in rows:
        col, tab = r.get("COLLATION_NAME"), r.get("TABLE_COLLATION")
        if col and tab and str(col).lower() != str(tab).lower():
            out.append({**_column_ref(r), "table_collation": tab})
    return out


def utf8mb3_column_items(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Columns still on utf8 / utf8mb3 (pure)."""
    return [
        _column_ref(r)
        for r in rows
        if str(r.get("CHARACTER_SET_NAME") or "").lower() in _UTF8MB3_NAMES
    ]


def column_collation_sections(rows: Sequence[dict[str, Any]], limit: int) -> dict[str, Any]:
    """The column_collation_drift and utf8mb3_columns sections (both info). Pure."""
    return {
        "column_collation_drift": {
            **_section(column_collation_drift_items(rows), limit),
            "severity": "info",
        },
        "utf8mb3_columns": {
            **_section(utf8mb3_column_items(rows), limit),
            "severity": "info",
            "note": "utf8mb3 is deprecated; upgrade_check lists the same columns per schema "
            "(rule upgrade_utf8mb3).",
        },
    }


def scan_truncated_finding(note: dict[str, Any]) -> Finding:
    """Info finding for a catalog scan that stopped at its row cap. Pure."""
    real = note.get("tables_in_catalog")
    held = real if real is not None else "an unknown number of"
    return make_finding(
        "schema_scan_truncated",
        "info",
        "schema",
        "A schema scan stopped at its row cap, so the review is incomplete",
        f"{note.get('collector')} returned {note.get('rows_returned')} rows and hit its cap of "
        f"{note.get('cap')} (the catalog holds {held} tables).",
        "Pass schema to scan one schema at a time, or raise MYSQL_SCHEMA_SCAN_LIMIT (the server "
        "setting, 1000 to 1000000) if the instance can afford the larger scan.",
    )


def fk_mismatch_findings(section: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """health_check finding from the fk_type_mismatch section. Pure."""
    reason = _unavailable_reason(section)
    if reason:
        skipped.append(_skipped("schema_columns", reason))
        return []
    out: list[Finding] = []
    note = section.get("scan_note")
    if note:
        out.append(scan_truncated_finding(note))
    items = section.get("items") or []
    if not items:
        return out
    shown = ", ".join(
        f"{i['child']} -> {i['parent']} ({'/'.join(i['differences'])})" for i in items[:5]
    )
    return out + [
        make_finding(
            "fk_type_mismatch",
            "warning",
            "schema",
            f"{section.get('count', len(items))} foreign key column(s) differ from the column they "
            "reference",
            f"{shown}.",
            "Mismatched types or collations force implicit conversions, make join indexes "
            "unusable and make FK changes fail. Align the child column with its parent through "
            "a planned ALTER TABLE by the operator; schema_review lists every pair.",
        )
    ]


# ---------------------------------------------------------------------------
# Per-table statistics freshness (table_detail)

STATS_DRIFT_PCT = 25.0  # persisted n_rows vs TABLE_ROWS differing by at least this ...
STATS_DRIFT_MIN_ROWS = 1000  # ... and by at least this many rows
STATS_HOT_OPERATIONS = 10000  # table_io_waits_summary_by_table COUNT_STAR since restart
_STATS_OPTION_RE = re.compile(r"\bstats_(persistent|auto_recalc|sample_pages)=(\S+)", re.I)


def parse_stats_options(create_options: Any) -> dict[str, str]:
    """Per-table STATS_PERSISTENT / STATS_AUTO_RECALC / STATS_SAMPLE_PAGES from CREATE_OPTIONS.

    Absent options are left out (the table follows the server variables). Pure."""
    return {
        f"stats_{m.group(1).lower()}": m.group(2)
        for m in _STATS_OPTION_RE.finditer(str(create_options or ""))
    }


def index_stats_drift(
    index_stats: Iterable[dict[str, Any]],
    cardinalities: dict[str, int],
    now: Any,
) -> dict[str, Any] | None:
    """The index whose persisted n_diff_pfx01 differs most from information_schema CARDINALITY,
    with the age of its mysql.innodb_index_stats row. ``index_stats`` rows: index_name,
    stat_value, last_update (optional). Pure; None when nothing can be compared."""
    worst: dict[str, Any] | None = None
    for r in index_stats:
        name = str(r.get("index_name"))
        persisted = _to_float(r.get("stat_value"))
        current = cardinalities.get(name)
        if persisted is None or current is None:
            continue
        diff = 100.0 * abs(current - persisted) / max(persisted, current, 1)
        if worst is None or diff > worst["drift_pct"]:
            last = r.get("last_update")
            age = None
            if hasattr(last, "year") and hasattr(now, "year"):
                age = round((now - last).total_seconds() / 86400, 1)
            worst = {
                "index": name,
                "persisted_distinct": int(persisted),
                "cardinality": int(current),
                "drift_pct": round(diff, 1),
                "last_update": str(last) if last is not None else None,
                "age_days": age,
            }
    return worst


def table_stats_drift_findings(
    freshness: dict[str, Any], io: dict[str, Any] | None
) -> list[Finding]:
    """'table_stats_drift' when n_rows is far from TABLE_ROWS on a hot table. Text only."""
    if not freshness.get("available"):
        return []
    drift = freshness.get("rows_drift_pct")
    diff_rows = freshness.get("rows_diff")
    if drift is None or diff_rows is None:
        return []
    if drift < STATS_DRIFT_PCT or diff_rows < STATS_DRIFT_MIN_ROWS:
        return []
    ops = _to_float((io or {}).get("operations")) or 0.0
    if ops < STATS_HOT_OPERATIONS:
        return []
    age = freshness.get("age_days")
    return [
        make_finding(
            "table_stats_drift",
            "warning",
            "schema",
            f"Statistics of {freshness.get('table')} are {drift:g}% away from its row estimate",
            f"Persisted n_rows is {freshness.get('stats_n_rows')} against TABLE_ROWS "
            f"{freshness.get('table_rows')}"
            + (f", last updated {age:g} days ago" if age is not None else "")
            + f", while the table saw {int(ops)} row operations since restart. "
            f"innodb_stats_auto_recalc is {freshness.get('auto_recalc_effective')}.",
            "ANALYZE TABLE refreshes the statistics; it is a metadata-only write (it takes a "
            "brief metadata lock and samples index pages) and is left to the operator to run in "
            "a quiet moment. If statistics keep drifting, review innodb_stats_auto_recalc, "
            "STATS_AUTO_RECALC and STATS_SAMPLE_PAGES for the table.",
        )
    ]
