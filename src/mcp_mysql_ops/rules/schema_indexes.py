"""Advisor rules: schema auto-increment and indexes. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from ..compat import ServerInfo
from ._core import _to_float
from .schema_partitions import _section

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
    rows: Iterable[dict[str, Any]], threshold_pct: float | None = None
) -> list[dict[str, Any]]:
    """rows: TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, COLUMN_TYPE, AUTO_INCREMENT.

    threshold_pct defaults to AUTO_INCREMENT_THRESHOLD_PCT, read at call time so a
    MYSQL_FINDINGS_FILE override applies.
    """
    if threshold_pct is None:
        threshold_pct = AUTO_INCREMENT_THRESHOLD_PCT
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
                "desc": [],
                "nullable": [],
                # MySQL INVISIBLE or MariaDB IGNORED: the optimizer cannot use it
                "hidden": str(r.get("IS_HIDDEN") or "").upper() == "YES",
            },
        )
        sub = r.get("SUB_PART")
        col = r.get("COLUMN_NAME") or f"(expression {r['INDEX_NAME']}#{r.get('SEQ_IN_INDEX')})"
        idx["cols"].append((col, int(sub) if sub not in (None, "") else None))
        idx["desc"].append(str(r.get("COLLATION") or "").upper() == "D")
        idx["nullable"].append(str(r.get("NULLABLE") or "").upper() == "YES")
    return tables


def _col_label(col: tuple[str, int | None], desc: bool = False) -> str:
    label = col[0] if col[1] is None else f"{col[0]}({col[1]})"
    return f"{label} DESC" if desc else label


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


def _bq(name: Any) -> str:
    """Backtick-quote an identifier (doubling embedded backticks). Advice text only."""
    return "`" + str(name).replace("`", "``") + "`"


def index_removal_advice(info: ServerInfo | None) -> tuple[str | None, str | None]:
    """(verb, note) for removing an index safely, by server version. Pure.

    verb is ``INVISIBLE`` (MySQL 8.0+), ``IGNORED`` (MariaDB 10.6+) or None (drop-only: MySQL 5.7,
    MariaDB before 10.6, unknown). note explains the drop-only case.
    """
    if info is None:
        return None, None
    if info.is_mariadb:
        if info.at_least(10, 6, 0):
            return "IGNORED", None
        return None, (
            f"MariaDB {info.version_str} has no IGNORED indexes (added in 10.6): removal is "
            "drop-only, so keep the index definition from SHOW CREATE TABLE to recreate it."
        )
    if info.at_least(8, 0, 0):
        return "INVISIBLE", None
    return None, (
        f"MySQL {info.version_str} has no invisible indexes (added in 8.0): removal is "
        "drop-only, so keep the index definition from SHOW CREATE TABLE to recreate it."
    )


def fk_backing_indexes(
    index_rows: Iterable[dict[str, Any]], fk_rows: Iterable[dict[str, Any]]
) -> set[tuple[str, str, str]]:
    """(schema, table, index) of every index that is the only one serving a foreign key. Pure.

    index_rows are information_schema.STATISTICS rows; fk_rows are KEY_COLUMN_USAGE rows of the
    referencing side (TABLE_SCHEMA, TABLE_NAME, CONSTRAINT_NAME, ORDINAL_POSITION, COLUMN_NAME).
    An index serves a foreign key when the key columns are its leading columns, in order, with no
    prefix length. The engine refuses to drop the sole such index (error 1553), so it must not be
    advised for removal; when a second index also serves the key, either one may go.
    """
    groups = _index_groups(index_rows)
    keys: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for r in sorted(fk_rows, key=lambda r: int(r.get("ORDINAL_POSITION") or 0)):
        if not all(
            r.get(k) for k in ("TABLE_SCHEMA", "TABLE_NAME", "CONSTRAINT_NAME", "COLUMN_NAME")
        ):
            continue
        keys[(r["TABLE_SCHEMA"], r["TABLE_NAME"], r["CONSTRAINT_NAME"])].append(r["COLUMN_NAME"])
    backed: set[tuple[str, str, str]] = set()
    for (schema, table, _constraint), cols in keys.items():
        serving = [
            name
            for name, idx in groups.get((schema, table), {}).items()
            if idx["type"] in ("BTREE", "HASH")
            and [c for c, _ in idx["cols"][: len(cols)]] == cols
            and all(sub is None for _, sub in idx["cols"][: len(cols)])
        ]
        if len(serving) == 1:
            backed.add((schema, table, serving[0]))
    return backed


def safer_step(info: ServerInfo | None, schema: Any, table: Any, index: Any) -> str | None:
    """Advice text for hiding an index before dropping it (never executed). Pure."""
    verb, _ = index_removal_advice(info)
    if verb is None:
        return None
    return (
        f"ALTER TABLE {_bq(schema)}.{_bq(table)} ALTER INDEX {_bq(index)} {verb}; "
        "watch for a week; then DROP"
    )


def with_safer_step(info: ServerInfo | None, item: dict[str, Any]) -> dict[str, Any]:
    """Add ``safer_step`` to an index finding that carries table_schema/table_name/index_name."""
    step = safer_step(
        info, item.get("table_schema"), item.get("table_name"), item.get("index_name")
    )
    if step:
        item["safer_step"] = step
    return item


def find_redundant_indexes(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Duplicate and left-prefix-redundant secondary indexes.

    rows come from information_schema.STATISTICS (TABLE_SCHEMA, TABLE_NAME, INDEX_NAME,
    NON_UNIQUE, SEQ_IN_INDEX, COLUMN_NAME, SUB_PART, INDEX_TYPE, COLLATION, IS_HIDDEN). PRIMARY,
    FULLTEXT and SPATIAL indexes are ignored. Key direction must match, and an invisible or
    ignored index never stands in for another one. A UNIQUE index enforces a constraint, so it is
    only reported when another index has exactly the same columns (and then only one of the pair).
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
                    "columns": [
                        _col_label(c, d)
                        for c, d in zip(indexes[name]["cols"], indexes[name]["desc"], strict=True)
                    ],
                    "unique": indexes[name]["unique"],
                    "redundant_with": other,
                    "redundant_with_columns": [
                        _col_label(c, d)
                        for c, d in zip(indexes[other]["cols"], indexes[other]["desc"], strict=True)
                    ],
                    "reason": reason,
                }
            )

        # exact duplicates: keep a visible one, unique first (else by name), report the others
        by_shape: dict[tuple[Any, ...], list[str]] = defaultdict(list)
        for n in names:
            idx = indexes[n]
            by_shape[(idx["type"], tuple(idx["cols"]), tuple(idx["desc"]))].append(n)
        for group in by_shape.values():
            if len(group) < 2:
                continue
            visible = [n for n in group if not indexes[n]["hidden"]]
            if not visible:
                continue
            keep = next((n for n in visible if indexes[n]["unique"]), visible[0])
            for n in group:
                # a hidden UNIQUE index still enforces what a plain one does not
                if n != keep and (indexes[keep]["unique"] or not indexes[n]["unique"]):
                    emit(n, keep, "duplicate")

        # left prefixes of a longer index with the same type; UNIQUE indexes are left alone
        for a in names:
            if a in reported or indexes[a]["unique"]:
                continue
            for b in names:
                if a == b or b in reported or indexes[b]["hidden"]:
                    continue
                if indexes[a]["type"] != indexes[b]["type"]:
                    continue
                ca, cb = indexes[a]["cols"], indexes[b]["cols"]
                same_order = indexes[a]["desc"] == indexes[b]["desc"][: len(ca)]
                if len(ca) <= len(cb) and same_order and _is_left_prefix(ca, cb):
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


def _redundant_section(
    items: list[dict[str, Any]], limit: int, info: ServerInfo | None
) -> dict[str, Any]:
    out = _section([with_safer_step(info, dict(i)) for i in items], limit)
    note = index_removal_advice(info)[1]
    if note and items:
        out["safer_step_note"] = note
    return out
