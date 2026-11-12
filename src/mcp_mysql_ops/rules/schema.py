"""Advisor rules: schema. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from datetime import date, datetime, timedelta
from typing import Any

from ..compat import ServerInfo
from ._core import GIB, MIB, Finding, _skipped, _to_float, _unavailable_reason, make_finding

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


def _redundant_section(
    items: list[dict[str, Any]], limit: int, info: ServerInfo | None
) -> dict[str, Any]:
    out = _section([with_safer_step(info, dict(i)) for i in items], limit)
    note = index_removal_advice(info)[1]
    if note and items:
        out["safer_step_note"] = note
    return out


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


# ---------------------------------------------------------------------------
# Online schema change leftovers (gh-ost, pt-online-schema-change)

_OSC_SUFFIX_TOOL = {
    "gho": "gh-ost",
    "ghc": "gh-ost",
    "del": "gh-ost",
    "new": "pt-online-schema-change",
    "old": "pt-online-schema-change",
}
_OSC_SHADOW_RE = re.compile(r"^_(?P<table>.+)_(?P<suffix>gho|ghc|del|new|old)$")
_OSC_TRIGGER_RE = re.compile(r"^pt_osc_.+_(ins|upd|del)$")
OSC_CHECK_HINT = (
    "Before dropping anything, verify no migration is running: ddl_progress and the processlist "
    "(look for gh-ost, pt-online-schema-change, ALTER TABLE) and ask whoever started it. "
    "DROP TABLE and DROP TRIGGER need an exclusive metadata lock: a long transaction on the "
    "table makes the DROP wait and every later query on that table queue behind it, so run it "
    "in a quiet window with a short lock_wait_timeout. Text advice only; this server never "
    "runs it."
)


def review_osc_leftovers(
    tables: Iterable[dict[str, Any]], triggers: Iterable[dict[str, Any]], limit: int = 200
) -> dict[str, Any]:
    """Shadow tables and triggers left by gh-ost and pt-online-schema-change. Pure.

    ``tables`` rows: TABLE_SCHEMA, TABLE_NAME (+ TABLE_ROWS, DATA_LENGTH, CREATE_TIME);
    ``triggers`` rows: TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_SCHEMA, EVENT_OBJECT_TABLE.
    Names are matched again here, so a too-loose SQL filter cannot produce a finding.
    """
    shadows: list[dict[str, Any]] = []
    for r in tables:
        m = _OSC_SHADOW_RE.match(str(r.get("TABLE_NAME")))
        if not m:
            continue
        shadows.append(
            {
                "table_schema": r.get("TABLE_SCHEMA"),
                "table_name": r.get("TABLE_NAME"),
                "original_table": m.group("table"),
                "likely_tool": _OSC_SUFFIX_TOOL[m.group("suffix")],
                "table_rows": r.get("TABLE_ROWS"),
                "data_length": r.get("DATA_LENGTH"),
                "create_time": str(r["CREATE_TIME"]) if r.get("CREATE_TIME") else None,
            }
        )
    trig: list[dict[str, Any]] = [
        {
            "trigger_schema": r.get("TRIGGER_SCHEMA"),
            "trigger_name": r.get("TRIGGER_NAME"),
            "on_table": f"{r.get('EVENT_OBJECT_SCHEMA')}.{r.get('EVENT_OBJECT_TABLE')}",
        }
        for r in triggers
        if _OSC_TRIGGER_RE.match(str(r.get("TRIGGER_NAME")))
    ]
    findings: list[Finding] = []
    if shadows:
        names = ", ".join(f"{r['table_schema']}.{r['table_name']}" for r in shadows[:8])
        more = f" and {len(shadows) - 8} more" if len(shadows) > 8 else ""
        findings.append(
            make_finding(
                "osc_orphan_shadow_table",
                "warning",
                "schema",
                f"{len(shadows)} leftover online-schema-change table(s)",
                f"Tables named like gh-ost or pt-online-schema-change shadow tables: {names}{more}."
                " They hold a copy of a table and its disk space; a name like this can also "
                "belong to a migration that is still running.",
                OSC_CHECK_HINT,
            )
        )
    if trig:
        on = sorted({t["on_table"] for t in trig})
        findings.append(
            make_finding(
                "osc_orphan_triggers",
                "critical",
                "schema",
                f"{len(trig)} leftover pt-online-schema-change trigger(s) on live table(s)",
                f"Triggers named pt_osc_* exist on {', '.join(on[:8])}. Every write to the table "
                "also writes to the copy table; if that copy was dropped, writes fail.",
                OSC_CHECK_HINT,
            )
        )
    return {
        "available": True,
        "shadow_tables": {
            "count": len(shadows),
            "truncated": len(shadows) > limit,
            "items": shadows[:limit],
        },
        "triggers": {"count": len(trig), "truncated": len(trig) > limit, "items": trig[:limit]},
        "findings": findings,
    }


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
    out = []
    for r in tables:
        if str(r.get("ENGINE") or "").lower() != "innodb":
            continue
        name = f"{r['TABLE_SCHEMA']}/{r['TABLE_NAME']}"
        if file_per_table is not None and name not in file_per_table:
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
    by_name = {(r["database_name"], r["table_name"]): r for r in stats}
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
# schema_review: stored-object definer audit (views, routines, triggers, events)

SYSTEM_DEFINER_USERS = frozenset({"mysql.sys", "mysql.session", "mysql.infoschema", "mariadb.sys"})
_EVENTS_OFF = ("OFF", "0", "DISABLED", "FALSE")


def split_definer(definer: Any) -> tuple[str, str | None]:
    """``app@10.0.%`` -> ``("app", "10.0.%")``; a role definer (MariaDB) has no host. Pure."""
    text = str(definer or "").replace("`", "").replace("'", "").strip()
    if "@" not in text:
        return text, None
    user, _, host = text.rpartition("@")
    return user, host


def _host_regex(pattern: str) -> re.Pattern[str]:
    out = []
    for ch in pattern:
        out.append(".*" if ch == "%" else "." if ch == "_" else re.escape(ch))
    return re.compile("".join(out) + r"\Z", re.I | re.S)


def find_account(
    definer: Any, accounts: Iterable[dict[str, Any]]
) -> tuple[dict[str, Any] | None, str]:
    """Account row a definer maps to and how: ``exact``, ``wildcard`` (host with % or _) or
    ``role`` (MariaDB role, no host); ``(None, "missing")`` when nothing matches. Pure."""
    user, host = split_definer(definer)
    same_user = [a for a in accounts if str(a.get("user") or "") == user]
    if host is None:
        return (same_user[0], "role") if same_user else (None, "missing")
    for a in same_user:
        if str(a.get("host") or "").lower() == host.lower():
            return a, "exact"
    for a in same_user:
        acct_host = str(a.get("host") or "") or "%"
        if ("%" in acct_host or "_" in acct_host) and _host_regex(acct_host).match(host):
            return a, "wildcard"
    return None, "missing"


def _is_super(account: dict[str, Any] | None) -> bool:
    return account is not None and str(account.get("super") or "").upper() in ("Y", "1")


def review_stored_objects(
    objects: Sequence[dict[str, Any]],
    accounts: Sequence[dict[str, Any]] | None,
    event_scheduler: Any = None,
    limit: int = 200,
) -> dict[str, Any]:
    """Definer audit over views, routines, triggers and events. Pure.

    objects: object_type (view/routine/trigger/event), object_schema, object_name, definer,
    security_type (DEFINER/INVOKER or None), status (events: ENABLED/DISABLED/SLAVESIDE_DISABLED)
    accounts: user, host, super ('Y'/'N'), is_role; ``None`` when mysql.user is not readable
    (the definer rules are then not evaluated).
    """
    orphans: list[dict[str, Any]] = []
    escalation: list[dict[str, Any]] = []
    checked = 0
    for o in objects:
        user, _host = split_definer(o.get("definer"))
        if not user or user.lower() in SYSTEM_DEFINER_USERS:
            continue
        checked += 1
        if accounts is None:
            continue
        account, how = find_account(o.get("definer"), accounts)
        base = {
            "object_type": o.get("object_type"),
            "schema": o.get("object_schema"),
            "name": o.get("object_name"),
            "definer": o.get("definer"),
        }
        if account is None:
            enabled_event = str(o.get("status") or "").upper() == "ENABLED"
            critical = o.get("object_type") == "trigger" or (
                o.get("object_type") == "event" and enabled_event
            )
            orphans.append({**base, "severity": "critical" if critical else "warning"})
        elif str(o.get("security_type") or "").upper() == "DEFINER" and _is_super(account):
            sev = "warning" if o.get("object_type") == "routine" else "info"
            escalation.append({**base, "severity": sev, "account_match": how})
    enabled = [
        o
        for o in objects
        if o.get("object_type") == "event" and str(o.get("status") or "").upper() == "ENABLED"
    ]
    scheduler_off = (
        bool(enabled)
        and event_scheduler is not None
        and str(event_scheduler).strip().upper() in _EVENTS_OFF
    )
    return {
        "available": True,
        "objects_checked": checked,
        "definers_verified": accounts is not None,
        "orphan_definers": _section(orphans, limit),
        "superuser_security_definer": _section(escalation, limit),
        "enabled_events": len(enabled),
        "event_scheduler": event_scheduler,
        "events_enabled_scheduler_off": scheduler_off,
        "note": (
            "Hosts are matched exactly and against account wildcards (%, _). information_schema "
            "lists only objects the account may see; system accounts (mysql.sys, mysql.session, "
            "mysql.infoschema, mariadb.sys) are skipped."
        ),
    }


def _object_names(items: list[dict[str, Any]], n: int = 5) -> str:
    shown = ", ".join(
        f"{i['object_type']} {i['schema']}.{i['name']} ({i['definer']})" for i in items[:n]
    )
    return shown + (f" and {len(items) - n} more" if len(items) > n else "")


def stored_object_findings(section: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """health_check findings from the stored_objects section. Pure."""
    reason = _unavailable_reason(section)
    if reason:
        skipped.append(_skipped("schema_objects", reason))
        return []
    out: list[Finding] = []
    orphans = (section.get("orphan_definers") or {}).get("items") or []
    if orphans:
        critical = [i for i in orphans if i["severity"] == "critical"]
        out.append(
            make_finding(
                "definer_missing",
                "critical" if critical else "warning",
                "schema",
                f"{len(orphans)} stored object(s) have a definer account that does not exist",
                f"{_object_names(critical or orphans)}. Triggers and enabled events fail their "
                "writes and runs (error 1449); views and routines fail when called, and mysqldump "
                "and upgrades break on them.",
                "Recreate the missing account, or recreate the object with an existing definer "
                "(ALTER DEFINER on views, events and routines; DROP and CREATE for triggers), as a "
                "planned change by the operator.",
            )
        )
    esc = (section.get("superuser_security_definer") or {}).get("items") or []
    if esc:
        warn = any(i["severity"] == "warning" for i in esc)
        out.append(
            make_finding(
                "definer_superuser_sql_security_definer",
                "warning" if warn else "info",
                "schema",
                f"{len(esc)} SQL SECURITY DEFINER object(s) run with a SUPER account's privileges",
                f"{_object_names(esc)}. Any user who may call or select them acts with the "
                "definer's privileges: a privilege-escalation surface.",
                "Use SQL SECURITY INVOKER, or a dedicated definer account holding only the "
                "privileges the object needs.",
            )
        )
    if section.get("events_enabled_scheduler_off"):
        out.append(
            make_finding(
                "events_enabled_scheduler_off",
                "warning",
                "schema",
                f"{section.get('enabled_events')} ENABLED event(s) but event_scheduler is "
                f"{section.get('event_scheduler')}",
                "The events never run while the scheduler is off, so the jobs they implement "
                "(purges, summaries) silently stop.",
                "SET GLOBAL event_scheduler = ON and persist event_scheduler=ON in the server "
                "config, or disable the events deliberately.",
            )
        )
    return out


# ---------------------------------------------------------------------------
# schema_diff: table, column and index definitions compared between two targets

SCHEMA_DIFF_MAX_ITEMS = 200  # entries per list in the output; the rest is counted
REDACTED_DEFAULT = "<redacted>"


def _norm_default(value: Any) -> Any:
    """MariaDB reports a missing default as the string 'NULL'; MySQL as SQL NULL."""
    if value is None or str(value).upper() == "NULL":
        return None
    return str(value)


def _show_default(value: Any, redact: bool) -> Any:
    return REDACTED_DEFAULT if redact and value is not None else value


def _capped(items: list[Any]) -> tuple[list[Any], int]:
    return items[:SCHEMA_DIFF_MAX_ITEMS], max(0, len(items) - SCHEMA_DIFF_MAX_ITEMS)


def diff_schema_snapshots(
    a: dict[str, Any], b: dict[str, Any], redact_defaults: bool = True
) -> dict[str, Any]:
    """Compare two schema snapshots (pure).

    A snapshot has ``tables`` (list of ``{"table": "schema.name"}``), ``columns`` (``table``,
    ``column``, ``type``, ``nullable``, ``default``, ``charset``, ``collation``) and ``indexes``
    (``table``, ``index``, ``unique``, ``columns`` as a list of ``col`` or ``col(sub_part)``,
    ``type``). Only tables present on both sides are compared column by column. Literal column
    defaults are shown as ``<redacted>`` when ``redact_defaults`` is set; they are still compared.
    """
    ta = {t["table"] for t in a.get("tables", [])}
    tb = {t["table"] for t in b.get("tables", [])}
    common = ta & tb

    def by(rows: list[dict[str, Any]], key: str) -> dict[tuple[str, str], dict[str, Any]]:
        return {(r["table"], r[key]): r for r in rows if r["table"] in common}

    ca, cb = by(a.get("columns", []), "column"), by(b.get("columns", []), "column")
    columns: list[dict[str, Any]] = []
    for key in sorted(set(ca) | set(cb)):
        table, name = key
        left, right = ca.get(key), cb.get(key)
        if left is None or right is None:
            columns.append(
                {
                    "table": table,
                    "column": name,
                    "kind": "only_in_b" if left is None else "only_in_a",
                    "type": (right or left or {})["type"],
                }
            )
            continue
        diffs: dict[str, list[Any]] = {}
        if str(left["type"]).lower() != str(right["type"]).lower():
            diffs["type"] = [left["type"], right["type"]]
        if str(left["nullable"]).upper() != str(right["nullable"]).upper():
            diffs["nullable"] = [left["nullable"], right["nullable"]]
        da, db = _norm_default(left.get("default")), _norm_default(right.get("default"))
        if da != db:
            diffs["default"] = [
                _show_default(da, redact_defaults),
                _show_default(db, redact_defaults),
            ]
        if (left.get("collation") or None) != (right.get("collation") or None):
            diffs["collation"] = [left.get("collation"), right.get("collation")]
        if diffs:
            columns.append(
                {"table": table, "column": name, "kind": "different", "differences": diffs}
            )

    ia, ib = by(a.get("indexes", []), "index"), by(b.get("indexes", []), "index")
    indexes: list[dict[str, Any]] = []
    for key in sorted(set(ia) | set(ib)):
        table, name = key
        left, right = ia.get(key), ib.get(key)
        if left is None or right is None:
            only = (right if left is None else left) or {}
            indexes.append(
                {
                    "table": table,
                    "index": name,
                    "kind": "only_in_b" if left is None else "only_in_a",
                    "columns": only["columns"],
                    "unique": only["unique"],
                }
            )
        elif (left["columns"], bool(left["unique"]), left.get("type")) != (
            right["columns"],
            bool(right["unique"]),
            right.get("type"),
        ):
            indexes.append(
                {
                    "table": table,
                    "index": name,
                    "kind": "different",
                    "a": {"columns": left["columns"], "unique": left["unique"]},
                    "b": {"columns": right["columns"], "unique": right["unique"]},
                }
            )

    only_a, only_b = sorted(ta - tb), sorted(tb - ta)
    out: dict[str, Any] = {
        "identical": not (only_a or only_b or columns or indexes),
        "tables_compared": len(common),
        "counts": {
            "tables_only_in_a": len(only_a),
            "tables_only_in_b": len(only_b),
            "column_differences": len(columns),
            "index_differences": len(indexes),
        },
    }
    for name, items in (
        ("tables_only_in_a", only_a),
        ("tables_only_in_b", only_b),
        ("column_differences", columns),
        ("index_differences", indexes),
    ):
        shown, hidden = _capped(items)
        out[name] = shown
        if hidden:
            out[f"{name}_not_shown"] = hidden
    return out


# ---------------------------------------------------------------------------
# Capacity (table_sizes capacity=true, health_check section "capacity")

CAPACITY_DOMINANCE_PCT = 60.0
CAPACITY_MIN_TOTAL_BYTES = 100 * MIB  # below this a dominant table is not a capacity problem
CAPACITY_RECLAIM_MIN_BYTES = GIB
CAPACITY_RECLAIM_MIN_PCT = 20.0


def capacity_findings(section: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from the capacity block of table_sizes. Pure; hints fit every flavor."""
    reason = _unavailable_reason(section)
    if reason:
        skipped.append(_skipped("capacity", reason))
        return []
    out: list[Finding] = []
    total = _to_float(section.get("total_data_bytes")) or 0.0
    tables = section.get("tables") or []
    if tables and total >= CAPACITY_MIN_TOTAL_BYTES:
        top = max(tables, key=lambda t: _to_float(t.get("data_bytes")) or 0.0)
        share = (_to_float(top.get("data_bytes")) or 0.0) / total * 100 if total else 0.0
        if share > CAPACITY_DOMINANCE_PCT:
            name = f"{top['table_schema']}.{top['table_name']}"
            out.append(
                make_finding(
                    "capacity_top_table_dominates",
                    "info",
                    "schema",
                    "One table holds most of the data",
                    f"{name} holds {share:.0f}% of all user data "
                    f"({_gib(top.get('data_bytes'))} of {_gib(total)}), so its growth sets the "
                    "disk and backup budget of the whole instance.",
                    f"Decide a retention policy for {name} (archive or purge old rows in small "
                    "batches), or partition it by date so old data can be dropped cheaply.",
                )
            )
    free = _to_float(section.get("reclaimable_bytes")) or 0.0
    listed = sum(
        (_to_float(t.get("total_bytes")) or 0.0) + (_to_float(t.get("free_bytes")) or 0.0)
        for t in tables
    )
    if (
        free >= CAPACITY_RECLAIM_MIN_BYTES
        and listed
        and free / listed * 100 >= CAPACITY_RECLAIM_MIN_PCT
    ):
        worst = sorted(tables, key=lambda t: -(_to_float(t.get("free_bytes")) or 0.0))[:3]
        names = ", ".join(f"{t['table_schema']}.{t['table_name']}" for t in worst)
        out.append(
            make_finding(
                "capacity_free_space_reclaimable",
                "info",
                "schema",
                "Large tables hold reclaimable free space",
                f"{_gib(free)} of free space ({free / listed * 100:.0f}% of the listed tables) "
                f"sits inside table files, mostly {names}.",
                "In a quiet window run OPTIMIZE TABLE on the largest of them (InnoDB rebuilds the "
                "table, so it needs about the table size in free disk and returns space to the "
                "filesystem only with file-per-table); check fragmentation first with "
                "schema_review.",
            )
        )
    return out


def _gib(value: Any) -> str:
    return f"{(_to_float(value) or 0.0) / GIB:.1f} GiB"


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
