"""Advisor rules: schema OSC leftovers, stored objects, diff, capacity. Pure functions; no I/O."""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence
from typing import Any

from ._core import GIB, MIB, Finding, _skipped, _to_float, _unavailable_reason, make_finding
from .schema_partitions import _section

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


_INT_WIDTH_RE = re.compile(r"^(tinyint|smallint|mediumint|int|bigint|year)\(\d+\)")
_MARIADB_ESCAPE_RE = re.compile(r"''|\\(.)", re.S)
_MARIADB_ESCAPES = {"0": "\0", "n": "\n", "r": "\r", "Z": "\x1a"}
_NOW_RE = re.compile(r"^(?:current_timestamp|now|localtimestamp|localtime)(?:\((\d*)\))?$", re.I)


def _shows_int_width(snapshot: dict[str, Any]) -> bool | None:
    """Whether COLUMN_TYPE carries integer display widths (gone in MySQL 8.0.19); None unknown."""
    flavor = snapshot.get("flavor")
    if flavor is None:
        return None
    return flavor == "mariadb" or tuple(snapshot.get("version") or ()) < (8, 0, 19)


def _norm_type(value: Any, strip_width: bool) -> str:
    text = str(value).lower()
    # MySQL 8.0.19+ still prints the width of tinyint(1) and of ZEROFILL columns
    if not strip_width or text == "tinyint(1)" or "zerofill" in text:
        return text
    return _INT_WIDTH_RE.sub(r"\1", text)


def _column_default(column: dict[str, Any], flavor: Any, cross_flavor: bool) -> Any:
    """The default in one spelling. MariaDB quotes string literals and writes bare NULL for no
    default; MySQL does neither, so there the string 'NULL' is a real default."""
    value = column.get("default")
    if flavor is None:
        return _norm_default(value)
    if value is None:
        return None
    text = str(value)
    if flavor == "mariadb":
        if text.upper() == "NULL":
            return None
        if len(text) >= 2 and text[0] == text[-1] == "'":
            return _MARIADB_ESCAPE_RE.sub(
                lambda m: "'" if m[1] is None else _MARIADB_ESCAPES.get(m[1], m[1]), text[1:-1]
            )
    now = _NOW_RE.match(text)
    if cross_flavor and now and str(column.get("type")).lower().startswith(("datetime", "time")):
        return (
            f"CURRENT_TIMESTAMP({now[1]})" if now[1] not in (None, "", "0") else "CURRENT_TIMESTAMP"
        )
    return text


def _norm_collation(value: Any) -> str | None:
    """utf8_* and utf8mb3_* are two names of the same collation."""
    return re.sub(r"^utf8_", "utf8mb3_", str(value)) if value else None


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
    ``type``, ``hidden``; a descending column ends in `` DESC``). ``flavor`` and ``version`` of
    each side, when present, keep spelling differences between servers (integer display widths,
    MariaDB quoted defaults) from counting. Only tables present on both sides are compared column
    by column. Literal column
    defaults are shown as ``<redacted>`` when ``redact_defaults`` is set; they are still compared.
    """
    ta = {t["table"] for t in a.get("tables", [])}
    tb = {t["table"] for t in b.get("tables", [])}
    common = ta & tb

    def by(rows: list[dict[str, Any]], key: str) -> dict[tuple[str, str], dict[str, Any]]:
        return {(r["table"], r[key]): r for r in rows if r["table"] in common}

    fa, fb = a.get("flavor"), b.get("flavor")
    cross_flavor = None not in (fa, fb) and fa != fb
    wa, wb = _shows_int_width(a), _shows_int_width(b)
    strip_width = None not in (wa, wb) and (wa != wb or cross_flavor)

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
        if _norm_type(left["type"], strip_width) != _norm_type(right["type"], strip_width):
            diffs["type"] = [left["type"], right["type"]]
        if str(left["nullable"]).upper() != str(right["nullable"]).upper():
            diffs["nullable"] = [left["nullable"], right["nullable"]]
        da = _column_default(left, fa, cross_flavor)
        db = _column_default(right, fb, cross_flavor)
        if da != db:
            diffs["default"] = [
                _show_default(da, redact_defaults),
                _show_default(db, redact_defaults),
            ]
        if _norm_collation(left.get("collation")) != _norm_collation(right.get("collation")):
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
        elif (
            left["columns"],
            bool(left["unique"]),
            left.get("type"),
            bool(left.get("hidden")),
        ) != (
            right["columns"],
            bool(right["unique"]),
            right.get("type"),
            bool(right.get("hidden")),
        ):
            indexes.append(
                {
                    "table": table,
                    "index": name,
                    "kind": "different",
                    "a": {
                        "columns": left["columns"],
                        "unique": left["unique"],
                        "visible": not left.get("hidden"),
                    },
                    "b": {
                        "columns": right["columns"],
                        "unique": right["unique"],
                        "visible": not right.get("hidden"),
                    },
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
