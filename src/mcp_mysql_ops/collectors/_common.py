"""Helpers shared by tools.py and the collectors modules."""

from __future__ import annotations

import re
from typing import Any

import pymysql

from ..db import _QUOTE_READINGS, Session, _mask_literals

SYSTEM_SCHEMAS = ("mysql", "information_schema", "performance_schema", "sys")
_SYS_PLACEHOLDERS = ",".join(["%s"] * len(SYSTEM_SCHEMAS))
_PS_TO_MS = 1e9  # performance_schema timers are picoseconds


def fmt_bytes(n: Any) -> str | None:
    if n is None:
        return None
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return None  # pragma: no cover


def _num(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason}


_ACCESS_DENIED = {1044, 1142, 1227}


def _record(result: dict[str, Any], errors: dict[str, str], key: str, exc: Exception) -> None:
    """Missing privilege means 'not visible to this account', not a failure."""
    msg = str(exc.args[-1]) if exc.args else str(exc)
    if exc.args and exc.args[0] in _ACCESS_DENIED:
        result[key] = _unavailable(msg)
    else:
        errors[key] = msg


QUERY_TEXT_MAX = 2000


def clamp(value: int, low: int, high: int) -> int:
    return max(low, min(high, int(value)))


def _perf_schema_on(s: Session) -> bool:
    return str(s.scalar("SELECT @@performance_schema")) in ("1", "ON")


def _processlist_table(s: Session) -> str:
    """performance_schema.processlist on MySQL 8.0.22+ when performance_schema is ON."""
    source = s.info.processlist_source
    if source.startswith("performance_schema") and not _perf_schema_on(s):
        return "information_schema.PROCESSLIST"
    return source


def _deadlock_count(s: Session, status: dict[str, Any]) -> int | None:
    """MariaDB exposes Innodb_deadlocks; MySQL only has the INNODB_METRICS counter."""
    if "Innodb_deadlocks" in status:
        return None
    info = getattr(s, "info", None)
    if info is not None and not info.is_mariadb and not info.at_least(8, 0):
        return None  # 5.7 reports lock_deadlocks as enabled but never increments it
    try:
        value = s.scalar(
            "SELECT `COUNT` FROM information_schema.INNODB_METRICS "
            "WHERE NAME = 'lock_deadlocks' AND STATUS = 'enabled'"
        )
    except pymysql.err.MySQLError:
        return None
    return int(_num(value)) if value is not None else None


def _quote_end(sql: str, i: int) -> int:
    """Index of the quote closing the literal opened at ``sql[i]``, or -1 when unterminated.

    Reads backslash as an escape (the server default). This copy is not the safety guard:
    is_explainable also runs db.check_read_only, which reads the quotes in every sql_mode, and
    redact_sql first checks that every quote reading splits the text the same way.
    """
    ch, n = sql[i], len(sql)
    j = i + 1
    while j < n:
        if sql[j] == "\\" and ch != "`":
            j += 2
            continue
        if sql[j] == ch:
            if j + 1 < n and sql[j + 1] == ch:
                j += 2
                continue
            return j
        j += 1
    return -1


def _mask_sql(sql: str) -> tuple[str | None, str | None]:
    """Replace comments by a space and literal contents by empty quotes.

    Returns (masked, error). The masked text is only used for keyword checks.
    """
    out: list[str] = []
    i, n = 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch in "'\"`":
            j = _quote_end(sql, i)
            if j < 0:
                return None, "unterminated string literal (sample is probably truncated)"
            out.append("`x`" if ch == "`" else ch + ch)
            i = j + 1
        elif sql.startswith("/*", i):
            if sql.startswith("/*!", i) or sql.startswith("/*M!", i):
                return None, "contains an executable comment (/*! ... */)"
            end = sql.find("*/", i + 2)
            if end < 0:
                return None, "unterminated comment (sample is probably truncated)"
            out.append(" ")
            i = end + 2
        elif ch == "#" or (sql.startswith("--", i) and (i + 2 >= n or sql[i + 2] in " \t\r\n")):
            end = sql.find("\n", i)
            out.append(" ")
            i = n if end < 0 else end + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out), None


REDACTED_UNPARSEABLE = "[redacted: statement text is truncated or cannot be parsed]"
_OPEN_CHECK = "\n\x00end"
_NUMBER_RE = re.compile(
    r"0[xX][0-9a-fA-F]+|0[bB][01]+|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?"
)
_WORD_RE = re.compile(r"[\w$]+")
_IN_LIST_RE = re.compile(r"\b(NOT\s+)?IN\s*\(\s*\?(?:\s*,\s*\?)*\s*\)", re.I)


def redact_sql(text: str | None) -> str | None:
    """Statement text with every literal replaced by ``?`` (pure; never raises).

    Quoted strings, numbers, hex/bit literals and IN-lists are replaced; comments are dropped;
    backticked identifiers stay. Text that is truncated (unterminated string or comment) is
    masked completely rather than returned raw.
    """
    if text is None:
        return None
    sql = str(text)
    # The scan below reads backslash as an escape (server default). Under NO_BACKSLASH_ESCAPES or
    # ANSI_QUOTES the same text can pair its quotes differently and leave a literal outside every
    # string, or leave a quote open (truncated sample). Mask the whole text when the readings
    # disagree or any of them leaves a quote or comment open: the sentinel survives only when
    # the text ends outside every quote and comment.
    masks = {_mask_literals(sql + _OPEN_CHECK, quotes) for quotes in _QUOTE_READINGS}
    if len(masks) > 1 or not next(iter(masks)).endswith(_OPEN_CHECK):
        return REDACTED_UNPARSEABLE
    out: list[str] = []
    i, n = 0, len(sql)

    def prev_is_word() -> bool:
        return bool(out) and (out[-1][-1:].isalnum() or out[-1][-1:] in "_$`)")

    while i < n:
        ch = sql[i]
        if ch in "'\"":
            j = _quote_end(sql, i)
            if j < 0:
                return REDACTED_UNPARSEABLE
            # X'..', b'..', n'..' prefixes belong to the literal
            if out and out[-1] in ("x", "X", "b", "B", "n", "N"):
                before = out[-2][-1:] if len(out) > 1 else ""
                if not (before.isalnum() or before in "_$"):
                    out.pop()
            out.append("?")
            i = j + 1
        elif ch == "`":
            j = _quote_end(sql, i)
            if j < 0:
                return REDACTED_UNPARSEABLE
            out.append(sql[i : j + 1])
            i = j + 1
        elif sql.startswith("/*", i):
            end = sql.find("*/", i + 2)
            if end < 0:
                return REDACTED_UNPARSEABLE
            out.append(" ")
            i = end + 2
        elif ch == "#" or (sql.startswith("--", i) and (i + 2 >= n or sql[i + 2] in " \t\r\n")):
            end = sql.find("\n", i)
            out.append(" ")
            i = n if end < 0 else end + 1
        elif ch.isalpha() or ch in "_$" or ord(ch) > 127:
            m = _WORD_RE.match(sql, i)
            assert m is not None
            out.append(m.group(0))
            i = m.end()
        elif ch.isdigit() or (
            ch == "." and i + 1 < n and sql[i + 1].isdigit() and not prev_is_word()
        ):
            m = _NUMBER_RE.match(sql, i)
            if m is None:  # pragma: no cover - defensive
                out.append(ch)
                i += 1
                continue
            nxt = m.end()
            if nxt < n and (sql[nxt].isalnum() or sql[nxt] in "_$"):
                w = _WORD_RE.match(sql, i)
                assert w is not None  # identifier that starts with digits
                out.append(w.group(0))
                i = w.end()
            elif prev_is_word() and ch == ".":
                out.append(ch)
                i += 1
            else:
                out.append("?")
                i = nxt
        else:
            out.append(ch)
            i += 1
    return _IN_LIST_RE.sub(lambda m: f"{m.group(1) or ''}IN (?)", "".join(out))


def _rd(s: Session, text: Any) -> Any:
    """``text`` redacted unless the session was opened with MYSQL_REDACT_SQL=false."""
    if not getattr(s, "redact_sql", True) or not isinstance(text, str):
        return text
    return redact_sql(text)


def _rd_rows(s: Session, rows: Any, *keys: str) -> Any:
    if not getattr(s, "redact_sql", True) or not isinstance(rows, list):
        return rows
    for row in rows:
        if isinstance(row, dict):
            for key in keys:
                if isinstance(row.get(key), str):
                    row[key] = redact_sql(row[key])
    return rows


def _ms(value: Any) -> float:
    return round(_num(value) / _PS_TO_MS, 3)


# ---------------------------------------------------------------------------
# Scale guards: caps on catalog scans, truncation notes, statement-timeout degrade

TIMEOUT_ERRORS = (3024, 1969)  # MySQL max_execution_time, MariaDB max_statement_time
# Row cap of each kind of scan, as a multiple of MYSQL_SCHEMA_SCAN_LIMIT (default 20000 tables).
SCAN_FACTORS = {"tables": 1.0, "columns": 2.5, "statistics": 5.0}


def is_timeout(exc: BaseException) -> bool:
    return (
        isinstance(exc, pymysql.err.MySQLError) and bool(exc.args) and exc.args[0] in TIMEOUT_ERRORS
    )


def timeout_reason(exc: BaseException) -> str:
    return (
        f"MySQL error {exc.args[0]}: statement timeout (max_execution_time on MySQL, "
        "max_statement_time on MariaDB). Raise MYSQL_QUERY_TIMEOUT or narrow the call with schema."
    )


def scan_cap(s: Session, kind: str = "tables") -> int:
    """Row cap of a catalog scan: MYSQL_SCHEMA_SCAN_LIMIT times the factor of ``kind``."""
    base = int(getattr(s, "schema_scan_limit", 20000) or 20000)
    return max(1, int(base * SCAN_FACTORS[kind]))


def catalog_table_count(s: Session, schema: str | None = None) -> int | None:
    """Real number of user tables (COUNT over information_schema.TABLES), cached for the session.

    Only asked when a scan hit its cap, so a normal run pays nothing. None when unreadable.
    """
    cache = getattr(s, "scan_cache", None)
    key = f"tables:{schema or '*'}"
    if cache is not None and key in cache:
        cached: int | None = cache[key]
        return cached
    where = f"TABLE_SCHEMA NOT IN ({_SYS_PLACEHOLDERS})"
    args: list[Any] = list(SYSTEM_SCHEMAS)
    if schema:
        where += " AND TABLE_SCHEMA = %s"
        args.append(schema)
    try:
        value = s.scalar(f"SELECT COUNT(*) FROM information_schema.TABLES WHERE {where}", args)
        count = int(_num(value)) if value is not None else None
    except pymysql.err.MySQLError:
        count = None
    if cache is not None:
        cache[key] = count
    return count


def truncation_note(
    s: Session, collector: str, cap: int, returned: int, schema: str | None = None
) -> dict[str, Any] | None:
    """``{"truncated": True, ...}`` when ``returned`` rows hit ``cap``, else None."""
    if returned < cap:
        return None
    return {
        "collector": collector,
        "truncated": True,
        "cap": cap,
        "rows_returned": returned,
        "tables_in_catalog": catalog_table_count(s, schema),
        "advice": "The scan stopped at its cap, so the review is incomplete. Raise "
        "MYSQL_SCHEMA_SCAN_LIMIT or pass schema to narrow it.",
    }
