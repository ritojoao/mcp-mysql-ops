"""Helpers shared by tools.py and the collectors modules."""

from __future__ import annotations

import re
from typing import Any

import pymysql

from ..db import Session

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
    try:
        value = s.scalar(
            "SELECT `COUNT` FROM information_schema.INNODB_METRICS WHERE NAME = 'lock_deadlocks'"
        )
    except pymysql.err.MySQLError:
        return None
    return int(_num(value)) if value is not None else None


def _quote_end(sql: str, i: int) -> int:
    """Index of the quote closing the literal opened at ``sql[i]``, or -1 when unterminated."""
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
