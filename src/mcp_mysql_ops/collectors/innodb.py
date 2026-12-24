"""InnoDB status, locks, deadlock and metrics collectors (moved verbatim from tools.py)."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

import pymysql

from .. import advisor
from ..db import Session
from ._common import (
    _ACCESS_DENIED,
    QUERY_TEXT_MAX,
    REDACTED_UNPARSEABLE,
    _deadlock_count,
    _num,
    _perf_schema_on,
    _processlist_table,
    _rd_rows,
    _record,
    _unavailable,
    clamp,
    redact_sql,
)

# ---------------------------------------------------------------------------
# Locks


def long_transactions(s: Session, min_seconds: int = 60, limit: int = 50) -> dict[str, Any]:
    table = _processlist_table(s)
    rows = s.all(
        f"""SELECT t.trx_id, t.trx_mysql_thread_id AS pid, t.trx_state AS state,
                   t.trx_started AS started,
                   TIMESTAMPDIFF(SECOND, t.trx_started, NOW()) AS age_seconds,
                   t.trx_rows_locked AS rows_locked, t.trx_rows_modified AS rows_modified,
                   t.trx_tables_locked AS tables_locked, t.trx_isolation_level AS isolation_level,
                   p.USER AS user, p.HOST AS host, p.DB AS db, p.COMMAND AS command,
                   LEFT(t.trx_query, {QUERY_TEXT_MAX}) AS query
            FROM information_schema.INNODB_TRX t
            LEFT JOIN {table} p ON p.ID = t.trx_mysql_thread_id
            WHERE t.trx_started <= NOW() - INTERVAL %s SECOND
            ORDER BY t.trx_started
            LIMIT %s""",
        [int(min_seconds), clamp(limit, 1, 1000)],
    )
    hll = None
    try:
        hll = _history_list_length(s)
    except pymysql.err.MySQLError:
        pass
    return {
        "count": len(rows),
        "history_list_length": hll,
        "transactions": _rd_rows(s, rows, "query"),
    }


# ---------------------------------------------------------------------------
# Locks

_PS_LOCK_WAITS = f"""
SELECT w.REQUESTING_ENGINE_TRANSACTION_ID AS waiting_trx_id,
       rt.trx_mysql_thread_id AS waiting_pid,
       TIMESTAMPDIFF(SECOND, rt.trx_wait_started, NOW()) AS wait_seconds,
       LEFT(rt.trx_query, {QUERY_TEXT_MAX}) AS waiting_query,
       w.BLOCKING_ENGINE_TRANSACTION_ID AS blocking_trx_id,
       bt.trx_mysql_thread_id AS blocking_pid,
       LEFT(bt.trx_query, {QUERY_TEXT_MAX}) AS blocking_query,
       rl.OBJECT_SCHEMA AS object_schema, rl.OBJECT_NAME AS object_name,
       rl.INDEX_NAME AS index_name, rl.LOCK_TYPE AS lock_type,
       rl.LOCK_MODE AS waiting_lock_mode, bl.LOCK_MODE AS blocking_lock_mode
FROM performance_schema.data_lock_waits w
JOIN information_schema.INNODB_TRX rt ON rt.trx_id = w.REQUESTING_ENGINE_TRANSACTION_ID
JOIN information_schema.INNODB_TRX bt ON bt.trx_id = w.BLOCKING_ENGINE_TRANSACTION_ID
JOIN performance_schema.data_locks rl ON rl.ENGINE_LOCK_ID = w.REQUESTING_ENGINE_LOCK_ID
JOIN performance_schema.data_locks bl ON bl.ENGINE_LOCK_ID = w.BLOCKING_ENGINE_LOCK_ID
ORDER BY wait_seconds DESC
LIMIT %s
"""

_IS_LOCK_WAITS = f"""
SELECT r.trx_id AS waiting_trx_id, r.trx_mysql_thread_id AS waiting_pid,
       TIMESTAMPDIFF(SECOND, r.trx_wait_started, NOW()) AS wait_seconds,
       LEFT(r.trx_query, {QUERY_TEXT_MAX}) AS waiting_query,
       b.trx_id AS blocking_trx_id, b.trx_mysql_thread_id AS blocking_pid,
       LEFT(b.trx_query, {QUERY_TEXT_MAX}) AS blocking_query,
       rl.lock_table AS object_name, rl.lock_index AS index_name, rl.lock_type AS lock_type,
       rl.lock_mode AS waiting_lock_mode, bl.lock_mode AS blocking_lock_mode
FROM information_schema.INNODB_LOCK_WAITS w
JOIN information_schema.INNODB_TRX r ON r.trx_id = w.requesting_trx_id
JOIN information_schema.INNODB_TRX b ON b.trx_id = w.blocking_trx_id
JOIN information_schema.INNODB_LOCKS rl ON rl.lock_id = w.requested_lock_id
JOIN information_schema.INNODB_LOCKS bl ON bl.lock_id = w.blocking_lock_id
ORDER BY wait_seconds DESC
LIMIT %s
"""


def _mdl_sql(where: str = "") -> str:
    return f"""
SELECT ml.OBJECT_SCHEMA AS object_schema, ml.OBJECT_NAME AS object_name,
       ml.LOCK_TYPE AS lock_type, ml.LOCK_DURATION AS lock_duration,
       ml.LOCK_STATUS AS lock_status, t.PROCESSLIST_ID AS pid,
       t.PROCESSLIST_TIME AS time_seconds, LEFT(t.PROCESSLIST_INFO, {QUERY_TEXT_MAX}) AS query
FROM performance_schema.metadata_locks ml
JOIN performance_schema.threads t ON t.THREAD_ID = ml.OWNER_THREAD_ID
WHERE ml.OBJECT_TYPE = 'TABLE'
  AND EXISTS (SELECT 1 FROM performance_schema.metadata_locks p
              WHERE p.OBJECT_TYPE = 'TABLE' AND p.LOCK_STATUS = 'PENDING'
                AND p.OBJECT_SCHEMA = ml.OBJECT_SCHEMA AND p.OBJECT_NAME = ml.OBJECT_NAME){where}
ORDER BY (ml.LOCK_STATUS <> 'PENDING'), ml.OBJECT_SCHEMA, ml.OBJECT_NAME, t.PROCESSLIST_TIME DESC
LIMIT %s
"""


_MDL_WAITS = _mdl_sql()
_MDL_HOLDERS = _mdl_sql(" AND ml.LOCK_STATUS <> 'PENDING'")


def _blocking_tree(s: Session, row_waits: Any) -> dict[str, Any]:
    if not isinstance(row_waits, list):
        return _unavailable("row lock waits not readable")
    if not row_waits:
        return {"roots": [], "waiting_sessions": 0, "cycles": []}
    waiting = {int(w["waiting_pid"]) for w in row_waits if w.get("waiting_pid") is not None}
    pids = sorted(
        {int(w["blocking_pid"]) for w in row_waits if w.get("blocking_pid") is not None} - waiting
    )
    sessions: dict[Any, dict[str, Any]] = {}
    if pids:
        marks = ",".join(["%s"] * len(pids))
        try:
            for r in s.all(
                f"SELECT ID AS pid, USER AS user, HOST AS host, COMMAND AS command, TIME AS time "
                f"FROM {_processlist_table(s)} WHERE ID IN ({marks})",
                pids,
            ):
                sessions[r["pid"]] = r
            for r in s.all(
                "SELECT trx_mysql_thread_id AS pid, trx_started, "
                "TIMESTAMPDIFF(SECOND, trx_started, NOW()) AS trx_age_seconds "
                f"FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id IN ({marks})",
                pids,
            ):
                sessions.setdefault(r["pid"], {}).update(
                    trx_started=r["trx_started"], trx_age_seconds=r["trx_age_seconds"]
                )
        except pymysql.err.MySQLError:
            pass  # roots are still reported, without session detail
    return advisor.build_blocking_tree(row_waits, sessions)


def _split_lock_tables(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """INNODB_LOCKS.lock_table is `` `db`.`table` `` (maybe with a partition comment): split it
    into object_schema and object_name, as performance_schema.data_locks returns them."""
    for row in rows:
        parts = _ident_parts(str(row.get("object_name") or ""))
        if len(parts) >= 2:
            row["object_schema"], row["object_name"] = parts[0], parts[1]
    return rows


def _mdl_rows(s: Session, limit: int) -> list[dict[str, Any]]:
    """Metadata lock rows, PENDING first. When they fill the limit, holders keep up to half of
    it (more if few requests are pending), so neither side hides the other."""
    rows = s.all(_MDL_WAITS, [limit])
    if len(rows) < limit:
        return rows
    pending = [r for r in rows if r.get("lock_status") == "PENDING"]
    holders = s.all(_MDL_HOLDERS, [limit])
    kept = holders[: max(limit - len(pending), limit // 2)]
    return pending[: limit - len(kept)] + kept


def lock_waits(s: Session, limit: int = 50) -> dict[str, Any]:
    limit = clamp(limit, 1, 1000)
    source = s.info.lock_waits_source
    sql = _PS_LOCK_WAITS if source == "performance_schema" else _IS_LOCK_WAITS
    row_waits: Any
    try:
        row_waits = _rd_rows(s, s.all(sql, [limit]), "waiting_query", "blocking_query")
        if source != "performance_schema":
            row_waits = _split_lock_tables(row_waits)
    except pymysql.err.MySQLError as exc:
        row_waits = _unavailable(f"{source} lock views not readable: {exc.args[-1]}")

    mdl: Any
    if not _perf_schema_on(s):
        mdl = _unavailable("performance_schema is OFF")
    else:
        try:
            mdl = _rd_rows(s, _mdl_rows(s, limit), "query")
        except pymysql.err.MySQLError as exc:
            mdl = _unavailable(f"metadata_locks not readable: {exc.args[-1]}")
        else:
            if not mdl and (s.info.flavor == "mariadb" or not s.info.at_least(8, 0, 0)):
                enabled = s.scalar(
                    "SELECT ENABLED FROM performance_schema.setup_instruments "
                    "WHERE NAME = 'wait/lock/metadata/sql/mdl'"
                )
                if enabled != "YES":
                    mdl = _unavailable("instrument wait/lock/metadata/sql/mdl is disabled")
    return {
        "row_lock_source": source,
        "row_lock_waits": row_waits,
        "blocking_tree": _blocking_tree(s, row_waits),
        "metadata_lock_waits": mdl,
        "truncated": any(isinstance(r, list) and len(r) >= limit for r in (row_waits, mdl)),
    }


_DASHES = re.compile(r"^-{3,}$")


def parse_innodb_status(text: str) -> dict[str, str]:
    """Split SHOW ENGINE INNODB STATUS output into {SECTION: body}.

    A header is a line framed by lines made only of dashes. Lines such as
    ``---TRANSACTION 123`` belong to section bodies.
    """
    lines = text.splitlines()
    headers: list[tuple[int, str]] = []
    i = 1
    while i < len(lines) - 1:
        title = lines[i].strip()
        if (
            title
            and not title.startswith("-")
            and title == title.upper()
            and _DASHES.match(lines[i - 1].strip())
            and _DASHES.match(lines[i + 1].strip())
        ):
            headers.append((i, title))
            i += 2  # closing dash line cannot open the next header
            continue
        i += 1
    sections: dict[str, str] = {}
    for n, (idx, title) in enumerate(headers):
        end = headers[n + 1][0] - 1 if n + 1 < len(headers) else len(lines)
        body = "\n".join(lines[idx + 2 : end]).strip()
        body = re.sub(r"\n-{3,}\nEND OF INNODB MONITOR OUTPUT.*", "", body, flags=re.S).strip()
        sections[title] = body
    return sections


def _history_list_length(s: Session) -> int | None:
    row = s.one("SHOW ENGINE INNODB STATUS")
    if not row:
        return None
    m = re.search(r"History list length (\d+)", row.get("Status", ""))
    return int(m.group(1)) if m else None


# Sections that print statement text and record dumps.
_SQL_SECTIONS = ("LATEST FOREIGN KEY ERROR", "LATEST DETECTED DEADLOCK", "TRANSACTIONS")
_EVENT_SECTIONS = ("LATEST DETECTED DEADLOCK", "LATEST FOREIGN KEY ERROR")
_STATUS_STATEMENT = "[redacted: statement text and record data]"

# Under redaction only lines that fully match one of these leave the server.
_IDENT = r"(?:`(?:[^`]|``)*`)"
_INDEX = rf"(?:{_IDENT}|[\w$]+)"
_TABLE = rf"{_IDENT}(?:\.{_IDENT})?(?: /\* (?:Sub)?[Pp]artition {_IDENT} \*/)?"
_TRX_ID = r"(?:\d+|\(0x[0-9a-f]+\))"
_WHEN = r"(?:\d{4}-\d\d-\d\d|\d{6}) +\d{1,2}:\d\d:\d\d(?: (?:0x)?[0-9a-f]+)?"
_STRUCTS = (
    r"(?:(?:LOCK WAIT|ROLLING BACK|COMMITTING) )?\d+ lock struct\(s\), heap size \d+"
    r"(?:, \d+ row lock\(s\))?(?:, undo log entries \d+)?"
)
_STATUS_SAFE = tuple(
    re.compile(p)
    for p in (
        r"",
        r"-+",
        "|".join(_SQL_SECTIONS),
        _WHEN,
        _WHEN + r" Transaction:",
        r"Trx id counter \d+",
        r"Purge done for trx's n:o < \d+ undo n:o < \d+(?: state: [a-z ]+)?",
        r"History list length \d+",
        r"Total number of lock structs in row lock hash table \d+",
        r"LIST OF TRANSACTIONS FOR (?:EACH|THE) SESSION:?",
        rf"(?:---)?TRANSACTION {_TRX_ID}, (?:not started|(?:ACTIVE )?(?:\(PREPARED\) )?\d+ sec)"
        r"[A-Za-z ()/_-]*",
        r"(?:mysql|mariadb) tables in use \d+, locked \d+",
        _STRUCTS,
        r"Trx read view will not see trx with id >?=? ?\d+, sees <?=? ?\d+",
        r"------- TRX HAS BEEN WAITING \d+ (?:SEC|us) FOR THIS LOCK TO BE GRANTED:",
        r"\*\*\* (?:\(\d+\) )?(?:TRANSACTION:|HOLDS THE LOCK\(S\):"
        r"|WAITING FOR THIS LOCK TO BE GRANTED:)",
        r"\*\*\* CONFLICTING WITH:",
        r"\*\*\* WE ROLL BACK TRANSACTION \(\d+\)",
        rf"RECORD LOCKS space id \d+ page no \d+ n bits \d+ index (?:{_IDENT}|[\w$]+) "
        rf"of table {_TABLE} "
        rf"trx id {_TRX_ID} lock[_ ]mode [\w-]+[a-z ]*",
        rf"TABLE LOCK table {_TABLE} trx id {_TRX_ID} lock mode [\w-]+[a-z ]*",
        rf"Foreign key constraint fails for table {_TABLE}:",
        rf",? *CONSTRAINT {_IDENT} FOREIGN KEY \({_IDENT}(?:, {_IDENT})*\) REFERENCES {_TABLE} "
        rf"\({_IDENT}(?:, {_IDENT})*\)(?: ON (?:DELETE|UPDATE) (?:CASCADE|RESTRICT|SET NULL"
        r"|NO ACTION))*"
        rf"(?: in parent table, in index {_INDEX} tuple:)?",  # MariaDB joins these
        rf"Trying to (?:add|insert)(?: to| in)? child table, in index {_INDEX} tuple:",
        rf"Trying to (?:delete or update|update or delete|delete|update) (?:in )?parent table, "
        rf"in index {_INDEX} tuple:",
        rf"But in parent table {_TABLE}, in index {_INDEX},",
        rf"But in child table {_TABLE}, in index {_INDEX}, (?:there is a record:|the record is "
        r"not available)",
        r"the closest match we can find is record:",
    )
)
_STATUS_THREAD = re.compile(
    r"((?:MySQL|MariaDB) thread id \d+, OS thread handle (?:0x)?[0-9a-f]+, query id \d+)\b.*"
)
_STATUS_HEAP = re.compile(r"(Record lock, heap no \d+)\b.*")
# Lines that end the statement text following a thread line. A plain dash line does not: the
# statement may imitate section headers.
_STATEMENT_END = re.compile(
    r"---TRANSACTION |------- TRX HAS BEEN |Trx read view |TABLE LOCK |RECORD LOCKS "
    r"|Foreign key constraint |\*\*\* (?:\(\d|WE ROLL|CONFLICTING|WAITING FOR THIS LOCK)"
)


def _status_header(lines: list[str], i: int) -> bool:
    return 0 < i < len(lines) - 1 and all(_DASHES.match(lines[j].strip()) for j in (i - 1, i + 1))


def redact_innodb_status(text: str) -> str:
    """SHOW ENGINE INNODB STATUS without statement text or record data (pure).

    From the first section that can carry them up to the last FILE I/O header (statement text
    may imitate headers), only allow-listed lines are kept; the rest is dropped.
    """
    lines = text.splitlines()
    start = next(
        (
            i - 1
            for i, ln in enumerate(lines)
            if ln.strip() in _SQL_SECTIONS and _status_header(lines, i)
        ),
        None,
    )
    if start is None:
        # no recognised layout: keep nothing that could be statement text
        start = 0 if any(_STATUS_THREAD.match(ln) for ln in lines) else len(lines)
    end = next(
        (
            i - 1
            for i in range(len(lines) - 1, start, -1)
            if lines[i].strip() == "FILE I/O" and _status_header(lines, i)
        ),
        len(lines),
    )
    # the server's own DEADLOCK and TRANSACTIONS headers also end a statement
    headers = {
        i - 1
        for i, ln in enumerate(lines)
        if _status_header(lines, i)
        and (
            ln.strip() == "LATEST DETECTED DEADLOCK"
            or (
                ln.strip() == "TRANSACTIONS"
                and any(x.startswith("Trx id counter ") for x in lines[i + 2 : i + 3])
            )
        )
    }
    out = lines[:start]
    statement = False
    for i in range(start, end):
        line = lines[i].rstrip()
        if statement:
            if i not in headers and not _STATEMENT_END.match(line):
                continue
            statement = False
        thread, heap = _STATUS_THREAD.fullmatch(line), _STATUS_HEAP.fullmatch(line)
        if thread:
            out += [thread.group(1), _STATUS_STATEMENT]
            statement = True
        elif heap:
            out.append(heap.group(1))
        elif any(p.fullmatch(line.strip()) for p in _STATUS_SAFE):
            out.append(line)
    return "\n".join(out + lines[end:])


def innodb_status(s: Session, sections: list[str] | None = None) -> dict[str, Any]:
    row = s.one("SHOW ENGINE INNODB STATUS")
    text = (row or {}).get("Status", "") or ""
    if getattr(s, "redact_sql", True):
        text = redact_innodb_status(text)
    parsed = parse_innodb_status(text)
    hll = re.search(r"History list length (\d+)", text)
    result: dict[str, Any] = {
        "sections_available": list(parsed),
        "history_list_length": int(hll.group(1)) if hll else None,
        "has_latest_deadlock": "LATEST DETECTED DEADLOCK" in parsed,
        "has_latest_foreign_key_error": "LATEST FOREIGN KEY ERROR" in parsed,
    }
    if sections:
        wanted = {w.strip().upper() for w in sections}
        result["sections"] = {k: v for k, v in parsed.items() if k.upper() in wanted}
        missing = wanted - {k.upper() for k in parsed}
        if absent := sorted(missing.intersection(_EVENT_SECTIONS)):
            result["sections_not_present"] = absent  # the server has logged no such event
        if unknown := sorted(missing.difference(_EVENT_SECTIONS)):
            result["unknown_sections"] = unknown
            result["note"] = "unknown section names; use the names listed in sections_available"
    else:
        result["sections"] = parsed
    return result


_LOG_LSN_FIELDS = {
    "Log sequence number": "lsn",
    "Log buffer assigned up to": "buffer_assigned_up_to",
    "Log buffer completed up to": "buffer_completed_up_to",
    "Log written up to": "written_up_to",
    "Log flushed up to": "flushed_up_to",
    "Added dirty pages up to": "added_dirty_pages_up_to",
    "Pages flushed up to": "pages_flushed_up_to",
    "Last checkpoint at": "last_checkpoint_lsn",
}
_LOG_LSN_RE = re.compile(
    r"^\s*(" + "|".join(re.escape(k) for k in _LOG_LSN_FIELDS) + r")\s+(\d+)\s*$", re.M
)
_LOG_PENDING_RE = re.compile(r"(\d+) pending log flushes, (\d+) pending chkp writes")


def parse_innodb_log_section(text: str) -> dict[str, int]:
    """Parse the LOG section of SHOW ENGINE INNODB STATUS (pure).

    Accepts the section body or the whole output. Covers the 5.7 / MariaDB layout (log
    sequence number, flushed up to, pages flushed up to, last checkpoint) and the 8.0.30+
    layout, which adds buffer assigned/completed, written and added-dirty-pages positions.
    Returns only the fields present, plus ``checkpoint_age_bytes`` (LSN minus last checkpoint)
    when both are known.
    """
    body = parse_innodb_status(text).get("LOG", text)
    out: dict[str, int] = {
        _LOG_LSN_FIELDS[m.group(1)]: int(m.group(2)) for m in _LOG_LSN_RE.finditer(body)
    }
    pend = _LOG_PENDING_RE.search(body)
    if pend:
        out["pending_log_flushes"] = int(pend.group(1))
        out["pending_checkpoint_writes"] = int(pend.group(2))
    if "lsn" in out and "last_checkpoint_lsn" in out:
        out["checkpoint_age_bytes"] = max(0, out["lsn"] - out["last_checkpoint_lsn"])
    return out


# ---------------------------------------------------------------------------
# LATEST DETECTED DEADLOCK

DEADLOCK_QUERY_MAX = 1024
DEADLOCK_RAW_MAX = 4096
DEADLOCK_RECORD_MAX = 1024

_DL_TS = re.compile(r"^\s*(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}|\d{6} +\d{1,2}:\d{2}:\d{2})")
_DL_TX_HEAD = re.compile(r"^\*\*\* \((\d+)\) TRANSACTION:\s*$")
_DL_HOLDS = re.compile(r"^\*\*\* (?:\((\d+)\) )?HOLDS THE LOCK\(S\):\s*$")
_DL_WAITS = re.compile(r"^\*\*\* (?:\((\d+)\) )?WAITING FOR THIS LOCK TO BE GRANTED:\s*$")
_DL_CONFLICT = re.compile(r"^\*\*\* CONFLICTING WITH:\s*$")
_DL_VICTIM = re.compile(r"^\*\*\* WE ROLL BACK TRANSACTION \((\d+)\)")
_DL_TRX = re.compile(r"^TRANSACTION (\d+), ACTIVE (\d+) sec(?:\s*(.*))?$")
_DL_TABLES_IN_USE = re.compile(r"tables in use (\d+), locked (\d+)")
_DL_STRUCTS = re.compile(
    r"(\d+) lock struct\(s\), heap size (\d+)"
    r"(?:, (\d+) row lock\(s\))?(?:, undo log entries (\d+))?"
)
_DL_THREAD = re.compile(
    r"^(?:MySQL|MariaDB) thread id (\d+), OS thread handle (\S+), query id (\d+)(?:\s+(.*))?$"
)
_DL_REC_LOCK = re.compile(
    r"^RECORD LOCKS space id (\d+) page no (\d+) n bits (\d+) index (.+?) of table (.+?) "
    r"trx id (\d+) lock[_ ]mode ([\w-]+)(?: locks (rec but not gap|gap before rec))?"
    r"( insert intention)?( waiting)?\s*$"
)
_DL_TABLE_LOCK = re.compile(
    r"^TABLE LOCK table (.+?) trx id (\d+) lock mode ([\w-]+)( waiting)?\s*$"
)
_DL_HEAP = re.compile(r"^Record lock, heap no (\d+)")
_IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def _ident_parts(name: str) -> list[str]:
    return [p.replace("``", "`") for p in re.findall(r"`((?:[^`]|``)*)`", name)]


def _unquote_ident(name: str) -> str:
    return ".".join(_ident_parts(name)) or name


def _parse_lock_line(line: str) -> dict[str, Any] | None:
    m = _DL_REC_LOCK.match(line)
    if m:
        suffix, insert = m.group(8), bool(m.group(9))
        if insert:
            kind = "insert-intention"
        elif suffix == "gap before rec":
            kind = "gap"
        elif suffix == "rec but not gap":
            kind = "record"
        else:
            kind = "next-key"
        return {
            "type": "record",
            "table": _unquote_ident(m.group(5)),
            "index": _unquote_ident(m.group(4)),
            "trx_id": m.group(6),
            "mode": m.group(7),
            "granularity": kind,
            "lock_mode": f"{m.group(7)} {kind}",
            "space_id": int(m.group(1)),
            "page_no": int(m.group(2)),
            "waiting": bool(m.group(10)),
        }
    m = _DL_TABLE_LOCK.match(line)
    if m:
        return {
            "type": "table",
            "table": _unquote_ident(m.group(1)),
            "index": None,
            "trx_id": m.group(2),
            "mode": m.group(3),
            "granularity": "table",
            "lock_mode": f"{m.group(3)} table",
            "waiting": bool(m.group(4)),
        }
    return None


def _split_thread_tail(tail: str) -> dict[str, Any]:
    """'172.22.0.1 root updating' -> host, user, state (a host name may be followed by its IP)."""
    parts = tail.split()
    out: dict[str, Any] = {"host": None, "user": None, "state": None}
    if not parts:
        return out
    out["host"] = parts.pop(0)
    if parts and _IPV4.match(parts[0]) and not _IPV4.match(out["host"]):
        parts.pop(0)
    if parts:
        out["user"] = parts.pop(0)
    out["state"] = " ".join(parts) or None
    return out


def _new_deadlock_tx(n: int) -> dict[str, Any]:
    return {
        "number": n,
        "trx_id": None,
        "active_seconds": None,
        "state": None,
        "thread_id": None,
        "os_thread_handle": None,
        "query_id": None,
        "user": None,
        "host": None,
        "user_at_host": None,
        "tables_in_use": None,
        "tables_locked": None,
        "lock_structs": None,
        "row_locks": None,
        "undo_log_entries": None,
        "query": None,
        "query_truncated": False,
        "tables": [],
        "holds": [],
        "waits_for": None,
        "victim": False,
    }


def _fill_deadlock_tx(tx: dict[str, Any], lines: list[str]) -> None:
    """Header lines of one '*** (n) TRANSACTION:' block; text after the thread line is the query."""
    query: list[str] = []
    seen_thread = False
    for line in lines:
        if seen_thread:
            query.append(line)
            continue
        m = _DL_TRX.match(line)
        if m:
            tx["trx_id"] = m.group(1)
            tx["active_seconds"] = int(m.group(2))
            tx["state"] = (m.group(3) or "").strip(", ") or None
            continue
        m = _DL_TABLES_IN_USE.search(line)
        if m:
            tx["tables_in_use"], tx["tables_locked"] = int(m.group(1)), int(m.group(2))
            continue
        m = _DL_STRUCTS.search(line)
        if m:
            tx["lock_structs"] = int(m.group(1))
            tx["row_locks"] = int(m.group(3)) if m.group(3) else None
            tx["undo_log_entries"] = int(m.group(4)) if m.group(4) else None
            continue
        m = _DL_THREAD.match(line)
        if m:
            seen_thread = True
            tx["thread_id"] = int(m.group(1))
            tx["os_thread_handle"] = m.group(2)
            tx["query_id"] = int(m.group(3))
            who = _split_thread_tail(m.group(4) or "")
            tx["user"], tx["host"] = who["user"], who["host"]
            tx["state"] = who["state"] or tx["state"]
            if who["user"]:
                tx["user_at_host"] = f"{who['user']}@{who['host']}"
    text = "\n".join(query).strip()
    if text:
        tx["query_truncated"] = len(text) > DEADLOCK_QUERY_MAX
        tx["query"] = text[:DEADLOCK_QUERY_MAX]


def parse_deadlock(text: str | None) -> dict[str, Any]:
    """Parse LATEST DETECTED DEADLOCK (pure); MySQL 5.7/8.x and MariaDB layouts.

    ``text`` is the section body or the whole SHOW ENGINE INNODB STATUS output. Returns
    ``{"found": False}`` when there is no deadlock text, and ``parse_error`` plus the (capped)
    raw text when the text is not a recognised deadlock report.

    MariaDB prints ``*** WAITING FOR THIS LOCK TO BE GRANTED`` and ``*** CONFLICTING WITH``
    without a transaction number: the waiting lock belongs to the transaction block above it,
    and the conflicting lock is held by the transaction whose id the lock line names.
    """
    body = parse_innodb_status(text or "").get("LATEST DETECTED DEADLOCK")
    if body is None:
        body = (text or "").strip()
    if not body:
        return {"found": False}
    raw = body[:DEADLOCK_RAW_MAX]

    def fail(reason: str) -> dict[str, Any]:
        return {"found": True, "parse_error": reason, "raw": raw}

    timestamp: str | None = None
    txs: dict[int, dict[str, Any]] = {}
    tx_lines: dict[int, list[str]] = {}
    current: int | None = None
    mode = "header"  # header | holds | waits | conflict | end
    pending: dict[str, Any] | None = None  # lock whose record lines are being read
    conflicts: list[dict[str, Any]] = []
    victim_no: int | None = None
    target: int | None = None

    for line in body.splitlines():
        stripped = line.rstrip()
        m = _DL_TX_HEAD.match(stripped)
        if m:
            current = int(m.group(1))
            txs[current] = _new_deadlock_tx(current)
            tx_lines[current] = []
            mode, pending = "header", None
            continue
        if current is None:
            if timestamp is None:
                ts = _DL_TS.match(stripped)
                if ts:
                    timestamp = ts.group(1)
            continue
        m = _DL_HOLDS.match(stripped)
        if m:
            target, mode, pending = (int(m.group(1)) if m.group(1) else current), "holds", None
            continue
        m = _DL_WAITS.match(stripped)
        if m:
            target, mode, pending = (int(m.group(1)) if m.group(1) else current), "waits", None
            continue
        if _DL_CONFLICT.match(stripped):
            mode, pending = "conflict", None
            continue
        m = _DL_VICTIM.match(stripped)
        if m:
            victim_no, mode, pending = int(m.group(1)), "end", None
            continue
        if mode == "header":
            tx_lines[current].append(stripped)
            continue
        if mode == "end":
            continue
        lock = _parse_lock_line(stripped)
        if lock:
            pending = lock
            lock["record"] = None
            if mode == "holds" and target in txs:
                txs[target]["holds"].append(lock)
            elif mode == "waits" and target in txs:
                txs[target]["waits_for"] = lock
            elif mode == "conflict":
                conflicts.append(lock)
            continue
        if stripped.startswith(("RECORD LOCKS", "TABLE LOCK")):
            pending = None  # unrecognised lock line: its records belong to no parsed lock
            continue
        if pending is not None and stripped:
            rec = (pending["record"] or "") + stripped + "\n"
            pending["record"] = rec[:DEADLOCK_RECORD_MAX]
            hm = _DL_HEAP.match(stripped)
            if hm:
                pending["heap_no"] = int(hm.group(1))

    if len(txs) < 2:
        return fail("no two '*** (n) TRANSACTION:' blocks found: not a recognised deadlock report")
    if victim_no is None or victim_no not in txs:
        return fail("no '*** WE ROLL BACK TRANSACTION (n)' line found")
    for n, tx in txs.items():
        _fill_deadlock_tx(tx, tx_lines[n])
        if tx["trx_id"] is None:
            return fail(f"transaction ({n}) header not recognised")
    by_trx = {tx["trx_id"]: tx for tx in txs.values()}
    for lock in conflicts:  # MariaDB: the conflicting lock is held by the other transaction
        holder = by_trx.get(lock["trx_id"])
        if holder is not None and not any(
            h.get("page_no") == lock.get("page_no") and h.get("heap_no") == lock.get("heap_no")
            for h in holder["holds"]
        ):
            holder["holds"].append({**lock, "waiting": False})
    txs[victim_no]["victim"] = True
    ordered = [txs[n] for n in sorted(txs)]
    for tx in ordered:
        names = {h["table"] for h in tx["holds"]}
        if tx["waits_for"]:
            names.add(tx["waits_for"]["table"])
        tx["tables"] = sorted(names)
    locks = [lk for tx in ordered for lk in [*tx["holds"], tx["waits_for"]] if lk]
    v = txs[victim_no]
    return {
        "found": True,
        "timestamp": timestamp,
        "transactions": ordered,
        "victim": {
            "transaction": victim_no,
            "trx_id": v["trx_id"],
            "thread_id": v["thread_id"],
            "user_at_host": v["user_at_host"],
        },
        "tables": sorted({t for tx in ordered for t in tx["tables"]}),
        "indexes": sorted({f"{lk['table']}.{lk['index']}" for lk in locks if lk.get("index")}),
    }


def _server_now(s: Session) -> datetime | None:
    value = s.scalar("SELECT NOW()")
    if isinstance(value, datetime):
        return value
    try:
        return datetime.fromisoformat(str(value))
    except ValueError:
        return None


def deadlock_age_seconds(timestamp: str | None, now: datetime | str | None) -> int | None:
    """Seconds between the deadlock timestamp and the server NOW() (pure); None if unknown."""
    if not timestamp or now is None:
        return None
    try:
        if "-" in timestamp:
            when = datetime.fromisoformat(timestamp.replace("T", " "))
        else:
            when = datetime.strptime(timestamp, "%y%m%d %H:%M:%S")
        ref = datetime.fromisoformat(now) if isinstance(now, str) else now
        return max(0, int((ref - when).total_seconds()))
    except (ValueError, TypeError):
        return None


def redact_deadlock(latest: dict[str, Any]) -> dict[str, Any]:
    """Copy of a parse_deadlock result without literals (statements, record dumps, raw text)."""
    out = dict(latest)
    if "raw" in out:
        out["raw"] = REDACTED_UNPARSEABLE  # unparsed text cannot be scrubbed reliably
    txs = []
    for tx in out.get("transactions") or []:
        tx = dict(tx)
        tx["query"] = redact_sql(tx.get("query"))
        for key in ("holds", "waits_for"):
            val = tx.get(key)
            if isinstance(val, list):
                tx[key] = [_no_record(x) for x in val]
            elif isinstance(val, dict):
                tx[key] = _no_record(val)
        txs.append(tx)
    if "transactions" in out:
        out["transactions"] = txs
    return out


def _no_record(lock: dict[str, Any]) -> dict[str, Any]:
    """Record hex dumps carry row values; keep the lock, drop the dump."""
    return {**lock, "record": None} if lock.get("record") else lock


def deadlock_analysis(s: Session) -> dict[str, Any]:
    """Structured LATEST DETECTED DEADLOCK plus the deadlock counter and print_all setting."""
    try:
        row = s.one("SHOW ENGINE INNODB STATUS")
    except pymysql.err.MySQLError as exc:
        if exc.args and exc.args[0] in _ACCESS_DENIED:
            return _unavailable(
                f"SHOW ENGINE INNODB STATUS needs the PROCESS privilege ({exc.args[-1]}); "
                "see access_check"
            )
        raise
    status_text = (row or {}).get("Status", "") or ""
    if "LATEST DETECTED DEADLOCK" in parse_innodb_status(status_text):
        latest = parse_deadlock(status_text)
    else:
        latest = {"found": False}  # server never logged a deadlock: no section in the status
    if getattr(s, "redact_sql", True):
        latest = redact_deadlock(latest)
    status = s.status(["Innodb_deadlocks"])  # MariaDB counter; MySQL uses INNODB_METRICS
    if "Innodb_deadlocks" in status:
        count: int | None = int(_num(status["Innodb_deadlocks"]))
    else:
        count = _deadlock_count(s, status)
    now = _server_now(s)
    result: dict[str, Any] = {
        "available": True,
        "deadlock_count": count,
        "innodb_print_all_deadlocks": s.variables(["innodb_print_all_deadlocks"]).get(
            "innodb_print_all_deadlocks"
        ),
        "server_time": now.isoformat(sep=" ") if now else None,
        "latest": latest,
        "age_seconds": None,
        "note": (
            "InnoDB keeps only the most recent deadlock. Set innodb_print_all_deadlocks=ON to "
            "log every one to the error log. Timestamps are server local time."
        ),
    }
    if latest.get("found") and latest.get("timestamp"):
        result["age_seconds"] = deadlock_age_seconds(latest["timestamp"], now)
    return result


_INNODB_STATUS_NAMES = (
    "Innodb_buffer_pool_pages_total",
    "Innodb_buffer_pool_pages_free",
    "Innodb_buffer_pool_pages_dirty",
    "Innodb_buffer_pool_reads",
    "Innodb_buffer_pool_read_requests",
    "Innodb_buffer_pool_wait_free",
    "Innodb_row_lock_waits",
    "Innodb_row_lock_time",
    "Innodb_row_lock_time_avg",
    "Innodb_row_lock_current_waits",
    "Innodb_data_pending_reads",
    "Innodb_data_pending_writes",
    "Innodb_data_pending_fsyncs",
    "Com_commit",
    "Com_rollback",
    "Com_xa_start",
    "Com_xa_prepare",
    "Com_xa_commit",
    "Com_xa_rollback",
)
_INNODB_VARIABLE_NAMES = (
    "performance_schema",
    "innodb_temp_data_file_path",
    "innodb_buffer_pool_size",
    "innodb_max_dirty_pages_pct",
    "innodb_redo_log_capacity",
    "innodb_log_file_size",
    "innodb_log_files_in_group",
)
_INNODB_METRIC_SUBSYSTEMS = ("purge", "log", "recovery", "transaction", "lock")


def summarize_innodb(
    status: dict[str, Any],
    variables: dict[str, Any],
    engine_status: str | dict[str, Any] | None,
    metrics: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Structured InnoDB metrics from already fetched inputs (pure).

    engine_status: SHOW ENGINE INNODB STATUS text, or an ``_unavailable`` dict when the
    account lacks PROCESS, or None when it was not fetched.
    """

    def g(k: str) -> float:
        return _num(status.get(k))

    total = g("Innodb_buffer_pool_pages_total")
    reads, requests = g("Innodb_buffer_pool_reads"), g("Innodb_buffer_pool_read_requests")
    max_dirty = variables.get("innodb_max_dirty_pages_pct")
    dirty_pct = g("Innodb_buffer_pool_pages_dirty") / total * 100 if total else 0.0
    result: dict[str, Any] = {
        "buffer_pool": {
            "size_bytes": int(_num(variables.get("innodb_buffer_pool_size"))) or None,
            "pages_total": int(total),
            "pages_free": int(g("Innodb_buffer_pool_pages_free")),
            "pages_dirty": int(g("Innodb_buffer_pool_pages_dirty")),
            "dirty_pct": round(dirty_pct, 2),
            "max_dirty_pages_pct": _num(max_dirty) if max_dirty is not None else None,
            "hit_ratio_pct": round((1 - reads / requests) * 100, 3) if requests else None,
            "wait_free": int(g("Innodb_buffer_pool_wait_free")),
        },
        "row_locks": {
            "waits": int(g("Innodb_row_lock_waits")),
            "time_ms": int(g("Innodb_row_lock_time")),
            "time_avg_ms": int(g("Innodb_row_lock_time_avg")),
            "current_waits": int(g("Innodb_row_lock_current_waits")),
        },
        "pending_io": {
            "reads": int(g("Innodb_data_pending_reads")),
            "writes": int(g("Innodb_data_pending_writes")),
            "fsyncs": int(g("Innodb_data_pending_fsyncs")),
        },
    }
    if isinstance(engine_status, dict):
        result["redo"] = engine_status
        result["purge"] = engine_status
    elif engine_status is None:
        result["redo"] = _unavailable("SHOW ENGINE INNODB STATUS was not read")
        result["purge"] = _unavailable("SHOW ENGINE INNODB STATUS was not read")
    else:
        log = parse_innodb_log_section(engine_status)
        if "lsn" in log:
            capacity = advisor.redo_capacity_bytes(variables)
            redo: dict[str, Any] = {"available": True, **log, "capacity_bytes": capacity}
            if capacity and "checkpoint_age_bytes" in log:
                redo["checkpoint_age_pct"] = round(log["checkpoint_age_bytes"] / capacity * 100, 2)
            else:
                redo["checkpoint_age_pct"] = None
            result["redo"] = redo
        else:
            result["redo"] = _unavailable("LOG section not found in SHOW ENGINE INNODB STATUS")
        hll = re.search(r"History list length (\d+)", engine_status)
        result["purge"] = {
            "available": hll is not None,
            "history_list_length": int(hll.group(1)) if hll else None,
        }
    result["innodb_metrics"] = (
        {"available": True, "counters": metrics}
        if metrics is not None
        else _unavailable("information_schema.INNODB_METRICS not readable")
    )
    return result


# ---------------------------------------------------------------------------
# Transaction health: commit/rollback totals, read-write mix and prepared XA branches

TX_INSTRUMENTATION_HINT = (
    "enable the transaction instrument and consumers in performance_schema: "
    "UPDATE performance_schema.setup_instruments SET ENABLED = 'YES', TIMED = 'YES' "
    "WHERE NAME = 'transaction'; UPDATE performance_schema.setup_consumers SET ENABLED = 'YES' "
    "WHERE NAME IN ('global_instrumentation', 'transaction_instrumentation', "
    "'events_transactions_current'); (run by the operator, never by this server)"
)
_XA_PREPARED_ENGINE = re.compile(
    r"^---TRANSACTION\s+\S+,\s+(?:ACTIVE\s+)?\(?PREPARED\)?(?:\s+(\d+)\s+sec)?", re.I | re.M
)


def _tx_counters(status: dict[str, Any]) -> dict[str, Any]:
    commits, rollbacks = int(_num(status.get("Com_commit"))), int(_num(status.get("Com_rollback")))
    total = commits + rollbacks
    return {
        "commits": commits,
        "rollbacks": rollbacks,
        "total": total,
        "rollback_pct": round(rollbacks / total * 100, 2) if total else 0.0,
        "xa": {
            "start": int(_num(status.get("Com_xa_start"))),
            "prepare": int(_num(status.get("Com_xa_prepare"))),
            "commit": int(_num(status.get("Com_xa_commit"))),
            "rollback": int(_num(status.get("Com_xa_rollback"))),
        },
    }


def _tx_prepared_from_engine(engine: Any) -> dict[str, Any] | None:
    if not isinstance(engine, str) or not engine:
        return None
    ages = [int(m.group(1)) for m in _XA_PREPARED_ENGINE.finditer(engine) if m.group(1)]
    count = len(_XA_PREPARED_ENGINE.findall(engine))
    return {
        "available": True,
        "source": "SHOW ENGINE INNODB STATUS",
        "count": count,
        "oldest_seconds": max(ages) if ages else None,
    }


def transaction_health(
    s: Session, status: dict[str, Any] | None, engine: Any = None, perf_schema: Any = None
) -> dict[str, Any]:
    """Commit and rollback totals, read-write against read-only transactions, prepared XA.

    Totals come from the Com_commit / Com_rollback / Com_xa_* status counters (all flavors; they
    count since startup). MySQL 5.7+ adds the read-write and read-only split from
    performance_schema.events_transactions_summary_global_by_event_name and prepared XA branches
    from events_transactions_current (fallback: the TRANSACTIONS section of ``engine``, the
    SHOW ENGINE INNODB STATUS text). Fails soft: when the instrumentation is off the result says
    which setting is needed.
    """
    out: dict[str, Any] = {"source": "status_counters", **_tx_counters(status or {})}
    prepared_fallback = _tx_prepared_from_engine(engine)
    if s.info.is_mariadb or not s.info.at_least(5, 7):
        out["instrumentation"] = {
            "available": False,
            "reason": "performance_schema transaction events need MySQL 5.7 or later",
        }
        out["xa_prepared"] = prepared_fallback or {
            "available": False,
            "reason": "prepared XA branches are not visible on this server",
        }
        return out
    try:
        rows = s.all(
            "SELECT COUNT_STAR AS total, COUNT_READ_WRITE AS `read_write`, "
            "COUNT_READ_ONLY AS read_only "
            "FROM performance_schema.events_transactions_summary_global_by_event_name "
            "WHERE EVENT_NAME = 'transaction'"
        )
    except pymysql.err.MySQLError as exc:
        out["instrumentation"] = {
            "available": False,
            "reason": f"events_transactions_summary_global_by_event_name: {exc.args[-1]}",
        }
        out["xa_prepared"] = prepared_fallback or {
            "available": False,
            "reason": "performance_schema is not readable",
        }
        return out
    row = rows[0] if rows else {}
    seen = int(_num(row.get("total")))
    if seen == 0 and str(perf_schema).upper() in ("0", "OFF"):
        out["instrumentation"] = {
            "available": False,
            "reason": "performance_schema is OFF",
            "setting_needed": "set performance_schema=ON in the server configuration and "
            "restart (done by the operator)",
        }
    elif seen == 0:
        out["instrumentation"] = {
            "available": False,
            "reason": "no transactions were counted; the transaction instrument looks disabled",
            "setting_needed": TX_INSTRUMENTATION_HINT,
        }
    else:
        out["instrumentation"] = {"available": True}
        out["read_write"] = int(_num(row.get("read_write")))
        out["read_only"] = int(_num(row.get("read_only")))
        out["source"] = "performance_schema"
    if seen == 0:
        # the current-transaction consumer is off too, so an empty result would mean nothing
        out["xa_prepared"] = prepared_fallback or {
            "available": False,
            "reason": "transaction instrumentation is off",
        }
        return out
    try:
        cur = s.all(
            "SELECT THREAD_ID AS thread_id, XID_FORMAT_ID AS format_id, "
            "ROUND(TIMER_WAIT / 1000000000000) AS age_seconds "
            "FROM performance_schema.events_transactions_current "
            "WHERE XA_STATE = 'PREPARED' ORDER BY TIMER_WAIT DESC LIMIT 20"
        )
        ages = [int(_num(r.get("age_seconds"))) for r in cur]
        out["xa_prepared"] = {
            "available": True,
            "source": "performance_schema.events_transactions_current",
            "count": len(cur),
            "oldest_seconds": max(ages) if ages else None,
        }
        # a branch whose session disconnected has no row here; the engine status still lists it
        if prepared_fallback and prepared_fallback["count"] > len(cur):
            oldest = [*ages, prepared_fallback["oldest_seconds"] or 0]
            out["xa_prepared"] = {**prepared_fallback, "oldest_seconds": max(oldest)}
    except pymysql.err.MySQLError as exc:
        out["xa_prepared"] = prepared_fallback or {
            "available": False,
            "reason": f"events_transactions_current: {exc.args[-1]}",
        }
    return out


TEMP_TABLESPACE_LIMIT = 20


def temp_tablespace(s: Session, variables: dict[str, Any]) -> dict[str, Any]:
    """Size of ibtmp1 and of the session temporary tablespace pool; fail-soft.

    On MariaDB the size is not read: it reports unavailable with a reason and the file path.
    The session pool exists from MySQL 8.0.13 only."""
    if s.info.is_mariadb:
        return {
            **_unavailable("the size of the temporary tablespace file is not read on MariaDB"),
            "file_path": variables.get("innodb_temp_data_file_path"),
        }
    out: dict[str, Any] = {
        "available": True,
        "file_path": variables.get("innodb_temp_data_file_path"),
    }
    try:
        rows = s.all(
            "SELECT FILE_NAME, TOTAL_EXTENTS * EXTENT_SIZE AS size_bytes "
            "FROM information_schema.FILES WHERE TABLESPACE_NAME = 'innodb_temporary' "
            f"LIMIT {TEMP_TABLESPACE_LIMIT}"
        )
    except pymysql.err.MySQLError as exc:
        return _unavailable(str(exc.args[-1]) if exc.args else str(exc))
    out["files"] = [
        {"file": r.get("FILE_NAME"), "size_bytes": int(_num(r.get("size_bytes")) or 0)}
        for r in rows
    ]
    out["ibtmp_bytes"] = sum(f["size_bytes"] for f in out["files"])
    out["session_pool"] = {"available": False, "reason": "needs MySQL 8.0.13+"}
    if s.info.at_least(8, 0, 13):
        try:
            row = s.one(
                "SELECT COUNT(*) AS spaces, COALESCE(SUM(SIZE), 0) AS size_bytes "
                "FROM information_schema.INNODB_SESSION_TEMP_TABLESPACES"
            )
            out["session_pool"] = {
                "available": True,
                "spaces": int(_num((row or {}).get("spaces")) or 0),
                "size_bytes": int(_num((row or {}).get("size_bytes")) or 0),
            }
        except pymysql.err.MySQLError as exc:
            out["session_pool"] = _unavailable(str(exc.args[-1]) if exc.args else str(exc))
    pool = out["session_pool"].get("size_bytes", 0)
    out["total_bytes"] = out["ibtmp_bytes"] + pool
    return out


def innodb_metrics(
    s: Session,
    status: dict[str, Any] | None = None,
    variables: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Buffer pool, redo/checkpoint, purge, row lock and pending I/O metrics.

    status / variables may be passed by callers that already hold them (health_check).
    """
    if status is None:
        status = s.status(_INNODB_STATUS_NAMES)
    if variables is None or "innodb_max_dirty_pages_pct" not in variables:
        variables = {**(variables or {}), **s.variables(_INNODB_VARIABLE_NAMES)}
    errors: dict[str, str] = {}
    holder: dict[str, Any] = {}

    engine: str | dict[str, Any] | None = None
    try:
        row = s.one("SHOW ENGINE INNODB STATUS")
        engine = (row or {}).get("Status", "") or ""
    except pymysql.err.MySQLError as exc:
        _record(holder, errors, "engine_status", exc)
        engine = holder.get("engine_status")  # unavailable dict when denied, else None

    metrics: dict[str, Any] | None = None
    marks = ",".join(["%s"] * len(_INNODB_METRIC_SUBSYSTEMS))
    # MySQL has STATUS = 'enabled'; MariaDB has a numeric ENABLED column instead.
    enabled = "ENABLED = 1" if s.info.is_mariadb else "STATUS = 'enabled'"
    try:
        rows = s.all(
            "SELECT NAME, SUBSYSTEM, `COUNT` AS cnt FROM information_schema.INNODB_METRICS "
            f"WHERE {enabled} AND SUBSYSTEM IN ({marks}) ORDER BY SUBSYSTEM, NAME LIMIT 200",
            list(_INNODB_METRIC_SUBSYSTEMS),
        )
        metrics = {r["NAME"]: r["cnt"] for r in rows}
    except pymysql.err.MySQLError as exc:
        if not (exc.args and exc.args[0] in (*_ACCESS_DENIED, 1146, 1109)):
            errors["innodb_metrics"] = str(exc.args[-1]) if exc.args else str(exc)

    result = summarize_innodb(status, variables, engine, metrics)
    result["flavor"] = s.info.flavor
    try:
        result["transactions"] = transaction_health(
            s, status, engine, variables.get("performance_schema")
        )
    except pymysql.err.MySQLError as exc:
        errors["transactions"] = str(exc.args[-1]) if exc.args else str(exc)
    result["temp_tablespace"] = temp_tablespace(s, variables)
    if errors:
        result["errors"] = errors
    return result
