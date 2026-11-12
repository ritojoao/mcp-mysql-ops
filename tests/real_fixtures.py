"""Record and replay the SQL a tool sends to a real server.

``RecordingSession`` wraps a live Session and logs every statement (sql, args, rows or error).
``scrub`` removes secrets, hostnames and SQL literals from that log. ``ReplaySession`` answers a
tool from the log, so the tool runs against the exact rows a real MySQL 8.4 or MariaDB 11.8
returned, without a server. scripts/record-fixtures.sh produces the files under
tests/fixtures/real/<flavor>/; see tests/test_real_fixtures.py for how they are used.
"""

from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from collections.abc import Sequence
from typing import Any

import pymysql

from mcp_mysql_ops.collectors._common import redact_sql
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.db import Session, check_read_only, to_jsonable

FORMAT_VERSION = 1
REDACTED = "<redacted>"
REDACTED_HOST = "redacted.invalid"
SQL_KEYS = frozenset(
    {
        "query",
        "sql_text",
        "digest_text",
        "sample",
        "info",
        "argument",
        "statement",
        "waiting_query",
        "blocking_query",
        "trx_query",
        "sample_query",
        "query_sample_text",
        "sql",
    }
)
SECRET_KEY = re.compile(r"password|authentication_string|secret|token|uuid|private", re.I)
HOST_KEY = re.compile(r"host|^definer$|^current_user$", re.I)
SENSITIVE_VARIABLES = frozenset(
    {
        "hostname",
        "report_host",
        "server_uuid",
        "datadir",
        "basedir",
        "socket",
        "pid_file",
        "tmpdir",
        "log_error",
        "general_log_file",
        "slow_query_log_file",
        "relay_log",
        "log_bin_basename",
        "log_bin_index",
        "innodb_data_home_dir",
        "secure_file_priv",
        "init_connect",
    }
)
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_CONTAINER = re.compile(r"prova-mysql-ops[\w-]*|root-test-only|repl-test-only|monitor-test-only")


def normalize_sql(sql: str) -> str:
    return " ".join(sql.split())


def _key(kind: str, sql: str, args: Any) -> str:
    return json.dumps([kind, normalize_sql(sql), to_jsonable_args(args)], default=str)


def to_jsonable_args(args: Any) -> Any:
    if args is None:
        return None
    return [to_jsonable(a) for a in args]


class RecordingSession(Session):
    """A live Session that also keeps every statement and its result (or error)."""

    def __init__(self, conn: Any, info: ServerInfo, backend: Session | None = None):
        super().__init__(conn, info)
        self.backend = backend  # tests: run statements on a scripted Session instead of conn
        self.log: list[dict[str, Any]] = []

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        try:
            rows = (self.backend or super()).all(sql, args)
        except pymysql.err.MySQLError as exc:
            self.log.append(_error_entry("all", sql, args, exc))
            raise
        self.log.append(
            {"kind": "all", "sql": normalize_sql(sql), "args": to_jsonable_args(args), "rows": rows}
        )
        return rows

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        try:
            value = (self.backend or super()).scalar(sql, args)
        except pymysql.err.MySQLError as exc:
            self.log.append(_error_entry("scalar", sql, args, exc))
            raise
        self.log.append(
            {
                "kind": "scalar",
                "sql": normalize_sql(sql),
                "args": to_jsonable_args(args),
                "value": value,
            }
        )
        return value


def _error_entry(kind: str, sql: str, args: Any, exc: BaseException) -> dict[str, Any]:
    return {
        "kind": kind,
        "sql": normalize_sql(sql),
        "args": to_jsonable_args(args),
        "error": {"class": type(exc).__name__, "args": [str(a) for a in exc.args]},
    }


def _scrub_text(value: str) -> str:
    return _CONTAINER.sub(REDACTED_HOST, _IPV4.sub("0.0.0.0", value))


def _scrub_cell(key: str, value: Any) -> Any:
    if not isinstance(value, str) or value == "":
        return value
    low = key.lower()
    if SECRET_KEY.search(low):
        return REDACTED
    if low in SQL_KEYS:
        return _scrub_text(redact_sql(value) or "")
    if HOST_KEY.search(low) and value not in ("%", "localhost"):
        return REDACTED_HOST
    return _scrub_text(value)


def scrub_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        name = str(row.get("Variable_name", row.get("VARIABLE_NAME", ""))).lower()
        clean = {}
        for k, v in row.items():
            if name in SENSITIVE_VARIABLES and k.lower() in ("value", "variable_value"):
                clean[k] = REDACTED
            else:
                clean[k] = _scrub_cell(k, v)
        out.append(clean)
    return out


def scrub(log: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The recorded statements with secrets, hostnames and SQL literals removed."""
    out = []
    for e in log:
        e = dict(e)
        if "rows" in e:
            e["rows"] = scrub_rows(e["rows"])
        if isinstance(e.get("value"), str):
            e["value"] = _scrub_text(e["value"])
        if e.get("args"):
            e["args"] = [_scrub_text(a) if isinstance(a, str) else a for a in e["args"]]
        if "error" in e:
            e["error"] = {
                "class": e["error"]["class"],
                "args": [_scrub_text(a) for a in e["error"]["args"]],
            }
        out.append(e)
    return out


class ReplaySession(Session):
    """Answers each statement from a recorded log; an unrecorded statement returns no rows.

    The same (sql, args) can be recorded several times: answers come back in recorded order and
    the last one repeats. ``unrecorded`` lists what was asked but never recorded.
    """

    def __init__(self, info: ServerInfo, log: list[dict[str, Any]]):
        super().__init__(None, info)  # type: ignore[arg-type]
        self.conn = self  # tools call s.conn.select_db(...)
        self._answers: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        for e in log:
            self._answers[_key(e["kind"], e["sql"], e.get("args"))].append(e)
        self.unrecorded: list[str] = []

    def select_db(self, name: str) -> None:
        return None

    def try_set(self, sql: str | None) -> bool:
        return False

    def _next(self, kind: str, sql: str, args: Any, track: bool = True) -> dict[str, Any] | None:
        check_read_only(sql)
        queue = self._answers.get(_key(kind, sql, args))
        if not queue:
            if track:
                self.unrecorded.append(normalize_sql(sql))
            return None
        entry = queue[0]
        if len(queue) > 1:
            queue.popleft()
        if "error" in entry:
            cls = getattr(pymysql.err, entry["error"]["class"], pymysql.err.OperationalError)
            raise cls(*[_maybe_int(a) for a in entry["error"]["args"]])
        return entry

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        entry = self._next("all", sql, args, track=False)
        if entry is None:
            entry = self._next("scalar", sql, args)  # same statement recorded as a scalar
            return [] if entry is None else [{"v": entry["value"]}]
        return [dict(r) for r in entry["rows"]]

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        entry = self._next("scalar", sql, args)
        return None if entry is None else entry["value"]


def _maybe_int(text: str) -> Any:
    return int(text) if re.fullmatch(r"\d+", text) else text


def dump(path: Any, label: str, info: ServerInfo, log: list[dict[str, Any]], **extra: Any) -> None:
    doc = {
        "format": FORMAT_VERSION,
        "label": label,
        "server": {"flavor": info.flavor, "version": list(info.version), "raw": info.raw},
        **extra,
        "queries": log,
    }
    path.write_text(json.dumps(doc, indent=1, sort_keys=True, default=str) + "\n", encoding="utf-8")


def load(path: Any) -> tuple[dict[str, Any], ServerInfo, list[dict[str, Any]]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    srv = doc["server"]
    info = ServerInfo(srv["flavor"], tuple(srv["version"]), srv["raw"])
    return doc, info, doc["queries"]
