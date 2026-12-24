"""Replication, binlog, applier, GTID and cluster collectors (moved verbatim from tools.py)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

import pymysql

from ..compat import ServerInfo, normalize_replication_key
from ..db import ConfigError, Session, validate_heartbeat_table
from ..rules._core import make_finding
from ._common import _ACCESS_DENIED, _num, _rd, _record, _unavailable, clamp, fmt_bytes
from .gtid_housekeeping import clone_status, gtid_executed_table

# ---------------------------------------------------------------------------
# Replication


REPLICA_SUMMARY_KEYS = (
    "Channel_Name",
    "Connection_name",
    "Source_Host",
    "Source_Port",
    "Source_Server_Id",
    "Replica_IO_Running",
    "Replica_SQL_Running",
    "Seconds_Behind_Source",
    "Last_IO_Errno",
    "Last_IO_Error",
    "Last_SQL_Errno",
    "Last_SQL_Error",
    "Source_Log_File",
    "Read_Source_Log_Pos",
    "Relay_Source_Log_File",
    "Exec_Source_Log_Pos",
    "Auto_Position",
    "Using_Gtid",
    "Retrieved_Gtid_Set",
    "Executed_Gtid_Set",
    "Gtid_IO_Pos",
    "SQL_Delay",
    "Replica_SQL_Running_State",
)


def normalize_replica_row(row: dict[str, Any]) -> dict[str, Any]:
    full = {normalize_replication_key(k): v for k, v in row.items()}
    summary = {k: full[k] for k in REPLICA_SUMMARY_KEYS if k in full}
    io = full.get("Replica_IO_Running")
    sql = full.get("Replica_SQL_Running")
    lag = full.get("Seconds_Behind_Source")
    if io == "Yes" and sql == "Yes":
        health = "running"
    elif io == "Connecting" and sql == "Yes":
        health = "connecting"
    else:
        health = "broken"
    # MySQL names it Channel_Name, MariaDB multi-source Connection_name ('' = default connection).
    summary["channel"] = full.get("Channel_Name") or full.get("Connection_name") or ""
    summary["health"] = health
    summary["lag_seconds"] = int(lag) if lag not in (None, "") else None
    return {"summary": summary, "raw": full}


# Server error messages quote row values and whole statements (applier errors, error log).
_MSG_STATEMENT = re.compile(r"\b(Query|Statement|SQL):\s*(?=\S)", re.I)
_MSG_QUERY_ID = re.compile(r"(\bquery id \d+[^\n]*\n).+", re.S)  # InnoDB transaction dumps
_MSG_RECORD = re.compile(r"\b(asc) .*?;;|\b(hex) [0-9a-f]+", re.S)  # InnoDB record dumps
_MSG_TAIL_CODE = re.compile(r",? ?(?:Internal MariaDB )?[Ee]rror_code: (?:MY-)?\d+$")
_MSG_MASKED = "\x00"  # a value already masked; printed as ?
# messages that wrap another server message in quotes: the inner text is scrubbed on its own
_MSG_WRAPPER = re.compile(
    r"(?P<head>\bError (?:executing row event: )?'|(?P<binlog>\bfrom binary log: ')|\breported: ')"
    r"(?P<inner>.*)(?P<tail>'(?= on query\b|, Error_code\b|, Internal MariaDB error code\b|\s*$"
    r"|(?(binlog)[,;] the first event\b|(?!))).*)",
    re.S,
)
# a value with a known end: mask greedily, so apostrophes inside the value stay masked
_MSG_VALUES = (
    (re.compile(r"(\bDuplicate entry ').*(?=' for key\b)", re.S), "\\1\x00"),
    (re.compile(r"(\bvalue: ').*(?=' for column\b)", re.S), "\\1\x00"),
    (re.compile(r"(\bnear ').*(?=' at line\b)", re.S), "\\1\x00"),
    (re.compile(r"(\bDuplicate entry '(?!\x00' for key\b)).+", re.S), "\\1\x00'"),
    (re.compile(r"(\bnear '(?!\x00' at line\b)).+", re.S), "\\1\x00'"),
    (re.compile(r'".*"', re.S), '"?"'),
)
# a quoted identifier: an object, account or transaction name, kept in the message
_MSG_NAME_BEFORE = re.compile(
    r"(?:\b(?:table|database|db|schema|column|key|name|index|constraint|user|host|master|source"
    r"|transaction|channel|plugin|engine|event|type|record in|log|file)\b:?\s{0,3}|@)$",
    re.I,
)
_MSG_LOG_BEFORE = re.compile(r"\bread from\s{0,3}$", re.I)
_MSG_LOG_NAME = re.compile(r"'[\w$.@:%#/\-]{0,200}\.\d{6,10}'(?![\w'])")  # binlog.000001
_MSG_LOOKBEHIND = 80  # longest text the *_BEFORE patterns need; keeps the scan linear
# GTID sets in the "purged required binary logs" message: uuid[:tag]:interval lists, no row data
_MSG_GTID_BEFORE = re.compile(
    r"\b(?:GTID set sent by the \w+ is|missing transactions are)\s{0,3}$", re.I
)
_MSG_GTID_SET = re.compile(
    r"'(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    r"(?::(?:[a-z_][a-z0-9_]{0,31}:)?\d+(?:-\d+)?)+(?:[,\s]+|(?=')))*'",  # one way to match: linear
    re.I,
)
_MSG_NAME = re.compile(r"'[\w$.@:%#/\-]{0,200}'(?![\w'])")
_MSG_QUOTE = re.compile(r"(?<![^\W\d_])'|'(?![^\W\d_])")  # not the apostrophe of "doesn't"


def _kept_quote(text: str, start: int) -> int | None:
    """End of the quoted identifier, log name or GTID set that opens at ``start``, else None."""
    before = text[max(0, start - _MSG_LOOKBEHIND) : start]
    for value, context in (
        (_MSG_NAME, _MSG_NAME_BEFORE),
        (_MSG_LOG_NAME, _MSG_LOG_BEFORE),
        (_MSG_GTID_SET, _MSG_GTID_BEFORE),
    ):
        found = value.match(text, start)
        if found and context.search(before):
            return found.end()
    return None


def _outside_value(text: str, end: int) -> bool:
    """True when no quoted value is open at ``end``: a row value can imitate a wrapper."""
    pos = 0
    while (m := _MSG_QUOTE.search(text, pos, end)) is not None:
        kept = _kept_quote(text, m.start())
        if kept is None or kept > end:
            return False
        pos = kept
    return '"' not in text[:end]


def _mask_quoted(text: str) -> str:
    """Mask quoted text that is not an identifier; fails closed (to the last quote or the end)."""
    pos = 0
    while (m := _MSG_QUOTE.search(text, pos)) is not None:
        start = m.start()
        if text.startswith(f"'{_MSG_MASKED}'", start):
            pos = start + 3
            continue
        kept = _kept_quote(text, start)
        if kept is not None:
            pos = kept
            continue
        quotes = [q.start() for q in _MSG_QUOTE.finditer(text, start + 1)]
        # a last quote after a space opens a value that never closes: mask to the end
        if not quotes or text[quotes[-1] - 1] in " (=":
            return text[:start] + "'?'"
        return text[:start] + "'?'" + text[quotes[-1] + 1 :]
    return text


def _scrub_body(text: str) -> str:
    wrapped = _MSG_WRAPPER.search(text)
    if wrapped and _outside_value(text, wrapped.start()):
        return (
            _scrub_body(text[: wrapped.start()])
            + wrapped["head"]
            + _scrub_body(wrapped["inner"])
            + wrapped["tail"][0]
            + _scrub_body(wrapped["tail"][1:])
        )
    for pattern, repl in _MSG_VALUES:
        text = pattern.sub(repl, text)
    return _mask_quoted(text)


def scrub_message(text: str) -> str:
    """A server error message without statement text or quoted values (pure).

    ``redact_sql`` does not work here: the message is not SQL and its quotes nest. Everything
    after ``Query:`` is dropped; quoted text is kept only where it names an object.
    """
    tail = ""
    cut = _MSG_STATEMENT.search(text)
    if cut:
        code = _MSG_TAIL_CODE.search(text.rstrip(), cut.end())
        tail = f"{cut.group(1)}: [redacted]{code.group(0) if code else ''}"
        text = text[: cut.start()]
    text = text.replace(_MSG_MASKED, "")
    text = _MSG_QUERY_ID.sub(r"\1[redacted]", text)
    text = _MSG_RECORD.sub(lambda m: f"{m[1]} ?;;" if m[1] else f"{m[2]} ?", text)
    return _scrub_body(text).replace(_MSG_MASKED, "?") + tail


def scrub_rows(s: Session, rows: Sequence[dict[str, Any]], *keys: str) -> None:
    """``scrub_message`` on ``keys`` of each row, unless MYSQL_REDACT_SQL=false."""
    if not getattr(s, "redact_sql", True):
        return
    for row in rows:
        for key in keys:
            if isinstance(row.get(key), str):
                row[key] = scrub_message(row[key])


_APPLIER_CONNECTION = """
    SELECT c.CHANNEL_NAME AS channel, c.SERVICE_STATE AS service_state,
           c.LAST_ERROR_NUMBER AS last_error_number, c.LAST_ERROR_MESSAGE AS last_error_message,
           c.LAST_ERROR_TIMESTAMP AS last_error_timestamp,
           c.RECEIVED_TRANSACTION_SET AS received_gtid_set,
           GTID_SUBTRACT(c.RECEIVED_TRANSACTION_SET, @@GLOBAL.gtid_executed) AS queued_gtid_set
    FROM performance_schema.replication_connection_status c
    ORDER BY c.CHANNEL_NAME"""

_APPLIER_COORDINATOR = """
    SELECT CHANNEL_NAME AS channel, SERVICE_STATE AS service_state,
           LAST_ERROR_NUMBER AS last_error_number, LAST_ERROR_MESSAGE AS last_error_message,
           LAST_ERROR_TIMESTAMP AS last_error_timestamp
    FROM performance_schema.replication_applier_status_by_coordinator
    ORDER BY CHANNEL_NAME"""

_APPLIER_WORKERS = """
    SELECT CHANNEL_NAME AS channel, WORKER_ID AS worker_id, SERVICE_STATE AS service_state,
           LAST_ERROR_NUMBER AS last_error_number, LAST_ERROR_MESSAGE AS last_error_message,
           LAST_ERROR_TIMESTAMP AS last_error_timestamp,
           LAST_APPLIED_TRANSACTION AS last_applied_transaction,
           APPLYING_TRANSACTION AS applying_transaction,
           TIMESTAMPDIFF(MICROSECOND, LAST_APPLIED_TRANSACTION_ORIGINAL_COMMIT_TIMESTAMP,
                         LAST_APPLIED_TRANSACTION_END_APPLY_TIMESTAMP) / 1000000 AS lag_seconds
    FROM performance_schema.replication_applier_status_by_worker
    ORDER BY CHANNEL_NAME, WORKER_ID"""


def _worker_error(row: dict[str, Any]) -> bool:
    return _num(row.get("last_error_number")) != 0 or bool(row.get("last_error_message"))


def applier_status(s: Session) -> dict[str, Any]:
    """Per-channel connection, coordinator and per-worker applier state (MySQL 8.0+)."""
    by_channel: dict[str, dict[str, Any]] = {}

    def entry(name: str) -> dict[str, Any]:
        return by_channel.setdefault(
            name,
            {"channel": name, "connection": None, "coordinator": None, "workers": []},
        )

    def rows(sql: str) -> list[dict[str, Any]]:
        out = s.all(sql)
        scrub_rows(s, out, "last_error_message")
        return out

    for r in rows(_APPLIER_CONNECTION):
        conn = {k: v for k, v in r.items() if k != "channel"}
        for key in ("received_gtid_set", "queued_gtid_set"):
            if isinstance(conn.get(key), str) and len(conn[key]) > 500:
                conn[key] = conn[key][:500] + "..."
        entry(r["channel"])["connection"] = conn
    for r in rows(_APPLIER_COORDINATOR):
        entry(r["channel"])["coordinator"] = {k: v for k, v in r.items() if k != "channel"}
    for r in rows(_APPLIER_WORKERS):
        worker = {k: v for k, v in r.items() if k != "channel"}
        if worker.get("lag_seconds") is not None:
            worker["lag_seconds"] = round(_num(worker["lag_seconds"]), 3)
        entry(r["channel"])["workers"].append(worker)

    channels = []
    for name in sorted(by_channel):
        ch = by_channel[name]
        lags = [w["lag_seconds"] for w in ch["workers"] if w.get("lag_seconds") is not None]
        ch["lag_seconds"] = max(lags) if lags else None
        ch["applying"] = any(w.get("applying_transaction") for w in ch["workers"])
        ch["has_worker_error"] = any(_worker_error(w) for w in ch["workers"])
        channels.append(ch)
    return {"available": True, "channels": channels}


_NO_BINLOG = 1381  # ER_NO_BINARY_LOGGING


def summarize_binlog_files(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """File count, total size, largest/oldest/current file from SHOW BINARY LOGS rows. Pure."""
    files: list[dict[str, Any]] = []
    for r in rows:
        low = {str(k).lower(): v for k, v in r.items()}
        files.append({"name": low.get("log_name"), "bytes": int(_num(low.get("file_size")))})

    def entry(f: dict[str, Any] | None) -> dict[str, Any] | None:
        return {**f, "size": fmt_bytes(f["bytes"])} if f else None

    total = sum(int(f["bytes"]) for f in files)
    return {
        "available": True,
        "statement": "SHOW BINARY LOGS",
        "count": len(files),
        "total_bytes": total,
        "total": fmt_bytes(total),
        "largest": entry(max(files, key=lambda f: int(f["bytes"]), default=None)),
        "oldest": entry(files[0] if files else None),
        "current": entry(files[-1] if files else None),
    }


def binlog_files(s: Session) -> dict[str, Any]:
    """Binary log disk usage. Needs REPLICATION CLIENT (or BINLOG MONITOR on MariaDB)."""
    return summarize_binlog_files(s.all("SHOW BINARY LOGS"))


HEARTBEAT_NOTE = (
    "pt-heartbeat compatible: MAX(ts) per source server_id against UTC_TIMESTAMP(6) of this "
    "server (timestamps are read as UTC, the pt-heartbeat default). Unlike Seconds_Behind_Source "
    "it stays meaningful on chained, idle and multi-threaded replicas."
)


def heartbeat_status(s: Session, table: str) -> dict[str, Any]:
    """Lag per source server_id from a pt-heartbeat table (fail-soft handling is the caller's).

    ``table`` is validated against schema.table and backtick-quoted; it is the only identifier
    ever interpolated into SQL anywhere in this server.
    """
    checked = validate_heartbeat_table(table)
    if checked is None:
        raise ConfigError("MYSQL_HEARTBEAT_TABLE is empty")
    schema, name = checked.split(".")
    rows = s.all(
        "SELECT server_id AS server_id, "
        "TIMESTAMPDIFF(MICROSECOND, CAST(MAX(ts) AS DATETIME(6)), UTC_TIMESTAMP(6)) / 1000000 "
        f"AS heartbeat_lag_seconds FROM `{schema}`.`{name}` "
        "GROUP BY server_id ORDER BY server_id LIMIT 100"
    )
    out: list[dict[str, Any]] = []
    for r in rows:
        lag = _float_or_none(r.get("heartbeat_lag_seconds"))
        out.append(
            {
                "server_id": r.get("server_id"),
                "lag_seconds": round(max(lag, 0.0), 3) if lag is not None else None,
            }
        )
    note = HEARTBEAT_NOTE
    if not out:
        note += " The table has no rows: pt-heartbeat is not updating it."
    return {"table": checked, "rows": out, "note": note}


# Cover both MySQL 8.0.26+ source/replica names and legacy master/slave names (MariaDB too).
SEMI_SYNC_VARIABLES = (
    "rpl_semi_sync_source_enabled",
    "rpl_semi_sync_master_enabled",
    "rpl_semi_sync_source_timeout",
    "rpl_semi_sync_master_timeout",
    "rpl_semi_sync_source_wait_point",
    "rpl_semi_sync_master_wait_point",
    "rpl_semi_sync_source_wait_for_replica_count",
    "rpl_semi_sync_master_wait_for_slave_count",
    "rpl_semi_sync_replica_enabled",
    "rpl_semi_sync_slave_enabled",
)
SEMI_SYNC_STATUS_SQL = "SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'"


def _first_of(table: dict[str, Any], *names: str) -> Any:
    for n in names:
        if table.get(n) not in (None, ""):
            return table[n]
    return None


def _on(value: Any) -> bool:
    return str(value).strip().upper() in ("ON", "1", "YES", "TRUE")


def _int_or_none(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def build_semi_sync(variables: dict[str, Any], status: dict[str, Any]) -> dict[str, Any]:
    """The ``semi_sync`` block from variables and ``Rpl_semi_sync%`` counters. Pure.

    ``enabled`` is false when the plugin is not loaded (no variable, no counter).
    """
    var = {str(k).lower(): v for k, v in variables.items()}
    st = {str(k).lower(): v for k, v in status.items() if str(k).lower().startswith("rpl_semi")}
    enabled_raw = _first_of(var, "rpl_semi_sync_source_enabled", "rpl_semi_sync_master_enabled")
    replica_raw = _first_of(var, "rpl_semi_sync_replica_enabled", "rpl_semi_sync_slave_enabled")
    out: dict[str, Any] = {
        "plugin_loaded": enabled_raw is not None or replica_raw is not None or bool(st),
        "enabled": enabled_raw is not None and _on(enabled_raw),
        "replica_enabled": replica_raw is not None and _on(replica_raw),
    }
    status_raw = _first_of(st, "rpl_semi_sync_source_status", "rpl_semi_sync_master_status")
    out["status"] = None if status_raw is None else ("ON" if _on(status_raw) else "OFF")
    out["clients"] = _int_or_none(
        _first_of(st, "rpl_semi_sync_source_clients", "rpl_semi_sync_master_clients")
    )
    out["yes_tx"] = _int_or_none(
        _first_of(st, "rpl_semi_sync_source_yes_tx", "rpl_semi_sync_master_yes_tx")
    )
    out["no_tx"] = _int_or_none(
        _first_of(st, "rpl_semi_sync_source_no_tx", "rpl_semi_sync_master_no_tx")
    )
    out["timeout_ms"] = _int_or_none(
        _first_of(var, "rpl_semi_sync_source_timeout", "rpl_semi_sync_master_timeout")
    )
    wp = _first_of(var, "rpl_semi_sync_source_wait_point", "rpl_semi_sync_master_wait_point")
    out["wait_point"] = None if wp is None else str(wp).upper()
    out["wait_for_count"] = _int_or_none(
        _first_of(
            var,
            "rpl_semi_sync_source_wait_for_replica_count",
            "rpl_semi_sync_master_wait_for_slave_count",
        )
    )
    return out


def semi_sync_status(s: Session, variables: dict[str, Any]) -> dict[str, Any]:
    """Semi-sync health from one fixed SHOW GLOBAL STATUS LIKE; no plugin gives enabled false."""
    rows = s.all(SEMI_SYNC_STATUS_SQL)
    status = {r["Variable_name"]: r["Value"] for r in rows}
    return build_semi_sync(variables, status)


def relay_status(channels: Sequence[dict[str, Any]], variables: dict[str, Any]) -> dict[str, Any]:
    """Relay log space and applier backlog per channel, from SHOW REPLICA STATUS plus variables.

    ``channels`` are ``normalize_replica_row`` results (raw column names already normalised, so
    MySQL ``Source``/``Replica`` and MariaDB ``Master``/``Slave`` names read the same). Pure.
    ``sql_behind_bytes`` is the I/O thread read position minus the SQL thread execute position and
    is only given when both refer to the same source binlog file (otherwise None).
    """
    limit = _int_or_none(variables.get("relay_log_space_limit"))
    purge_raw = variables.get("relay_log_purge")
    out_channels: list[dict[str, Any]] = []
    for ch in channels:
        raw = ch["raw"]
        space = _int_or_none(raw.get("Relay_Log_Space"))
        read_pos = _int_or_none(raw.get("Read_Source_Log_Pos"))
        exec_pos = _int_or_none(raw.get("Exec_Source_Log_Pos"))
        read_file = raw.get("Source_Log_File")
        exec_file = raw.get("Relay_Source_Log_File")
        behind: int | None = None
        if read_file and read_file == exec_file and read_pos is not None and exec_pos is not None:
            behind = max(read_pos - exec_pos, 0)
        out_channels.append(
            {
                "channel": ch["summary"]["channel"],
                "relay_log_space": space,
                "relay_log_space_pct": (
                    round(space * 100 / limit, 1) if space is not None and limit else None
                ),
                "read_file": read_file,
                "read_pos": read_pos,
                "exec_file": exec_file,
                "exec_pos": exec_pos,
                "sql_behind_bytes": behind,
                "sql_behind": fmt_bytes(behind),
            }
        )
    return {
        "relay_log_space_limit": limit,
        "relay_log_purge": None if purge_raw in (None, "") else _on(purge_raw),
        "channels": out_channels,
    }


def replication_status(s: Session, include_raw: bool = False) -> dict[str, Any]:
    result: dict[str, Any] = {"flavor": s.info.flavor, "version": s.info.version_str}
    errors: dict[str, str] = {}
    all_channels: list[dict[str, Any]] = []

    try:
        used, rows = s.first_supported(s.info.replica_status_sql())
        channels = [normalize_replica_row(r) for r in rows]
        for c in channels:
            keys = ("Last_Error", "Last_IO_Error", "Last_SQL_Error")
            scrub_rows(s, (c["summary"], c["raw"]), *keys)
        all_channels = channels
        result["replica"] = {
            "statement": used,
            "is_replica": bool(channels),
            "channels": [c if include_raw else c["summary"] for c in channels],
        }
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "replica", exc)

    channels = (result.get("replica") or {}).get("channels") or []
    if channels and s.info.has_applier_tables:
        try:
            result["appliers"] = applier_status(s)
        except pymysql.err.MySQLError as exc:
            _record(result, errors, "appliers", exc)

    try:
        used, rows = s.first_supported(s.info.binlog_status_sql())
        result["binlog"] = {"statement": used, "status": rows[0] if rows else None}
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "binlog", exc)

    try:
        used, rows = s.first_supported(s.info.replica_hosts_sql())
        result["connected_replicas"] = {
            "statement": used,
            "replicas": [{normalize_replication_key(k): v for k, v in r.items()} for r in rows],
        }
    except pymysql.err.MySQLError as exc:
        # SHOW REPLICAS needs REPLICATION SLAVE, which a monitor account should not hold.
        _record(result, errors, "connected_replicas", exc)

    try:
        result["binlog_files"] = binlog_files(s)
    except pymysql.err.MySQLError as exc:
        if exc.args and exc.args[0] == _NO_BINLOG:
            result["binlog_files"] = {
                "available": False,
                "log_bin": False,
                "reason": "binary logging is disabled (log_bin = OFF)",
            }
        else:
            _record(result, errors, "binlog_files", exc)

    result["variables"] = s.variables(
        [
            "innodb_buffer_pool_size",
            "binlog_expire_logs_seconds",
            "expire_logs_days",
            "binlog_expire_logs_auto_purge",
            "server_id",
            "read_only",
            "super_read_only",
            "log_bin",
            "binlog_format",
            "gtid_mode",
            "gtid_strict_mode",
            "gtid_executed",
            "gtid_executed_compression_period",
            "gtid_current_pos",
            "sync_binlog",
            "innodb_flush_log_at_trx_commit",
            *SEMI_SYNC_VARIABLES,
            "server_uuid",
            "gtid_slave_pos",
            "gtid_binlog_pos",
            "gtid_binlog_state",
            "relay_log_recovery",
            "relay_log_purge",
            "relay_log_space_limit",
            "binlog_row_image",
            "log_replica_updates",
            "log_slave_updates",
            "replica_parallel_workers",
            "slave_parallel_workers",
            "replica_preserve_commit_order",
            "slave_preserve_commit_order",
            *FILTER_VARIABLES,
        ]
    )
    try:
        raw_rows = [c["raw"] for c in all_channels]
        bstatus = (result.get("binlog") or {}).get("status")
        result["filters"] = replication_filters(
            s, raw_rows, result["variables"], bstatus if isinstance(bstatus, dict) else None
        )
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "filters", exc)
    if all_channels:
        result["relay"] = relay_status(all_channels, result["variables"])
    result["gtid"] = gtid_status(s.info, all_channels, result["variables"])
    try:
        housekeeping = gtid_executed_table(s, result["variables"])
        if housekeeping is not None:
            result["gtid_housekeeping"] = housekeeping
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "gtid_housekeeping", exc)
    try:
        clone = clone_status(s)
        if clone is not None:
            result["clone"] = clone
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "clone", exc)
    try:
        result["semi_sync"] = semi_sync_status(s, result["variables"])
    except pymysql.err.MySQLError as exc:
        _record(result, errors, "semi_sync", exc)
    hb_table = getattr(s, "heartbeat_table", None)
    if hb_table:
        try:
            result["heartbeat"] = heartbeat_status(s, hb_table)
        except (pymysql.err.MySQLError, ConfigError) as exc:
            # missing table, no privilege or bad ts column: reported, never fatal
            errors["heartbeat"] = f"{hb_table}: {exc.args[-1] if exc.args else exc}"
    if errors:
        result["errors"] = errors
    return result


# ---------------------------------------------------------------------------
# Replication and binlog filters

FILTER_VARIABLES = (
    "replicate_do_db",
    "replicate_ignore_db",
    "replicate_do_table",
    "replicate_ignore_table",
    "replicate_wild_do_table",
    "replicate_wild_ignore_table",
    "replicate_rewrite_db",
    "binlog_do_db",
    "binlog_ignore_db",
)
_FILTER_COLUMNS = {
    "Replicate_Do_DB": "replicate_do_db",
    "Replicate_Ignore_DB": "replicate_ignore_db",
    "Replicate_Do_Table": "replicate_do_table",
    "Replicate_Ignore_Table": "replicate_ignore_table",
    "Replicate_Wild_Do_Table": "replicate_wild_do_table",
    "Replicate_Wild_Ignore_Table": "replicate_wild_ignore_table",
    "Replicate_Rewrite_DB": "replicate_rewrite_db",
}
_BINLOG_COLUMNS = {"Binlog_Do_DB": "binlog_do_db", "Binlog_Ignore_DB": "binlog_ignore_db"}
APPLIER_FILTERS_LIMIT = 200


def _filter_items(value: Any) -> list[str]:
    if value is None:
        return []
    return [p.strip() for p in str(value).split(",") if p.strip()]


def filter_values(
    replica_rows: Sequence[dict[str, Any]],
    variables: dict[str, Any],
    binlog_row: dict[str, Any] | None = None,
) -> dict[str, str]:
    """The nine filter settings as comma-joined strings ('' = none), merged over every replica
    channel, the server variables (MariaDB, and MySQL where exposed) and the binary log status
    row (Binlog_Do_DB, Binlog_Ignore_DB). Pure."""
    found: dict[str, list[str]] = {n: [] for n in FILTER_VARIABLES}
    for row in replica_rows:
        for col, name in _FILTER_COLUMNS.items():
            if name == "replicate_rewrite_db":
                raw = str(row.get(col) or "").strip()
                if raw:
                    found[name].append(raw)
            else:
                found[name] += _filter_items(row.get(col))
    for name in FILTER_VARIABLES:
        if name == "replicate_rewrite_db":
            raw = str(variables.get(name) or "").strip()
            if raw:
                found[name].append(raw)
        else:
            found[name] += _filter_items(variables.get(name))
    for col, name in _BINLOG_COLUMNS.items():
        found[name] += _filter_items((binlog_row or {}).get(col))
    return {n: ",".join(dict.fromkeys(v)) for n, v in found.items()}


def binlog_status_row(s: Session) -> dict[str, Any] | None:
    """First row of SHOW BINARY LOG STATUS / SHOW MASTER STATUS; None when unreadable or the
    binary log is off. Never raises a database error."""
    try:
        _, rows = s.first_supported(s.info.binlog_status_sql())
    except pymysql.err.MySQLError:
        return None
    return rows[0] if rows else None


def replication_filters(
    s: Session,
    replica_rows: Sequence[dict[str, Any]],
    variables: dict[str, Any],
    binlog_row: dict[str, Any] | None,
) -> dict[str, Any]:
    """Replica and binlog filters, bounded and fail-soft, with the findings they raise."""
    from ..rules.replication import filter_findings

    values = filter_values(replica_rows, variables, binlog_row)
    channels = []
    for row in replica_rows:
        item = {
            name: (_filter_items(row.get(col)) if name != "replicate_rewrite_db" else row.get(col))
            for col, name in _FILTER_COLUMNS.items()
        }
        if any(item.values()):
            name = row.get("Channel_Name") or row.get("Connection_name") or ""
            channels.append({"channel": name, **{k: v for k, v in item.items() if v}})
    out: dict[str, Any] = {
        "configured": any(values.values()),
        "values": values,
        "channels": channels,
        "binlog": {
            "binlog_do_db": _filter_items(values["binlog_do_db"]),
            "binlog_ignore_db": _filter_items(values["binlog_ignore_db"]),
            "available": binlog_row is not None,
            **(
                {}
                if binlog_row is not None
                else {"reason": "binary log status unreadable or the binary log is off"}
            ),
        },
    }
    if s.info.has_applier_tables:
        try:
            rows = s.all(
                "SELECT CHANNEL_NAME, FILTER_NAME, FILTER_RULE, CONFIGURED_BY, ACTIVE_SINCE, "
                "COUNTER FROM performance_schema.replication_applier_filters "
                f"ORDER BY CHANNEL_NAME, FILTER_NAME LIMIT {APPLIER_FILTERS_LIMIT}"
            )
            out["applier_filters"] = {
                "available": True,
                "rows": [
                    {
                        "channel": r.get("CHANNEL_NAME"),
                        "filter": r.get("FILTER_NAME"),
                        "rule": str(r.get("FILTER_RULE") or "")[:300],
                        "configured_by": r.get("CONFIGURED_BY"),
                        "active_since": str(r.get("ACTIVE_SINCE"))
                        if r.get("ACTIVE_SINCE")
                        else None,
                        "counter": r.get("COUNTER"),
                    }
                    for r in rows
                ],
            }
        except pymysql.err.MySQLError as exc:
            out["applier_filters"] = _unavailable(str(exc.args[-1]) if exc.args else str(exc))
    else:
        out["applier_filters"] = _unavailable(
            "performance_schema.replication_applier_filters needs MySQL 8.0.1+"
        )
    out["findings"] = filter_findings(variables, values, s.info)
    return out


# ---------------------------------------------------------------------------
# Errant GTIDs (replicas)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INTERVAL_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
_GTID_TAG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
_MARIADB_GTID_RE = re.compile(r"^(\d+)-(\d+)-(\d+)$")
ERRANT_GTID_LIMIT = 20  # uuids listed in the report


def parse_gtid_set(text: str | None) -> dict[str, list[tuple[int, int]]]:
    """Parse a MySQL GTID set into ``{uuid: [(first, last), ...]}`` (pure).

    Accepts ``uuid:1-5:7:10-12,uuid2:1-3``, newlines and spaces between entries, and the 8.4
    tagged form ``uuid:tag:1-5``; tagged intervals are a separate sequence, keyed ``uuid:tag``.
    Intervals come back sorted and merged. Raises ValueError on a malformed entry.
    """
    out: dict[str, list[tuple[int, int]]] = {}
    for entry in re.sub(r"\s+", "", text or "").split(","):
        if not entry:
            continue
        uuid, *parts = entry.split(":")
        uuid = uuid.lower()
        if not _UUID_RE.fullmatch(uuid) or not parts:
            raise ValueError(f"malformed GTID set entry: {entry[:60]!r}")
        key = uuid
        for part in parts:
            m = _INTERVAL_RE.fullmatch(part)
            if m is None:
                if _GTID_TAG_RE.fullmatch(part):
                    key = f"{uuid}:{part.lower()}"  # applies to the intervals that follow
                    continue
                raise ValueError(f"malformed GTID interval: {part[:30]!r}")
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            if hi < lo:
                raise ValueError(f"malformed GTID interval: {part[:30]!r}")
            out.setdefault(key, []).append((lo, hi))
    for uuid, spans in out.items():
        merged: list[tuple[int, int]] = []
        for lo, hi in sorted(spans):
            if merged and lo <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        out[uuid] = merged
    return out


def gtid_count(intervals: Sequence[tuple[int, int]]) -> int:
    return sum(hi - lo + 1 for lo, hi in intervals)


def _fmt_intervals(intervals: Sequence[tuple[int, int]]) -> str:
    return ":".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in intervals)


def parse_mariadb_gtid_pos(text: str | None) -> list[tuple[int, int, int]]:
    """MariaDB ``gtid_binlog_pos`` / ``gtid_slave_pos`` as [(domain, server_id, seq)] (pure)."""
    out: list[tuple[int, int, int]] = []
    for item in (text or "").split(","):
        item = item.strip()
        if not item:
            continue
        m = _MARIADB_GTID_RE.match(item)
        if m is None:
            raise ValueError(f"malformed MariaDB GTID: {item[:40]!r}")
        out.append((int(m.group(1)), int(m.group(2)), int(m.group(3))))
    return out


def gtid_status(
    info: ServerInfo, channels: Sequence[dict[str, Any]], variables: dict[str, Any]
) -> dict[str, Any]:
    """Errant-transaction report for a replica (pure; inputs are already fetched).

    MySQL (gtid_mode=ON): GTIDs in gtid_executed whose uuid is this server's own uuid, or that
    match no channel source and no uuid in any Retrieved_Gtid_Set (chained topologies relay
    the upstream uuids there), are errant. MariaDB: entries of gtid_binlog_pos whose
    server_id is this server's own and that gtid_slave_pos does not cover.
    A server without replication channels is skipped.
    """
    if not channels:
        return {"applicable": False, "reason": "not a replica (no replication channels)"}
    if info.is_mariadb:
        return _mariadb_gtid_status(variables)
    if str(variables.get("gtid_mode", "")).upper() != "ON":
        return {
            "applicable": False,
            "reason": f"gtid_mode is {variables.get('gtid_mode') or 'unknown'}, not ON",
        }
    own = str(variables.get("server_uuid") or "").lower()
    if not own or "gtid_executed" not in variables:
        return {"applicable": False, "reason": "gtid_executed or server_uuid not readable"}
    try:
        executed = parse_gtid_set(variables.get("gtid_executed"))
        retrieved: dict[str, list[tuple[int, int]]] = {}
        for ch in channels:
            full = ch.get("raw") or ch.get("summary") or {}
            for uuid, spans in parse_gtid_set(full.get("Retrieved_Gtid_Set")).items():
                retrieved.setdefault(uuid, []).extend(spans)
    except ValueError as exc:
        return {"applicable": False, "reason": f"GTID set not parseable: {exc}"}
    sources: list[str] = []
    for ch in channels:
        full = ch.get("raw") or ch.get("summary") or {}
        uuid = str(full.get("Source_UUID") or "").lower()
        if uuid and uuid not in sources:
            sources.append(uuid)
    errant: list[dict[str, Any]] = []
    for key, spans in executed.items():
        uuid, _, tag = key.partition(":")
        if uuid == own:
            reason = "own_server_uuid"
        elif uuid in sources or uuid in {k.partition(":")[0] for k in retrieved}:
            continue
        else:
            reason = "unknown_source_uuid"
        entry = {
            "uuid": uuid,
            "count": gtid_count(spans),
            "intervals": _fmt_intervals(spans),
            "reason": reason,
        }
        if tag:
            entry["tag"] = tag
        errant.append(entry)
    errant.sort(key=lambda e: -e["count"])
    return {
        "applicable": True,
        "method": "gtid_executed",
        "server_uuid": own,
        "executed_uuids": sorted({k.partition(":")[0] for k in executed}),
        "source_uuids": sources,
        "retrieved_uuids": sorted({k.partition(":")[0] for k in retrieved}),
        "errant": errant[:ERRANT_GTID_LIMIT],
        "errant_count": sum(e["count"] for e in errant),
        "note": (
            "Transactions under this server's own uuid are only errant when they are missing on "
            "the source (a former primary legitimately has its own uuid in gtid_executed). "
            "unknown_source_uuid entries are unverified: they can be the history of a former "
            "source. Compare with GTID_SUBTRACT on the source before acting; nothing is "
            "executed here."
        ),
    }


def _mariadb_gtid_status(variables: dict[str, Any]) -> dict[str, Any]:
    if "gtid_binlog_pos" not in variables or "server_id" not in variables:
        return {"applicable": False, "reason": "gtid_binlog_pos or server_id not readable"}
    try:
        own = int(_num(variables["server_id"]))
        binlog = parse_mariadb_gtid_pos(variables.get("gtid_binlog_pos"))
        slave = parse_mariadb_gtid_pos(variables.get("gtid_slave_pos"))
        state = parse_mariadb_gtid_pos(variables.get("gtid_binlog_state"))
    except ValueError as exc:
        return {"applicable": False, "reason": f"GTID position not parseable: {exc}"}
    if not binlog:
        return {"applicable": False, "reason": "gtid_binlog_pos is empty (no local binlog GTIDs)"}
    covered = {(d, sid): seq for d, sid, seq in slave}
    errant = [
        {
            "domain_id": d,
            "server_id": sid,
            "last_seq": seq,
            "slave_pos_seq": covered.get((d, sid)),
            "reason": "own_server_id_in_gtid_binlog_pos",
        }
        for d, sid, seq in binlog
        if sid == own and covered.get((d, sid), 0) < seq
    ]
    # gtid_binlog_pos keeps one GTID per domain (the last logged), so a later replicated event
    # hides a local write. gtid_binlog_state keeps the last one per (domain, server_id).
    reached: dict[int, int] = {}
    for d, _, seq in slave:
        reached[d] = max(reached.get(d, 0), seq)
    in_pos = {(d, sid) for d, sid, _ in binlog}
    unverified: list[dict[str, Any]] = []
    for d, sid, seq in state:
        if sid != own or (d, sid) in in_pos or covered.get((d, sid), 0) >= seq:
            continue
        ahead = seq > reached.get(d, 0)  # beyond everything replicated: cannot be history
        entry = {
            "domain_id": d,
            "server_id": sid,
            "last_seq": seq,
            "slave_pos_seq": covered.get((d, sid)),
            "reason": "own_server_id_in_gtid_binlog_state",
        }
        (errant if ahead else unverified).append(entry)
    return {
        "applicable": True,
        "method": "gtid_binlog_pos_vs_gtid_slave_pos",
        "server_id": own,
        "binlog_pos_domains": sorted({d for d, _, _ in binlog}),
        "slave_pos_domains": sorted({d for d, _, _ in slave}),
        "errant": errant[:ERRANT_GTID_LIMIT],
        "errant_count": len(errant),
        "unverified": unverified[:ERRANT_GTID_LIMIT],
        "note": (
            "MariaDB GTIDs written here (server_id equal to this server's) that gtid_slave_pos "
            "does not account for; the count is the number of domains, not transactions. "
            "unverified entries (from gtid_binlog_state) are local writes or the history of a "
            "former primary. A count of 0 does not prove there are no errant transactions."
        ),
    }


# ---------------------------------------------------------------------------
# Cluster (Group Replication / InnoDB Cluster / Galera)

_GR_MEMBERS = """
    SELECT MEMBER_ID AS id, MEMBER_HOST AS host, MEMBER_PORT AS port, MEMBER_STATE AS state,
           MEMBER_ROLE AS role, MEMBER_VERSION AS version
    FROM performance_schema.replication_group_members
    ORDER BY MEMBER_HOST, MEMBER_PORT"""

# MySQL 5.7 has no member role, version or applier queue columns (8.0.2+).
_GR_MEMBERS_57 = _GR_MEMBERS.replace("MEMBER_ROLE AS role", "NULL AS role").replace(
    "MEMBER_VERSION AS version", "NULL AS version"
)

_GR_STATS = """
    SELECT MEMBER_ID AS member_id, COUNT_TRANSACTIONS_IN_QUEUE AS transactions_in_queue,
           COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE AS remote_applier_queue,
           COUNT_TRANSACTIONS_CHECKED AS transactions_checked,
           COUNT_CONFLICTS_DETECTED AS conflicts_detected
    FROM performance_schema.replication_group_member_stats"""

_GR_STATS_57 = _GR_STATS.replace("COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE AS", "NULL AS")

GALERA_STATUS = (
    "wsrep_cluster_status",
    "wsrep_cluster_size",
    "wsrep_ready",
    "wsrep_connected",
    "wsrep_local_state_comment",
    "wsrep_flow_control_paused",
    "wsrep_local_recv_queue_avg",
    "wsrep_local_send_queue_avg",
    "wsrep_cluster_conf_id",
)


def _float_or_none(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def cluster_status(s: Session) -> dict[str, Any]:
    """Group Replication / InnoDB Cluster / Galera state. Not clustered is a normal result."""
    errors: dict[str, str] = {}
    denied: str | None = None
    modern_gr = s.info.at_least(8, 0, 2)

    if not s.info.is_mariadb:
        try:
            members = s.all(_GR_MEMBERS if modern_gr else _GR_MEMBERS_57)
        except pymysql.err.MySQLError as exc:
            members = []
            msg = str(exc.args[-1]) if exc.args else str(exc)
            if exc.args and exc.args[0] in _ACCESS_DENIED:
                denied = msg
            elif not (exc.args and exc.args[0] == 1146):  # 1146: table absent (no GR support)
                errors["group_replication"] = msg
        started = [m for m in members if m.get("id") or str(m.get("state")).upper() != "OFFLINE"]
        if started:
            result: dict[str, Any] = {"type": "group_replication", "members": members}
            conf = s.variables(
                ("group_replication_group_name", "group_replication_single_primary_mode")
            )
            result["group_name"] = conf.get("group_replication_group_name")
            result["single_primary_mode"] = conf.get("group_replication_single_primary_mode")
            local = s.scalar("SELECT @@server_uuid")
            result["local_member_id"] = local
            result["local_state"] = next(
                (m.get("state") for m in members if m.get("id") == local), None
            )
            result["online_members"] = sum(
                1 for m in members if str(m.get("state")).upper() == "ONLINE"
            )
            result["total_members"] = len(members)
            try:
                result["stats"] = s.all(_GR_STATS if modern_gr else _GR_STATS_57)
            except pymysql.err.MySQLError as exc:
                _record(result, errors, "stats", exc)
            try:
                result["innodb_cluster"] = s.scalar(
                    "SELECT cluster_name FROM mysql_innodb_cluster_metadata.clusters LIMIT 1"
                )
            except pymysql.err.MySQLError:
                result["innodb_cluster"] = None  # no InnoDB Cluster metadata, or not visible
            if errors:
                result["errors"] = errors
            return result

    if s.variables(("wsrep_on",)).get("wsrep_on") in ("ON", "1"):
        st = s.status(GALERA_STATUS)
        return {
            "type": "galera",
            "cluster_status": st.get("wsrep_cluster_status"),
            "cluster_size": _int_or_none(st.get("wsrep_cluster_size")),
            "ready": str(st.get("wsrep_ready")).upper() == "ON",
            "connected": str(st.get("wsrep_connected")).upper() == "ON",
            "local_state_comment": st.get("wsrep_local_state_comment"),
            "flow_control_paused": _float_or_none(st.get("wsrep_flow_control_paused")),
            "local_recv_queue_avg": _float_or_none(st.get("wsrep_local_recv_queue_avg")),
            "local_send_queue_avg": _float_or_none(st.get("wsrep_local_send_queue_avg")),
            "conf_id": _int_or_none(st.get("wsrep_cluster_conf_id")),
        }

    if denied:
        return _unavailable(denied)
    none: dict[str, Any] = {
        "type": "none",
        "reason": "no Group Replication or Galera cluster on this server",
    }
    if errors:
        none["errors"] = errors
    return none


# ---------------------------------------------------------------------------
# Binlog event inspection (SHOW BINLOG EVENTS), bounded and read-only

BINLOG_EVENTS_MAX = 200
BINLOG_FIRST_POSITION = 4  # the first event of every binary log (after the 4-byte magic number)
BINLOG_BIG_QUERY_BYTES = 256 * 1024  # one Query/Annotate_rows event this large is a big statement
BINLOG_BIG_TXN_ROW_EVENTS = 100  # row events (each holds many rows) inside one transaction
BINLOG_BIG_TXN_BYTES = 8 * 1024 * 1024  # bytes between a transaction's first and last event
BINLOG_INFO_MAX = 300
_BINLOG_NAME = re.compile(r"[A-Za-z0-9_.-]{1,255}")
_ROW_EVENT = re.compile(r"(?:Write|Update|Delete)_rows", re.I)
_GTID_EVENTS = frozenset({"gtid", "anonymous_gtid", "gtid_log_event"})
# every event type whose text carries literals (query_compressed: MariaDB log_bin_compress)
_STMT_EVENTS = frozenset(
    {"query", "query_compressed", "annotate_rows", "execute_load_query", "user var"}
)
_MYSQL_GTID = re.compile(r"'([0-9a-fA-F-]{36}:\d+)'")
_MARIA_GTID = re.compile(r"GTID (\d+-\d+-\d+)")
_TABLE_MAP = re.compile(r"\((.{1,200})\)\s*$")
# ER_ERROR_WHEN_EXECUTING_COMMAND (bad position), ER_UNKNOWN_TARGET_BINLOG
_BINLOG_REFUSED = {1220: "position", 1373: "file"}

BINLOG_PRIVILEGE_NOTE = (
    "Listing binary logs needs REPLICATION CLIENT and reading events needs REPLICATION SLAVE "
    "(MariaDB 10.5.2+: BINLOG MONITOR for both); the connected account lacks one of them, "
    "so no events are read"
)


def _binlog_file_rows(rows: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for r in rows:
        low = {str(k).lower(): v for k, v in r.items()}
        out.append({"name": str(low.get("log_name")), "bytes": int(_num(low.get("file_size")))})
    return out


def _gtid_of(info: str) -> str | None:
    m = _MYSQL_GTID.search(info) or _MARIA_GTID.search(info)
    return m.group(1) if m else None


def summarize_binlog_events(
    s: Session, rows: Sequence[dict[str, Any]], truncated: bool
) -> dict[str, Any]:
    """Events, counts by type and large-transaction candidates from SHOW BINLOG EVENTS rows.

    Query and Annotate_rows text is redacted like every other statement text (MYSQL_REDACT_SQL).
    A transaction runs from a GTID event (MySQL Gtid or Anonymous_Gtid, MariaDB Gtid) or a
    ``BEGIN`` Query to the next one. Rows are not visible per event, so "many rows" means many
    row events (each carries up to binlog_row_event_max_size bytes) or many bytes. Pure apart
    from the session redaction flag.
    """
    events: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    txns: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    big_queries: list[dict[str, Any]] = []
    for r in rows:
        low = {str(k).lower(): v for k, v in r.items()}
        etype = str(low.get("event_type") or "")
        kind = etype.lower()
        pos = int(_num(low.get("pos")))
        end = int(_num(low.get("end_log_pos")))
        size = max(end - pos, 0)
        raw_info = str(low.get("info") or "")
        info: Any = raw_info[:4096]
        if kind in _STMT_EVENTS:
            info = _rd(s, info)
        events.append(
            {
                "event_type": etype,
                "position": pos,
                "server_id": low.get("server_id"),
                "end_log_pos": end,
                "size_bytes": size,
                "info": str(info)[:BINLOG_INFO_MAX],
            }
        )
        counts[etype] = counts.get(etype, 0) + 1
        starts = kind in _GTID_EVENTS or (
            kind == "query"
            and raw_info.strip().upper() == "BEGIN"
            and (cur is None or cur["closed"])
        )
        if starts:
            cur = {
                "gtid": _gtid_of(raw_info),
                "start_position": pos,
                "end_log_pos": end,
                "row_events": 0,
                "tables": [],
                "closed": False,
            }
            txns.append(cur)
        if kind in _STMT_EVENTS and size >= BINLOG_BIG_QUERY_BYTES:
            big_queries.append({"event_type": etype, "position": pos, "size_bytes": size})
        if cur is None or kind in {"rotate", "stop", "format_desc"}:
            continue
        cur["end_log_pos"] = max(cur["end_log_pos"], end)
        if _ROW_EVENT.match(etype):
            cur["row_events"] += 1
        elif kind == "table_map":
            m = _TABLE_MAP.search(raw_info)
            if m and m.group(1) not in cur["tables"] and len(cur["tables"]) < 5:
                cur["tables"].append(m.group(1))
        if kind == "xid" or (
            kind == "query" and raw_info.strip().upper() in ("COMMIT", "ROLLBACK")
        ):
            cur["closed"] = True
    large: list[dict[str, Any]] = []
    for t in txns:
        span = t["end_log_pos"] - t["start_position"]
        reasons = []
        if t["row_events"] >= BINLOG_BIG_TXN_ROW_EVENTS:
            reasons.append(f"{t['row_events']} row events")
        if span >= BINLOG_BIG_TXN_BYTES:
            reasons.append(f"{fmt_bytes(span)} of binary log")
        if reasons:
            large.append(
                {
                    "gtid": t["gtid"],
                    "start_position": t["start_position"],
                    "end_log_pos": t["end_log_pos"],
                    "bytes": span,
                    "row_events": t["row_events"],
                    "tables": t["tables"],
                    "complete": t["closed"],
                    "reasons": reasons,
                }
            )
    findings = []
    if large or big_queries:
        findings.append(
            make_finding(
                "binlog_large_transaction",
                "info",
                "replication",
                "Large transaction or statement in the binary log",
                f"{len(large)} transaction(s) with at least {BINLOG_BIG_TXN_ROW_EVENTS} row events "
                f"or {fmt_bytes(BINLOG_BIG_TXN_BYTES)}, and {len(big_queries)} statement event(s) "
                f"of {fmt_bytes(BINLOG_BIG_QUERY_BYTES)} or more, in this window of events.",
                "Large transactions delay replicas and group commit; find the writer and batch "
                "the change into smaller transactions.",
            )
        )
    return {
        "events": events,
        "count_by_type": dict(sorted(counts.items(), key=lambda kv: -kv[1])),
        "transactions_seen": len(txns),
        "large_transactions": large[:20],
        "big_statement_events": big_queries[:20],
        "findings": findings,
        "window_truncated": truncated,
    }


def binlog_events(
    s: Session, log_file: str | None = None, position: int = 4, limit: int = 50
) -> dict[str, Any]:
    """Bounded SHOW BINLOG EVENTS for one binary log file of this server.

    ``log_file`` must be one of the names SHOW BINARY LOGS returns (default: the current, last
    file) and match a plain file-name pattern; free text never reaches the statement.
    ``position`` is clamped to 4 or more and must be an event boundary (the first event is at 4,
    ``next_position`` of a previous call is one). ``limit`` is 1-200. The fixed statement is
    ``SHOW BINLOG EVENTS IN '<file>' FROM <int> LIMIT <int>`` on MySQL and MariaDB alike; only
    the event names differ (MySQL Gtid/Anonymous_Gtid, MariaDB Gtid and Annotate_rows).
    """
    limit = clamp(limit, 1, BINLOG_EVENTS_MAX)
    position = max(BINLOG_FIRST_POSITION, int(position))
    try:
        files = _binlog_file_rows(s.all("SHOW BINARY LOGS"))
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else 0
        msg = str(exc.args[-1]) if exc.args else str(exc)
        if code == _NO_BINLOG:
            return _unavailable("binary logging is off on this server (log_bin = OFF)")
        if code in _ACCESS_DENIED:
            return {**_unavailable(msg), "note": BINLOG_PRIVILEGE_NOTE}
        raise
    if not files:
        return _unavailable("SHOW BINARY LOGS returned no files")
    names = [f["name"] for f in files]
    chosen = names[-1] if log_file is None else log_file
    if chosen not in names:
        raise ValueError(
            "log_file must be one of the files SHOW BINARY LOGS lists "
            f"(the latest are {', '.join(names[-5:])}); leave it empty for the current file"
        )
    if not _BINLOG_NAME.fullmatch(chosen):
        raise ValueError("log_file has characters outside letters, digits, dot, dash, underscore")
    statement = f"SHOW BINLOG EVENTS IN '{chosen}' FROM {position} LIMIT {limit}"
    try:
        rows = s.all(statement)
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else 0
        msg = str(exc.args[-1]) if exc.args else str(exc)
        if code in _ACCESS_DENIED:
            return {**_unavailable(msg), "note": BINLOG_PRIVILEGE_NOTE}
        if code in _BINLOG_REFUSED:
            return {
                **_unavailable(msg),
                "note": (
                    f"position {position} is not the start of an event in {chosen}; use 4 or a "
                    "next_position from a previous call"
                    if _BINLOG_REFUSED[code] == "position"
                    else f"{chosen} is no longer available (purged or rotated away)"
                ),
            }
        raise
    more = len(rows) >= limit  # a full window: the file may hold more events
    body = summarize_binlog_events(s, rows[:limit], more)
    last = body["events"][-1]["end_log_pos"] if body["events"] else position
    out: dict[str, Any] = {
        "available": True,
        "statement": statement,
        "log_file": chosen,
        "log_file_is_current": chosen == names[-1],
        "log_file_bytes": next(f["bytes"] for f in files if f["name"] == chosen),
        "file_count": len(files),
        "from_position": position,
        "limit": limit,
        **body,
    }
    if more:
        out["next_position"] = last
        out["note"] = f"window full, more events may follow; call again with position={last}"
    return out
