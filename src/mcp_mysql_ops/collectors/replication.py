"""Replication, binlog, applier, GTID and cluster collectors (moved verbatim from tools.py)."""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

import pymysql

from ..compat import ServerInfo, normalize_replication_key
from ..db import ConfigError, Session, validate_heartbeat_table
from ._common import _ACCESS_DENIED, _num, _record, _unavailable, fmt_bytes

# ---------------------------------------------------------------------------
# Replication


REPLICA_SUMMARY_KEYS = (
    "Channel_Name",
    "Connection_name",
    "Source_Host",
    "Source_Port",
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
    elif io == "Connecting":
        health = "connecting"
    else:
        health = "broken"
    # MySQL names it Channel_Name, MariaDB multi-source Connection_name ('' = default connection).
    summary["channel"] = full.get("Channel_Name") or full.get("Connection_name") or ""
    summary["health"] = health
    summary["lag_seconds"] = int(lag) if lag not in (None, "") else None
    return {"summary": summary, "raw": full}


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

    for r in s.all(_APPLIER_CONNECTION):
        conn = {k: v for k, v in r.items() if k != "channel"}
        for key in ("received_gtid_set", "queued_gtid_set"):
            if isinstance(conn.get(key), str) and len(conn[key]) > 500:
                conn[key] = conn[key][:500] + "..."
        entry(r["channel"])["connection"] = conn
    for r in s.all(_APPLIER_COORDINATOR):
        entry(r["channel"])["coordinator"] = {k: v for k, v in r.items() if k != "channel"}
    for r in s.all(_APPLIER_WORKERS):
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
            "server_id",
            "read_only",
            "super_read_only",
            "log_bin",
            "binlog_format",
            "gtid_mode",
            "gtid_strict_mode",
            "gtid_executed",
            "gtid_current_pos",
            "sync_binlog",
            "innodb_flush_log_at_trx_commit",
            *SEMI_SYNC_VARIABLES,
            "server_uuid",
            "gtid_slave_pos",
            "gtid_binlog_pos",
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
        ]
    )
    if all_channels:
        result["relay"] = relay_status(all_channels, result["variables"])
    result["gtid"] = gtid_status(s.info, all_channels, result["variables"])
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
# Errant GTIDs (replicas)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_INTERVAL_RE = re.compile(r"^(\d+)(?:-(\d+))?$")
_GTID_TAG_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,31}$")
_MARIADB_GTID_RE = re.compile(r"^(\d+)-(\d+)-(\d+)$")
ERRANT_GTID_LIMIT = 20  # uuids listed in the report


def parse_gtid_set(text: str | None) -> dict[str, list[tuple[int, int]]]:
    """Parse a MySQL GTID set into ``{uuid: [(first, last), ...]}`` (pure).

    Accepts ``uuid:1-5:7:10-12,uuid2:1-3``, newlines and spaces between entries, and the 8.4
    tagged form ``uuid:tag:1-5``; tags are dropped and their intervals merged under the uuid.
    Intervals come back sorted and merged. Raises ValueError on a malformed entry.
    """
    out: dict[str, list[tuple[int, int]]] = {}
    for entry in re.sub(r"\s+", "", text or "").split(","):
        if not entry:
            continue
        uuid, *parts = entry.split(":")
        uuid = uuid.lower()
        if not _UUID_RE.match(uuid) or not parts:
            raise ValueError(f"malformed GTID set entry: {entry[:60]!r}")
        found = out.setdefault(uuid, [])
        for part in parts:
            m = _INTERVAL_RE.match(part)
            if m is None:
                if _GTID_TAG_RE.match(part):
                    continue  # tag
                raise ValueError(f"malformed GTID interval: {part[:30]!r}")
            lo = int(m.group(1))
            hi = int(m.group(2)) if m.group(2) else lo
            if hi < lo:
                raise ValueError(f"malformed GTID interval: {part[:30]!r}")
            found.append((lo, hi))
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
    for uuid, spans in executed.items():
        if uuid == own:
            reason = "own_server_uuid"
        elif uuid in sources or uuid in retrieved:
            continue
        else:
            reason = "unknown_source_uuid"
        errant.append(
            {
                "uuid": uuid,
                "count": gtid_count(spans),
                "intervals": _fmt_intervals(spans),
                "reason": reason,
            }
        )
    errant.sort(key=lambda e: -e["count"])
    return {
        "applicable": True,
        "method": "gtid_executed",
        "server_uuid": own,
        "executed_uuids": sorted(executed),
        "source_uuids": sources,
        "retrieved_uuids": sorted(retrieved),
        "errant": errant[:ERRANT_GTID_LIMIT],
        "errant_count": sum(e["count"] for e in errant),
        "note": (
            "Transactions under this server's own uuid are only errant when they are missing on "
            "the source (a former primary legitimately has its own uuid in gtid_executed). "
            "Compare with GTID_SUBTRACT on the source before acting; nothing is executed here."
        ),
    }


def _mariadb_gtid_status(variables: dict[str, Any]) -> dict[str, Any]:
    if "gtid_binlog_pos" not in variables or "server_id" not in variables:
        return {"applicable": False, "reason": "gtid_binlog_pos or server_id not readable"}
    try:
        own = int(_num(variables["server_id"]))
        binlog = parse_mariadb_gtid_pos(variables.get("gtid_binlog_pos"))
        slave = parse_mariadb_gtid_pos(variables.get("gtid_slave_pos"))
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
    return {
        "applicable": True,
        "method": "gtid_binlog_pos_vs_gtid_slave_pos",
        "server_id": own,
        "binlog_pos_domains": sorted({d for d, _, _ in binlog}),
        "slave_pos_domains": sorted({d for d, _, _ in slave}),
        "errant": errant[:ERRANT_GTID_LIMIT],
        "errant_count": len(errant),
        "note": (
            "MariaDB GTIDs written here (server_id equal to this server's) that gtid_slave_pos "
            "does not account for; the count is the number of domains, not transactions."
        ),
    }


# ---------------------------------------------------------------------------
# Cluster (Group Replication / InnoDB Cluster / Galera)

_GR_MEMBERS = """
    SELECT MEMBER_ID AS id, MEMBER_HOST AS host, MEMBER_PORT AS port, MEMBER_STATE AS state,
           MEMBER_ROLE AS role, MEMBER_VERSION AS version
    FROM performance_schema.replication_group_members
    ORDER BY MEMBER_HOST, MEMBER_PORT"""

_GR_STATS = """
    SELECT MEMBER_ID AS member_id, COUNT_TRANSACTIONS_IN_QUEUE AS transactions_in_queue,
           COUNT_TRANSACTIONS_REMOTE_IN_APPLIER_QUEUE AS remote_applier_queue,
           COUNT_TRANSACTIONS_CHECKED AS transactions_checked,
           COUNT_CONFLICTS_DETECTED AS conflicts_detected
    FROM performance_schema.replication_group_member_stats"""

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

    if not s.info.is_mariadb:
        try:
            members = s.all(_GR_MEMBERS)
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
                result["stats"] = s.all(_GR_STATS)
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
