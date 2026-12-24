"""A Session stand-in that answers SQL from a script, so tool logic runs without a server."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import pymysql

from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.db import Session, check_read_only

MYSQL84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MARIADB118 = ServerInfo("mariadb", (11, 8, 2), "11.8.2-MariaDB")


_SEMI_SYNC_PROBE = re.compile(r"^\s*SHOW\s+GLOBAL\s+STATUS\s+LIKE\s+'Rpl_semi_sync%'\s*$", re.I)

# transaction_health reads these on every innodb_metrics call; empty unless a test scripts them
_TX_PROBE = re.compile(r"performance_schema\.events_transactions_(summary|current)", re.I)

# plugin_review runs inside config_review; empty (inventory unavailable) unless a test scripts it
_LOG_STATUS_PROBE = re.compile(r"information_schema\.TABLES.*log_status", re.I | re.S)

# config_review and config_drift read the binary log status for the binlog_do_db filters
_BINLOG_STATUS_PROBE = re.compile(r"^\s*SHOW\s+(BINARY\s+LOG|MASTER|BINLOG)\s+STATUS", re.I)

# replication_applier_filters (MySQL 8.0+): none unless a test scripts them
_APPLIER_FILTERS_PROBE = re.compile(r"performance_schema\.replication_applier_filters", re.I)

# innodb_metrics reads the temporary tablespace sizes; empty unless a test scripts them
_TEMP_TABLESPACE_PROBE = re.compile(
    r"TABLESPACE_NAME = 'innodb_temporary'|INNODB_SESSION_TEMP_TABLESPACES", re.I
)

# schema_review and engine_review look for gh-ost / pt-osc leftovers; none unless scripted
_OSC_PROBE = re.compile(r"REGEXP '\^(_\.\+_\(gho|pt_osc_)", re.I)

# config_review and schema_review count encrypted tablespaces; unreadable unless scripted
_ENCRYPTION_PROBE = re.compile(
    r"INNODB_TABLESPACES_ENCRYPTION|INNODB_TABLESPACES WHERE ENCRYPTION|CREATE_OPTIONS REGEXP",
    re.I,
)

# replication_status reads mysql.gtid_executed size and the latest clone row; none unless scripted
_HOUSEKEEPING_PROBE = re.compile(
    r"information_schema\.TABLES WHERE TABLE_SCHEMA = 'mysql' AND TABLE_NAME = 'gtid_executed'"
    r"|performance_schema\.clone_status",
    re.I,
)

# client_activity and failover_readiness look for proxies in session_connect_attrs; none unless
# scripted
_CONNECT_ATTRS_PROBE = re.compile(r"performance_schema\.session_connect_attrs", re.I)

# unused_indexes looks for foreign keys that need an index; none unless scripted
_FK_BACKING_PROBE = re.compile(
    r"KEY_COLUMN_USAGE\s+WHERE TABLE_SCHEMA = %s AND TABLE_NAME IN", re.I
)

# config_review counts the named time zones; unreadable unless scripted
_TZ_PROBE = re.compile(r"mysql\.time_zone_name", re.I)

_PLUGIN_PROBE = re.compile(
    r"information_schema\.PLUGINS|mysql\.component|FROM mysql\.user WHERE Super_priv"
    r"|FROM mysql\.global_priv g JOIN",
    re.I,
)


class FakeSession(Session):
    """``responses`` is an ordered list of ``(regex, answer)``; the first regex that matches wins.

    answer: a list of row dicts, an Exception instance (raised), or a callable
    ``(sql, args) -> list[dict] | Exception``. Unmatched SQL fails the test, which keeps the
    fake honest: every statement a tool sends must be anticipated.
    """

    def __init__(self, info: ServerInfo, responses: Sequence[tuple[str, Any]] = ()):
        super().__init__(None, info)  # type: ignore[arg-type]
        self.responses = [(re.compile(p, re.S | re.I), a) for p, a in responses]
        self.queries: list[tuple[str, Any]] = []
        self.set_statements: list[str] = []
        self.selected_db: str | None = None
        self.conn = self  # tools call s.conn.select_db(...)

    # tools use s.conn.select_db(schema)
    def select_db(self, name: str) -> None:
        self.selected_db = name

    def _answer(self, sql: str, args: Any) -> list[dict[str, Any]]:
        check_read_only(sql)  # same guard as the real Session
        self.queries.append((sql, args))
        for pattern, answer in self.responses:
            if pattern.search(sql):
                if callable(answer):
                    answer = answer(sql, args)
                if isinstance(answer, BaseException):
                    raise answer
                return [dict(r) for r in answer]
        if _SEMI_SYNC_PROBE.search(sql):
            return []  # plugin not loaded unless a test scripts the counters
        if _TX_PROBE.search(sql):
            return []  # transaction instrumentation off unless a test scripts it
        if _LOG_STATUS_PROBE.search(sql):
            return []  # performance_schema.log_status absent unless a test scripts it
        if (
            _BINLOG_STATUS_PROBE.search(sql)
            or _APPLIER_FILTERS_PROBE.search(sql)
            or _TEMP_TABLESPACE_PROBE.search(sql)
        ):
            return []  # binary log status / applier filters empty unless a test scripts them
        if _OSC_PROBE.search(sql) or _ENCRYPTION_PROBE.search(sql):
            return []
        if _HOUSEKEEPING_PROBE.search(sql) or _TZ_PROBE.search(sql):
            return []
        if _FK_BACKING_PROBE.search(sql):
            return []  # no foreign keys unless a test scripts them
        if _CONNECT_ATTRS_PROBE.search(sql):
            return []  # no proxy evidence unless a test scripts it
        if _PLUGIN_PROBE.search(sql):
            return []  # plugin inventory unavailable unless a test scripts it
        raise AssertionError(f"FakeSession: unexpected SQL: {sql!r}")

    def all(self, sql: str, args: Sequence[Any] | None = None) -> list[dict[str, Any]]:
        return self._answer(sql, args)

    def scalar(self, sql: str, args: Sequence[Any] | None = None) -> Any:
        rows = self._answer(sql, args)
        return next(iter(rows[0].values())) if rows else None

    def try_set(self, sql: str | None) -> bool:
        if sql:
            self.set_statements.append(sql)
        return bool(sql)

    def sql_seen(self, pattern: str) -> list[str]:
        rx = re.compile(pattern, re.S | re.I)
        return [q for q, _ in self.queries if rx.search(q)]


# --- version profiles -----------------------------------------------------------------------
#
# One ServerInfo plus the variables it reports and the objects it lacks. ``missing`` entries are
# ``(sql regex, errno, message)``: any statement matching raises that MySQL error, the way an old
# server answers for a table or column it does not have.

_NO_TABLE = 1146
_BAD_FIELD = 1054
_UNKNOWN_VAR = 1193
_SYNTAX = 1064


@dataclass(frozen=True)
class VersionProfile:
    id: str
    info: ServerInfo
    variables: dict[str, str]
    missing: tuple[tuple[str, int, str], ...] = ()
    replica_row: dict[str, Any] | None = None
    status: dict[str, str] | None = None  # extra SHOW GLOBAL STATUS counters (semi-sync, ...)


_COMMON_VARS = {
    "performance_schema": "ON",
    "max_connections": "151",
    "event_scheduler": "OFF",
    "innodb_buffer_pool_size": str(1024**3),
    "table_open_cache": "2000",
    "innodb_max_dirty_pages_pct": "75",
    "read_only": "0",
    "performance_schema_max_sql_text_length": "1024",
    "max_digest_length": "1024",
}

_NO_ERROR_LOG = (
    (
        r"performance_schema\.error_log",
        _NO_TABLE,
        "Table 'performance_schema.error_log' doesn't exist",
    ),
)
_NO_DATA_LOCKS = (
    (
        r"performance_schema\.data_lock",
        _NO_TABLE,
        "Table 'performance_schema.data_locks' doesn't exist",
    ),
)
_NO_IS_LOCKS = (
    (
        r"information_schema\.INNODB_LOCK",
        _NO_TABLE,
        "Table 'information_schema.INNODB_LOCKS' doesn't exist",
    ),
)
_OLD_REPLICA_SYNTAX = (
    (
        r"^\s*SHOW\s+(REPLICA|REPLICAS|BINARY\s+LOG|BINLOG)\b",
        _SYNTAX,
        "You have an error in your SQL syntax",
    ),
)
_NO_SAMPLE_TEXT = (
    (r"QUERY_SAMPLE_TEXT", _BAD_FIELD, "Unknown column 'QUERY_SAMPLE_TEXT' in 'field list'"),
)
_NO_QUANTILES = ((r"QUANTILE_9", _BAD_FIELD, "Unknown column 'QUANTILE_95' in 'field list'"),)
_NO_MAX_STATEMENT_TIME = (
    (r"@@(session\.)?max_statement_time", _UNKNOWN_VAR, "Unknown system variable"),
)
_NO_MAX_EXECUTION_TIME = (
    (r"@@(session\.)?max_execution_time", _UNKNOWN_VAR, "Unknown system variable"),
)
_NO_MYSQL8_ONLY = (
    (r"user_attributes|password_lock|authentication_policy", _BAD_FIELD, "Unknown column"),
    (
        r"replication_group_members|replication_applier_status_by_worker",
        _NO_TABLE,
        "Table doesn't exist",
    ),
)

_LEGACY_REPLICA = {
    "Master_Host": "src.example",
    "Slave_IO_Running": "Yes",
    "Slave_SQL_Running": "Yes",
    "Seconds_Behind_Master": 3,
    "Last_IO_Errno": 0,
    "Last_SQL_Errno": 0,
}

PROFILES: tuple[VersionProfile, ...] = (
    VersionProfile(
        "mysql-5.7.44",
        MYSQL57,
        {**_COMMON_VARS, "version": "5.7.44-log", "max_execution_time": "0", "tx_read_only": "0"},
        _NO_ERROR_LOG
        + _NO_DATA_LOCKS
        + _OLD_REPLICA_SYNTAX
        + _NO_SAMPLE_TEXT
        + _NO_MYSQL8_ONLY
        + _NO_QUANTILES
        + _NO_MAX_STATEMENT_TIME,
        _LEGACY_REPLICA,
    ),
    VersionProfile(
        "mysql-8.0.21",
        ServerInfo("mysql", (8, 0, 21), "8.0.21"),
        {
            **_COMMON_VARS,
            "version": "8.0.21",
            "max_execution_time": "0",
            "transaction_read_only": "0",
        },
        _NO_ERROR_LOG
        + _OLD_REPLICA_SYNTAX
        + _NO_SAMPLE_TEXT
        + _NO_IS_LOCKS
        + _NO_MAX_STATEMENT_TIME,
        _LEGACY_REPLICA,
    ),
    VersionProfile(
        "mysql-8.0.36",
        ServerInfo("mysql", (8, 0, 36), "8.0.36"),
        {
            **_COMMON_VARS,
            "version": "8.0.36",
            "max_execution_time": "0",
            "transaction_read_only": "0",
        },
        _NO_IS_LOCKS + _NO_MAX_STATEMENT_TIME,
    ),
    VersionProfile(
        "mariadb-10.6.18",
        ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB"),
        {
            **_COMMON_VARS,
            "version": "10.6.18-MariaDB",
            "performance_schema": "OFF",
            "max_statement_time": "0",
            "tx_read_only": "0",
        },
        _NO_ERROR_LOG
        + _NO_DATA_LOCKS
        + _NO_SAMPLE_TEXT
        + _NO_MYSQL8_ONLY
        + _NO_QUANTILES
        + _NO_MAX_EXECUTION_TIME
        + (
            (
                r"^\s*SHOW\s+BINARY\s+LOG\s+STATUS\b",
                _SYNTAX,
                "You have an error in your SQL syntax",
            ),
        ),
        {**_LEGACY_REPLICA, "Connection_name": ""},
    ),
)

PROFILES += (
    VersionProfile(
        "mariadb-10.6.18-ps-on",
        PROFILES[-1].info,
        {**PROFILES[-1].variables, "performance_schema": "ON"},
        PROFILES[-1].missing,
        PROFILES[-1].replica_row,
    ),
)


_SEMI_SYNC_84 = {
    "rpl_semi_sync_source_enabled": "ON",
    "rpl_semi_sync_source_timeout": "10000",
    "rpl_semi_sync_source_wait_point": "AFTER_SYNC",
    "rpl_semi_sync_source_wait_for_replica_count": "1",
}
_SEMI_SYNC_84_STATUS = {
    "Rpl_semi_sync_source_status": "ON",
    "Rpl_semi_sync_source_clients": "1",
    "Rpl_semi_sync_source_yes_tx": "5000",
    "Rpl_semi_sync_source_no_tx": "0",
}

PROFILES += (
    VersionProfile(
        "mysql-8.0.36-semisync",
        ServerInfo("mysql", (8, 0, 36), "8.0.36"),
        {
            **_COMMON_VARS,
            "version": "8.0.36",
            "max_execution_time": "0",
            "transaction_read_only": "0",
            **_SEMI_SYNC_84,
        },
        _NO_IS_LOCKS + _NO_MAX_STATEMENT_TIME,
        None,
        _SEMI_SYNC_84_STATUS,
    ),
    VersionProfile(
        "mysql-5.7.44-semisync",
        MYSQL57,
        {
            **PROFILES[0].variables,
            "rpl_semi_sync_master_enabled": "ON",
            "rpl_semi_sync_master_timeout": "10000",
            "rpl_semi_sync_master_wait_point": "AFTER_SYNC",
        },
        PROFILES[0].missing,
        PROFILES[0].replica_row,
        {
            "Rpl_semi_sync_master_status": "ON",
            "Rpl_semi_sync_master_clients": "1",
            "Rpl_semi_sync_master_yes_tx": "10",
            "Rpl_semi_sync_master_no_tx": "0",
        },
    ),
    VersionProfile(
        "mariadb-10.6.18-semisync",
        PROFILES[3].info,
        {
            **PROFILES[3].variables,
            "rpl_semi_sync_master_enabled": "ON",
            "rpl_semi_sync_master_timeout": "10000",
            "rpl_semi_sync_master_wait_point": "AFTER_SYNC",
        },
        PROFILES[3].missing,
        PROFILES[3].replica_row,
        {
            "Rpl_semi_sync_master_status": "ON",
            "Rpl_semi_sync_master_clients": "1",
            "Rpl_semi_sync_master_yes_tx": "10",
            "Rpl_semi_sync_master_no_tx": "0",
        },
    ),
)

# Managed services: same server, plus the variables that give the platform away.
_RDS_VARS = {
    "basedir": "/rdsdbbin/mysql-8.0.36.R1/",
    "version_comment": "Source distribution",
    "local_infile": "ON",
    "secure_file_priv": "",
    "log_bin": "ON",
    "binlog_expire_logs_seconds": "0",
}
PROFILES += (
    VersionProfile(
        "rds-mysql-8.0",
        ServerInfo("mysql", (8, 0, 36), "8.0.36"),
        {
            **_COMMON_VARS,
            "version": "8.0.36",
            "max_execution_time": "0",
            "transaction_read_only": "0",
            **_RDS_VARS,
        },
        _NO_IS_LOCKS + _NO_MAX_STATEMENT_TIME + _NO_ERROR_LOG,
    ),
    VersionProfile(
        "aurora-mysql-3",
        ServerInfo("mysql", (8, 0, 36), "8.0.36"),
        {
            **_COMMON_VARS,
            "version": "8.0.36",
            "max_execution_time": "0",
            "transaction_read_only": "0",
            **_RDS_VARS,
            "aurora_version": "3.05.2",
        },
        _NO_IS_LOCKS + _NO_MAX_STATEMENT_TIME + _NO_ERROR_LOG,
    ),
)


def _names(args: Any) -> set[str]:
    return {str(a).lower() for a in (args or ())}


def profile_session(profile: VersionProfile) -> FakeSession:
    """A FakeSession that answers like ``profile``: variables, status, errors for absent objects.

    Everything not scripted returns no rows, so a tool that sends an unexpected statement still
    runs; the test then inspects ``queries``.
    """
    variables = profile.variables
    status = {
        "Uptime": "864000",
        "Threads_connected": "5",
        "Threads_running": "2",
        "Max_used_connections": "20",
        "Questions": "1000000",
        **(profile.status or {}),
    }

    def show(table: dict[str, str]) -> Any:
        def answer(sql: str, args: Any) -> list[dict[str, Any]]:
            wanted = _names(args)
            return [
                {"Variable_name": k, "Value": v}
                for k, v in table.items()
                if not wanted or k.lower() in wanted
            ]

        return answer

    def at_var(sql: str, args: Any) -> list[dict[str, Any]]:
        m = re.search(r"@@(?:session\.|global\.)?(\w+)", sql)
        value = variables.get(m.group(1)) if m else None
        return [{"v": {"ON": 1, "OFF": 0}.get(str(value), value)}]

    def replica(sql: str, args: Any) -> list[dict[str, Any]]:
        return [dict(profile.replica_row)] if profile.replica_row else []

    responses: list[tuple[str, Any]] = [
        (pattern, pymysql.err.OperationalError(code, msg)) for pattern, code, msg in profile.missing
    ]
    responses += [
        (r"^\s*SHOW\s+GLOBAL\s+VARIABLES", show(variables)),
        (r"^\s*SHOW\s+GLOBAL\s+STATUS", show(status)),
        (r"^\s*SELECT\s+VERSION\(\)", [{"v": variables["version"]}]),
        (r"^\s*SELECT\s+CURRENT_USER\(\)", [{"u": "svc@%"}]),
        (r"^\s*SELECT\s+@@", at_var),
        (r"^\s*SHOW\s+(ALL\s+)?(SLAVES?|REPLICAS?)\s+STATUS", replica),
        (
            r"^\s*SHOW\s+GRANTS",
            [
                {"g": "GRANT USAGE ON *.* TO `svc`@`%`"},
                {"g": "GRANT SELECT, PROCESS ON *.* TO `svc`@`%`"},
            ],
        ),
        (
            r"events_statements_history",
            [{"schema_name": "db1", "sample": "SELECT 1 FROM t WHERE a = 1"}],
        ),
        (r"SELECT\s+LEFT\(DIGEST_TEXT, %s\) AS t", [{"t": "SELECT ? FROM t WHERE a = ?"}]),
        (r"^\s*EXPLAIN", [{"EXPLAIN": '{"query_block": {"select_id": 1}}'}]),
        (r".", []),
    ]
    return FakeSession(profile.info, responses)
