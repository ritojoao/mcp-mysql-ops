"""Client activity: connections and connect errors per account and host (read-only)."""

from __future__ import annotations

import re
from typing import Any

import pymysql

from ..db import Session
from ..rules.accounts import PROXY_HINT
from ._common import _num, _perf_schema_on, clamp

CONNECTION_STATUS = (
    "Connections",
    "Aborted_connects",
    "Aborted_clients",
    "Connection_errors_accept",
    "Connection_errors_internal",
    "Connection_errors_max_connections",
    "Connection_errors_peer_address",
    "Connection_errors_select",
    "Connection_errors_tcpwrap",
)
ACCOUNT_STATUS_NAMES = ("Questions", "Bytes_received", "Bytes_sent", "Created_tmp_disk_tables")


def _msg(exc: Exception) -> str:
    return str(exc.args[-1]) if exc.args else str(exc)


def _ts(value: Any) -> Any:
    return value.isoformat(sep=" ") if hasattr(value, "isoformat") else value


def _int_or_none(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


# --- proxy awareness ---------------------------------------------------------------------------

_PROXY_RX = re.compile(r"proxysql|maxscale|mysql[_-]?router|haproxy", re.I)
_PROXY_LABELS = {
    "proxysql": "ProxySQL",
    "maxscale": "MaxScale",
    "router": "MySQL Router",
    "haproxy": "HAProxy",
}
PROXY_ATTR_FETCH = 5000


def _proxy_kind(*texts: Any) -> str | None:
    for text in texts:
        m = _PROXY_RX.search(str(text or ""))
        if m:
            key = m.group(0).lower()
            return _PROXY_LABELS["router" if "router" in key else key]
    return None


def detect_proxies(s: Session, accounts: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Proxies (ProxySQL, MaxScale, MySQL Router, HAProxy) whose address clients connect from.

    Evidence: ``program_name`` / ``_client_name`` in performance_schema.session_connect_attrs
    (read when permitted) and proxy-like user or host names in ``accounts`` rows (user, host).
    Fail-soft: an unreadable source is named in ``reason`` and never raises."""
    found: dict[tuple[str, str], dict[str, Any]] = {}

    def add(kind: str, host: str, how: str, user: Any = None, conns: int = 0) -> None:
        e = found.setdefault(
            (kind, host),
            {"name": kind, "host": host, "evidence": [], "connections": 0, "users": []},
        )
        if how not in e["evidence"]:
            e["evidence"].append(how)
        e["connections"] += conns
        if user and user not in e["users"] and len(e["users"]) < 10:
            e["users"].append(user)

    reason: str | None = None
    try:
        rows = s.all(
            """SELECT t.PROCESSLIST_USER AS user, t.PROCESSLIST_HOST AS host,
                      a.ATTR_NAME AS attr, a.ATTR_VALUE AS value
               FROM performance_schema.session_connect_attrs a
               JOIN performance_schema.threads t ON t.PROCESSLIST_ID = a.PROCESSLIST_ID
               WHERE a.ATTR_NAME IN ('program_name', '_client_name')
                 AND t.PROCESSLIST_HOST IS NOT NULL
               LIMIT %s""",
            [PROXY_ATTR_FETCH],
        )
        for r in rows:
            kind = _proxy_kind(r.get("value"))
            if kind:
                add(kind, str(r["host"]), f"session_connect_attrs.{r['attr']}", r.get("user"), 1)
    except pymysql.err.MySQLError as exc:
        reason = f"session_connect_attrs not readable: {_msg(exc)}"
    for a in accounts or []:
        user, host = str(a.get("user") or ""), str(a.get("host") or "")
        if _proxy_kind(user):
            add(_proxy_kind(user) or "proxy", host, "account user name")
        elif _proxy_kind(host):
            add(_proxy_kind(host) or "proxy", host, "account host name")
    proxies = sorted(found.values(), key=lambda e: (-e["connections"], e["name"], e["host"]))
    out: dict[str, Any] = {"detected": bool(proxies), "proxies": proxies[:20]}
    if reason:
        out["reason"] = reason
    return out


def _proxy_hosts(info: dict[str, Any]) -> dict[str, str]:
    return {p["host"]: p["name"] for p in info.get("proxies") or []}


def client_activity(s: Session, limit: int = 20) -> dict[str, Any]:
    """Connections per account (performance_schema.accounts), connect errors per host
    (performance_schema.host_cache), per-account status counters (MySQL only) and the global
    Aborted_connects / Connection_errors_* counters with max_connect_errors.

    Every source is read on its own: one that is missing, disabled or not permitted goes into
    ``skipped_checks`` and the others still answer.
    """
    limit = clamp(limit, 1, 200)
    skipped: list[dict[str, str]] = []
    result: dict[str, Any] = {"available": True}

    def skip(check: str, reason: str) -> None:
        skipped.append({"check": check, "reason": reason})

    # global counters and max_connect_errors need no performance_schema
    max_errors: int | None = None
    try:
        max_errors = _int_or_none(s.variables(["max_connect_errors"]).get("max_connect_errors"))
        status = s.status(list(CONNECTION_STATUS))
        result["global"] = {
            "connections": _int_or_none(status.get("Connections")),
            "aborted_connects": _int_or_none(status.get("Aborted_connects")),
            "aborted_clients": _int_or_none(status.get("Aborted_clients")),
            "connection_errors": {
                k[len("Connection_errors_") :]: _int_or_none(v)
                for k, v in sorted(status.items())
                if k.startswith("Connection_errors_")
            },
        }
    except pymysql.err.MySQLError as exc:
        skip("global_status", _msg(exc))
    result["max_connect_errors"] = max_errors

    try:
        perf_on = _perf_schema_on(s)
    except pymysql.err.MySQLError as exc:
        perf_on = False
        skip("performance_schema", _msg(exc))
    if not perf_on:
        for check in ("accounts", "host_cache", "status_by_account"):
            skip(check, "performance_schema is OFF")
        result.update({"accounts": [], "hosts": [], "total_current_connections": 0})
        result["proxy_in_path"] = {"detected": False, "reason": "performance_schema is OFF"}
        result["skipped_checks"] = skipped
        return result

    accounts: list[dict[str, Any]] = []
    account_rows: list[dict[str, Any]] = []
    total_current = 0
    try:
        rows = s.all(
            """SELECT USER AS user, HOST AS host, CURRENT_CONNECTIONS AS current_connections,
                      TOTAL_CONNECTIONS AS total_connections
               FROM performance_schema.accounts
               WHERE USER IS NOT NULL
               ORDER BY CURRENT_CONNECTIONS DESC, TOTAL_CONNECTIONS DESC
               LIMIT 5000"""
        )
        account_rows = rows
        total_current = sum(int(_num(r["current_connections"])) for r in rows)
        for r in rows[:limit]:
            cur = int(_num(r["current_connections"]))
            accounts.append(
                {
                    "user": r["user"],
                    "host": r["host"],
                    "current_connections": cur,
                    "total_connections": int(_num(r["total_connections"])),
                    "share_pct": round(100.0 * cur / total_current, 1) if total_current else 0.0,
                }
            )
    except pymysql.err.MySQLError as exc:
        skip("accounts", _msg(exc))
    result["accounts"] = accounts
    result["total_current_connections"] = total_current

    hosts: list[dict[str, Any]] = []
    try:
        rows = s.all(
            """SELECT IP AS ip, HOST AS host, HOST_VALIDATED AS host_validated,
                      SUM_CONNECT_ERRORS AS connect_errors,
                      COUNT_HOST_BLOCKED_ERRORS AS host_blocked_errors,
                      COUNT_AUTHENTICATION_ERRORS AS authentication_errors,
                      FIRST_ERROR_SEEN AS first_error_seen, LAST_ERROR_SEEN AS last_error_seen
               FROM performance_schema.host_cache
               WHERE SUM_CONNECT_ERRORS > 0 OR COUNT_HOST_BLOCKED_ERRORS > 0
                  OR COUNT_AUTHENTICATION_ERRORS > 0
               ORDER BY SUM_CONNECT_ERRORS DESC, COUNT_AUTHENTICATION_ERRORS DESC
               LIMIT %s""",
            [limit],
        )
        for r in rows:
            errors = int(_num(r["connect_errors"]))
            blocked_errors = int(_num(r["host_blocked_errors"]))
            hosts.append(
                {
                    "ip": r["ip"],
                    "host": r["host"],
                    "host_validated": r["host_validated"],
                    "connect_errors": errors,
                    "host_blocked_errors": blocked_errors,
                    "authentication_errors": int(_num(r["authentication_errors"])),
                    "first_error_seen": _ts(r["first_error_seen"]),
                    "last_error_seen": _ts(r["last_error_seen"]),
                    "pct_of_max_connect_errors": (
                        round(100.0 * errors / max_errors, 1) if max_errors else None
                    ),
                    "blocked": blocked_errors > 0 or bool(max_errors and errors >= max_errors),
                }
            )
    except pymysql.err.MySQLError as exc:
        skip("host_cache", _msg(exc))
    result["hosts"] = hosts

    proxy = detect_proxies(s, account_rows)
    if proxy.get("reason"):
        skip("proxy_in_path", proxy.pop("reason"))
    by_host = _proxy_hosts(proxy)
    if by_host:
        for a in accounts:
            if a["host"] in by_host:
                a["via_proxy"] = by_host[a["host"]]
        for h in hosts:
            name = by_host.get(str(h["ip"])) or by_host.get(str(h["host"]))
            if name:
                h["proxy"] = name
                h["hint"] = PROXY_HINT
        for p in proxy["proxies"]:
            cur = sum(
                int(_num(r["current_connections"])) for r in account_rows if r["host"] == p["host"]
            )
            p["current_connections"] = cur
            p["share_pct"] = round(100.0 * cur / total_current, 1) if total_current else 0.0
    result["proxy_in_path"] = proxy

    if s.info.is_mariadb or not s.info.at_least(5, 7, 6):
        skip("status_by_account", f"not available on {s.info.flavor} {s.info.version_str}")
    else:
        names = ",".join(f"'{n}'" for n in ACCOUNT_STATUS_NAMES)
        # read the listed accounts only; without that list, fall back to the first ones by name
        listed = [(a["user"], a["host"]) for a in accounts]
        only = " OR ".join(["(USER = %s AND HOST = %s)"] * len(listed))
        try:
            rows = []
            if listed or any(x["check"] == "accounts" for x in skipped):
                rows = s.all(
                    f"""SELECT USER AS user, HOST AS host, VARIABLE_NAME AS name,
                               VARIABLE_VALUE AS value
                        FROM performance_schema.status_by_account
                        WHERE USER IS NOT NULL AND VARIABLE_NAME IN ({names})
                          {f"AND ({only})" if listed else ""}
                        ORDER BY USER, HOST LIMIT %s""",
                    [v for pair in listed for v in pair]
                    + [(len(listed) or limit) * len(ACCOUNT_STATUS_NAMES)],
                )
            by_account: dict[tuple[Any, Any], dict[str, Any]] = {}
            for r in rows:
                acct = by_account.setdefault(
                    (r["user"], r["host"]), {"user": r["user"], "host": r["host"]}
                )
                acct[str(r["name"]).lower()] = _int_or_none(r["value"])
            order = {pair: i for i, pair in enumerate(listed)}
            result["status_by_account"] = sorted(
                by_account.values(), key=lambda a: order.get((a["user"], a["host"]), 0)
            )
        except pymysql.err.MySQLError as exc:
            skip("status_by_account", _msg(exc))
    result["skipped_checks"] = skipped
    return result


ACCOUNT_WORKLOAD_FETCH = 5000
_WORKLOAD_DENIED = {1044, 1142, 1143, 1227}
_WORKLOAD_MISSING = {1146, 1109}  # table (older server) or schema absent
ACCOUNT_WORKLOAD_EMPTY_NOTE = (
    "events_statements_summary_by_account_by_event_name has no rows: statement instrumentation "
    "is off (setup_instruments 'statement/%' and setup_consumers "
    "'global_instrumentation' / 'statements_digest') or the counters were just reset."
)


def _statement_type(event_name: Any) -> str:
    name = str(event_name or "")
    for prefix in ("statement/sql/", "statement/com/", "statement/sp/", "statement/abstract/"):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name.rsplit("/", 1)[-1] or "unknown"


def aggregate_account_workload(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One entry per user@host from per-event-name rows. Pure; sorted by total latency."""
    by: dict[tuple[str, str], dict[str, Any]] = {}
    for r in rows:
        if r.get("user") is None:
            continue  # background threads
        key = (str(r["user"]), str(r.get("host") or ""))
        a = by.setdefault(
            key,
            {
                "user": key[0],
                "host": key[1],
                "executions": 0,
                "total_latency_s": 0.0,
                "rows_examined": 0,
                "rows_sent": 0,
                "errors": 0,
                "warnings": 0,
                "no_index_used": 0,
                "tmp_disk_tables": 0,
                "_types": {},
            },
        )
        n = int(_num(r.get("executions")))
        latency = _num(r.get("total_latency_s"))
        a["executions"] += n
        a["total_latency_s"] += latency
        a["rows_examined"] += int(_num(r.get("rows_examined")))
        a["rows_sent"] += int(_num(r.get("rows_sent")))
        a["errors"] += int(_num(r.get("errors")))
        a["warnings"] += int(_num(r.get("warnings")))
        a["no_index_used"] += int(_num(r.get("no_index_used")))
        a["tmp_disk_tables"] += int(_num(r.get("tmp_disk_tables")))
        t = a["_types"].setdefault(_statement_type(r.get("event_name")), [0, 0.0])
        t[0] += n
        t[1] += latency
    out: list[dict[str, Any]] = []
    for a in by.values():
        types = a.pop("_types")
        n = a["executions"]
        top = max(types.items(), key=lambda kv: (kv[1][1], kv[1][0]), default=None)
        a["avg_latency_s"] = round(a["total_latency_s"] / n, 6) if n else 0.0
        a["total_latency_s"] = round(a["total_latency_s"], 6)
        a["rows_examined_per_sent"] = (
            round(a["rows_examined"] / a["rows_sent"], 1) if a["rows_sent"] else None
        )
        a["error_pct"] = round(100.0 * a["errors"] / n, 2) if n else 0.0
        a["no_index_pct"] = round(100.0 * a["no_index_used"] / n, 2) if n else 0.0
        a["top_statement"] = (
            {"type": top[0], "executions": top[1][0], "latency_s": round(top[1][1], 6)}
            if top
            else None
        )
        out.append(a)
    out.sort(key=lambda a: (-a["total_latency_s"], -a["executions"], a["user"], a["host"]))
    return out


def account_workload(s: Session, limit: int = 20) -> dict[str, Any]:
    """Statement load, errors and full scans per account, from
    performance_schema.events_statements_summary_by_account_by_event_name (MySQL 5.7+, MariaDB
    10.5+). Aggregated in Python over a bounded fetch; ``limit`` caps the accounts returned."""
    limit = clamp(limit, 1, 200)
    try:
        if not _perf_schema_on(s):
            return {"available": False, "reason": "performance_schema is OFF"}
        rows = s.all(
            """SELECT USER AS user, HOST AS host, EVENT_NAME AS event_name,
                      COUNT_STAR AS executions,
                      ROUND(SUM_TIMER_WAIT / 1e12, 6) AS total_latency_s,
                      SUM_ROWS_EXAMINED AS rows_examined, SUM_ROWS_SENT AS rows_sent,
                      SUM_ERRORS AS errors, SUM_WARNINGS AS warnings,
                      SUM_NO_INDEX_USED AS no_index_used,
                      SUM_CREATED_TMP_DISK_TABLES AS tmp_disk_tables
               FROM performance_schema.events_statements_summary_by_account_by_event_name
               WHERE USER IS NOT NULL AND COUNT_STAR > 0
               ORDER BY SUM_TIMER_WAIT DESC
               LIMIT %s""",
            [ACCOUNT_WORKLOAD_FETCH],
        )
    except pymysql.err.MySQLError as exc:
        code = exc.args[0] if exc.args else None
        if code in _WORKLOAD_DENIED:
            return {
                "available": False,
                "reason": f"privilege missing: {_msg(exc)} (consumers or SELECT on "
                "performance_schema not available to this account)",
            }
        if code in _WORKLOAD_MISSING:
            return {
                "available": False,
                "reason": f"events_statements_summary_by_account_by_event_name not available on "
                f"{s.info.flavor} {s.info.version_str}: {_msg(exc)}",
            }
        raise
    accounts = aggregate_account_workload(rows)
    total_latency = round(sum(a["total_latency_s"] for a in accounts), 6)
    total_exec = sum(a["executions"] for a in accounts)
    for a in accounts:
        a["latency_share_pct"] = (
            round(100.0 * a["total_latency_s"] / total_latency, 1) if total_latency else 0.0
        )
    result: dict[str, Any] = {
        "available": True,
        "accounts_total": len(accounts),
        "total_executions": total_exec,
        "total_latency_s": total_latency,
        "accounts": accounts[:limit],
        "fetch_truncated": len(rows) >= ACCOUNT_WORKLOAD_FETCH,
        "note": "Counters since the last reset of performance_schema or server start.",
    }
    if not accounts:
        result["note"] = ACCOUNT_WORKLOAD_EMPTY_NOTE
    return result
