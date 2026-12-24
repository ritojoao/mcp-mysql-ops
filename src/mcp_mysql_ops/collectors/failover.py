"""failover_readiness: rank replicas as promotion candidates (read-only).

Every check reuses what ``replication_status`` already reads on a server (threads, lag, GTID
sets, relay position, read_only, binlog settings, semi-sync, filters). Run against a replica it
assesses that replica alone; run against a source it discovers the replicas from SHOW REPLICAS
and the Binlog Dump threads, matches them to configured targets and assesses each one against
the source. Nothing is written, flushed or promoted.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from contextlib import AbstractContextManager
from typing import Any

import pymysql

from ..compat import detect_platform, normalize_replication_key
from ..db import Session, Settings, open_session
from ..rules._core import make_finding
from ._common import _num, _processlist_table
from .clients import detect_proxies
from .fleet import ErrorMapper
from .replication import (
    gtid_count,
    parse_gtid_set,
    parse_mariadb_gtid_pos,
    replication_status,
)

MAX_REPLICAS = 10  # candidates assessed per call (more are listed as not inspected)
LAG_WARN_SECONDS = 30
_FIXED_CHECKS = 11

Spans = list[tuple[int, int]]
Opener = Callable[[Settings], AbstractContextManager[Session]]


# ---------------------------------------------------------------------------
# GTID arithmetic (pure)


def _subtract(a: Spans, b: Spans) -> Spans:
    """Intervals of ``a`` that are not in ``b`` (both sorted and merged)."""
    out: Spans = []
    for lo, hi in a:
        cur = lo
        for blo, bhi in b:
            if bhi < cur or blo > hi:
                continue
            if blo > cur:
                out.append((cur, blo - 1))
            cur = max(cur, bhi + 1)
            if cur > hi:
                break
        if cur <= hi:
            out.append((cur, hi))
    return out


def gtid_set_difference(a: str | None, b: str | None) -> int:
    """Number of transactions in GTID set ``a`` that are missing from ``b`` (GTID_SUBTRACT, in
    Python). Raises ValueError on a malformed set."""
    pa, pb = parse_gtid_set(a), parse_gtid_set(b)
    return sum(gtid_count(_subtract(spans, pb.get(uuid, []))) for uuid, spans in pa.items())


def _mariadb_domains(*texts: Any) -> dict[int, int]:
    """Highest sequence per domain over MariaDB GTID position strings."""
    out: dict[int, int] = {}
    for text in texts:
        for domain, _sid, seq in parse_mariadb_gtid_pos(str(text) if text else ""):
            out[domain] = max(out.get(domain, 0), seq)
    return out


def _on(value: Any) -> bool:
    return str(value).strip().upper() in ("ON", "1", "YES", "TRUE")


def _file_index(name: Any) -> int | None:
    tail = str(name or "").rsplit(".", 1)[-1]
    return int(tail) if tail.isdigit() else None


# ---------------------------------------------------------------------------
# One replica against its source (pure)


def _channels(res: dict[str, Any]) -> list[dict[str, Any]]:
    return list(((res.get("replica") or {}).get("channels")) or [])


def _check(name: str, status: str, detail: str, code: str | None = None) -> dict[str, Any]:
    out = {"check": name, "status": status, "detail": detail}
    if code:
        out["code"] = code
    return out


def _uses_gtid(mariadb: bool, variables: dict[str, Any], chans: Sequence[dict[str, Any]]) -> bool:
    if mariadb:
        return any(
            str((c.get("raw") or {}).get("Using_Gtid") or "No").lower() != "no" for c in chans
        )
    return str(variables.get("gtid_mode", "")).upper() == "ON"


def source_state(res: dict[str, Any]) -> dict[str, Any]:
    """The facts about the source that a replica is compared with."""
    variables = res.get("variables") or {}
    status = ((res.get("binlog") or {}).get("status")) or {}
    pos = status.get("Position")
    return {
        "flavor": res.get("flavor"),
        "server_id": variables.get("server_id"),
        "gtid_executed": variables.get("gtid_executed"),
        "gtid_position": variables.get("gtid_current_pos") or variables.get("gtid_binlog_pos"),
        "gtid_binlog_pos": variables.get("gtid_binlog_pos"),
        "binlog_file": status.get("File"),
        "binlog_position": int(_num(pos)) if pos not in (None, "") else None,
        "semi_sync_enabled": bool((res.get("semi_sync") or {}).get("enabled")),
    }


def _position_gap(
    src: dict[str, Any], chans: Sequence[dict[str, Any]], out: dict[str, Any]
) -> None:
    worst: tuple[int, int] = (0, 0)  # (files behind, bytes behind in the same file)
    known = False
    sid = str(src.get("server_id") or "")
    ids = [str((c.get("raw") or {}).get("Source_Server_Id") or "0") for c in chans]
    if len(chans) > 1 and sid and any(i != "0" for i in ids):
        # multi-source: the other channels follow other servers' binary logs
        chans = [c for c, i in zip(chans, ids, strict=True) if i == sid]
    for ch in chans:
        raw = ch.get("raw") or {}
        exec_file, exec_pos = raw.get("Relay_Source_Log_File"), raw.get("Exec_Source_Log_Pos")
        if exec_file is None or exec_pos in (None, ""):
            continue
        known = True
        if exec_file == src["binlog_file"] and src.get("binlog_position") is not None:
            item = (0, max(int(src["binlog_position"]) - int(_num(exec_pos)), 0))
        else:
            a, b = _file_index(src["binlog_file"]), _file_index(exec_file)
            item = (max((a - b) if a is not None and b is not None else 1, 1), 0)
        worst = max(worst, item)
    if known:
        out["files_behind"] = worst[0]
        out["missing"] = worst[1] if worst[0] == 0 else None


def _gap(
    mariadb: bool,
    gtid: bool,
    variables: dict[str, Any],
    chans: Sequence[dict[str, Any]],
    src: dict[str, Any] | None,
    gtid_report: dict[str, Any],
) -> dict[str, Any]:
    """Transactions (GTID) or bytes (binlog position) the replica lacks, and errant ones."""
    out: dict[str, Any] = {"method": None, "missing": None, "errant": None, "relay_unapplied": 0}
    try:
        if gtid and not mariadb:
            out["method"] = "gtid_executed"
            executed = variables.get("gtid_executed")
            for ch in chans:
                raw = ch.get("raw") or {}
                out["relay_unapplied"] += gtid_set_difference(
                    raw.get("Retrieved_Gtid_Set"), executed
                )
            if src is not None and src.get("gtid_executed") is not None:
                out["missing"] = gtid_set_difference(src["gtid_executed"], executed)
                out["errant"] = gtid_set_difference(executed, src["gtid_executed"])
            elif gtid_report.get("applicable"):
                entries = gtid_report.get("errant", [])
                own = [e for e in entries if e.get("reason") != "unknown_source_uuid"]
                out["errant"] = sum(e.get("count", 0) for e in own)
                out["unverified"] = sum(e.get("count", 0) for e in entries) - out["errant"]
        elif gtid:
            out["method"] = "gtid_position"
            if src is not None and src.get("gtid_position"):
                s_dom = _mariadb_domains(src["gtid_position"])
                r_dom = _mariadb_domains(
                    variables.get("gtid_current_pos") or variables.get("gtid_slave_pos")
                )
                out["missing"] = sum(max(seq - r_dom.get(d, 0), 0) for d, seq in s_dom.items())
            if gtid_report.get("applicable"):
                entries = gtid_report.get("errant", [])
                if src is not None and src.get("gtid_binlog_pos") is not None:
                    have = {
                        (d, sid): seq
                        for d, sid, seq in parse_mariadb_gtid_pos(str(src["gtid_binlog_pos"]))
                    }
                    entries = [
                        e
                        for e in entries
                        if have.get((e["domain_id"], e["server_id"]), 0) < e["last_seq"]
                    ]
                out["errant"] = len(entries)
                # the position of the source names one server per domain: it cannot clear these
                out["unverified"] = len(gtid_report.get("unverified") or [])
        else:
            out["method"] = "binlog_position"
            if src is not None and src.get("binlog_file") and chans:
                _position_gap(src, chans, out)
    except ValueError as exc:
        out["error"] = f"GTID value not parseable: {exc}"
    return out


def assess_replica(
    name: str, res: dict[str, Any], src: dict[str, Any] | None, peers: int = 1
) -> dict[str, Any]:
    """Promotion checklist for one replica (``replication_status`` result ``res``). Pure.

    ``src`` is ``source_state`` of the source, or None when the tool ran on the replica itself
    (checks that need the source are then ``skipped``). ``peers`` is the number of replicas
    that would have to be repointed to the new source, plus one.
    """
    variables = res.get("variables") or {}
    mariadb = res.get("flavor") == "mariadb"
    chans = _channels(res)
    checks: list[dict[str, Any]] = []
    gtid = _uses_gtid(mariadb, variables, chans)
    gtid_report = res.get("gtid") or {}
    raws = [c.get("raw") or {} for c in chans]

    # applier and receiver threads
    sql_bad = any(r.get("Replica_SQL_Running") != "Yes" for r in raws)
    sql_err = any(_num(r.get("Last_SQL_Errno")) != 0 for r in raws)
    appliers = (res.get("appliers") or {}).get("channels") or []
    worker_err = any(a.get("has_worker_error") for a in appliers)
    if not chans:
        checks.append(
            _check(
                "applier",
                "fail",
                "not a replica (no replication channel)",
                "failover_replica_sql_error",
            )
        )
    elif sql_bad or sql_err or worker_err:
        err = next((r.get("Last_SQL_Error") for r in raws if r.get("Last_SQL_Error")), None)
        detail = "SQL (applier) thread stopped or in error" + (f": {str(err)[:200]}" if err else "")
        checks.append(_check("applier", "fail", detail, "failover_replica_sql_error"))
    else:
        checks.append(_check("applier", "pass", "SQL thread running, no applier error"))
    if chans and any(r.get("Replica_IO_Running") != "Yes" for r in raws):
        checks.append(
            _check(
                "receiver",
                "warn",
                "IO thread not running (expected when the source is down); confirm the relay "
                "log is drained before promoting",
                "failover_replica_io_stopped",
            )
        )
    elif chans:
        checks.append(_check("receiver", "pass", "IO thread running"))

    # lag and delay
    lag_values = [c["summary"].get("lag_seconds") for c in chans if c.get("summary")]
    lags = [v for v in lag_values if v is not None]
    lag = max(lags) if lags else None
    delay = max((int(_num(r.get("SQL_Delay"))) for r in raws), default=0)
    if (lag is not None and lag >= LAG_WARN_SECONDS) or delay > 0:
        parts = []
        if lag is not None and lag >= LAG_WARN_SECONDS:
            parts.append(f"{lag}s behind the source")
        if delay > 0:
            parts.append(f"SQL_Delay {delay}s (delayed replica)")
        checks.append(_check("lag", "warn", "; ".join(parts), "failover_replica_lagging"))
    else:
        checks.append(_check("lag", "pass", "lag unknown" if lag is None else f"{lag}s behind"))

    # gap against the source and errant transactions
    gap = _gap(mariadb, gtid, variables, chans, src, gtid_report)
    unit = "bytes" if gap["method"] == "binlog_position" else "transactions"
    if src is None:
        checks.append(
            _check("gap", "skipped", "run failover_readiness on the source to measure the gap")
        )
    elif gap.get("error"):
        checks.append(_check("gap", "skipped", gap["error"]))
    elif gap["missing"] is None and gap.get("files_behind"):
        checks.append(
            _check(
                "gap",
                "warn",
                f"executing a source binlog {gap['files_behind']} file(s) behind the current one",
                "failover_replica_gtid_gap",
            )
        )
    elif gap["missing"] is None:
        checks.append(_check("gap", "skipped", "source or replica position unreadable"))
    elif gap["missing"] > 0:
        checks.append(
            _check(
                "gap",
                "warn",
                f"{gap['missing']} {unit} on the source are not executed here",
                "failover_replica_gtid_gap",
            )
        )
    else:
        checks.append(_check("gap", "pass", "executed everything the source has committed"))
    if gap.get("errant"):
        checks.append(
            _check(
                "errant",
                "fail",
                f"{gap['errant']} errant transaction(s) (executed here, absent on the source); "
                "promoting this server would spread them",
                "failover_replica_errant_gtid",
            )
        )
    elif gap.get("unverified") and mariadb:
        checks.append(
            _check(
                "errant",
                "skipped",
                f"{gap['unverified']} domain(s) hold transactions written on this server that a "
                "later replicated event hides (local writes, or its history as a former "
                "primary); compare gtid_binlog_state here and on the source",
            )
        )
    elif gap.get("unverified"):
        checks.append(
            _check(
                "errant",
                "skipped",
                f"{gap['unverified']} transaction(s) come from a server uuid that is not the "
                "current source (often a former source); run failover_readiness on the source to "
                "tell whether they are errant",
            )
        )
    elif gap["method"] == "binlog_position":
        checks.append(_check("errant", "skipped", "errant transactions need GTIDs"))
    elif gap["errant"] is None:
        checks.append(_check("errant", "skipped", "GTID state not readable"))
    else:
        checks.append(_check("errant", "pass", "no errant transactions"))

    # relay log fully applied
    relay_bad = gap["relay_unapplied"] > 0
    relay_detail = (
        f"{gap['relay_unapplied']} received transaction(s) not yet applied" if relay_bad else ""
    )
    for rc in (res.get("relay") or {}).get("channels", []):
        behind = rc.get("sql_behind_bytes")
        if behind:
            relay_bad = True
            relay_detail = relay_detail or f"SQL thread {behind} bytes behind the IO thread"
        elif rc.get("read_file") and rc.get("exec_file") and rc["read_file"] != rc["exec_file"]:
            relay_bad = True
            relay_detail = (
                relay_detail or "SQL thread is in an older source file than the IO thread"
            )
    if chans and relay_bad:
        checks.append(
            _check("relay_log", "warn", relay_detail, "failover_replica_relay_incomplete")
        )
    elif chans:
        checks.append(_check("relay_log", "pass", "relay log fully applied"))

    # read_only
    if variables.get("read_only") is None:
        checks.append(_check("read_only", "skipped", "read_only not readable"))
    elif not _on(variables.get("read_only")):
        checks.append(
            _check(
                "read_only",
                "warn",
                "read_only is OFF on a replica: stray writes become errant transactions",
                "failover_replica_not_read_only",
            )
        )
    else:
        sro = variables.get("super_read_only")
        extra = "" if sro is None else f", super_read_only {'ON' if _on(sro) else 'OFF'}"
        checks.append(_check("read_only", "pass", f"read_only ON{extra}"))

    # binary log, replica updates, format
    if variables.get("log_bin") is not None and not _on(variables.get("log_bin")):
        checks.append(
            _check(
                "binary_log",
                "fail",
                "log_bin is OFF: this server cannot serve as a source",
                "failover_replica_no_binlog",
            )
        )
    else:
        upd = variables.get("log_replica_updates", variables.get("log_slave_updates"))
        fmt = str(variables.get("binlog_format") or "").upper()
        problems = []
        code = None
        if upd is not None and not _on(upd):
            problems.append(
                "log_replica_updates is OFF: replicated transactions are missing from its binlog"
                + (", so the other replicas cannot be repointed" if peers > 1 else "")
            )
            code = "failover_replica_no_log_replica_updates"
        if fmt and fmt != "ROW":
            problems.append(f"binlog_format is {fmt}")
            code = code or "failover_replica_binlog_format"
        if problems:
            checks.append(_check("binary_log", "warn", "; ".join(problems), code))
        else:
            checks.append(
                _check("binary_log", "pass", f"binary log on, binlog_format {fmt or '?'}")
            )

    # GTID mode
    if not gtid:
        checks.append(
            _check(
                "gtid",
                "warn",
                "GTIDs are not in use: other replicas must be repointed by file and position",
                "failover_replica_not_gtid",
            )
        )
    else:
        checks.append(_check("gtid", "pass", "GTID replication"))

    # semi-sync
    semi = res.get("semi_sync") or {}
    if src is not None and src.get("semi_sync_enabled") and not semi.get("replica_enabled"):
        checks.append(
            _check(
                "semi_sync",
                "warn",
                "the source runs semi-sync but this replica does not acknowledge",
                "failover_replica_semi_sync",
            )
        )
    elif semi.get("replica_enabled"):
        checks.append(_check("semi_sync", "pass", "semi-sync replica enabled"))
    else:
        checks.append(_check("semi_sync", "pass", "semi-sync not in use"))

    # filters
    values = ((res.get("filters") or {}).get("values")) or {}
    active = sorted(k for k, v in values.items() if v)
    if active:
        checks.append(
            _check(
                "filters",
                "warn",
                "replication or binlog filters set ("
                + ", ".join(active)
                + "): this server does not hold, or will not log, every change",
                "failover_replica_filters",
            )
        )
    else:
        checks.append(_check("filters", "pass", "no replication or binlog filters"))

    blockers = [c for c in checks if c["status"] == "fail"]
    warnings = [c for c in checks if c["status"] == "warn"]
    return {
        "name": name,
        "server_id": variables.get("server_id"),
        "eligible": not blockers,
        "lag_seconds": lag,
        "gap": {k: v for k, v in gap.items() if k != "relay_unapplied"} | {"unit": unit},
        "relay_unapplied_transactions": gap["relay_unapplied"] or None,
        "blockers": blockers,
        "warnings": warnings,
        "checks": checks,
    }


def _rank_key(c: dict[str, Any]) -> tuple[Any, ...]:
    gap = c["gap"]
    return (
        not c["eligible"],
        gap.get("errant") or 0,
        gap.get("files_behind") or 0,
        gap.get("missing") or 0,
        c["relay_unapplied_transactions"] or 0,
        c["lag_seconds"] if c["lag_seconds"] is not None else 10**9,
        len(c["warnings"]),
        c["name"],
    )


_TITLES = {
    "failover_replica_sql_error": "cannot apply changes",
    "failover_replica_io_stopped": "IO thread is not running",
    "failover_replica_lagging": "is lagging or delayed",
    "failover_replica_gtid_gap": "is missing source transactions",
    "failover_replica_errant_gtid": "has errant transactions",
    "failover_replica_relay_incomplete": "has an unapplied relay log",
    "failover_replica_not_read_only": "is not read-only",
    "failover_replica_no_binlog": "has the binary log off",
    "failover_replica_no_log_replica_updates": "does not log replicated changes",
    "failover_replica_binlog_format": "does not use ROW binlog format",
    "failover_replica_not_gtid": "does not use GTIDs",
    "failover_replica_semi_sync": "does not acknowledge semi-sync",
    "failover_replica_filters": "has replication filters",
}


# One literal make_finding call per code, so the catalog test can see every code.
_EMIT: dict[str, Callable[..., dict[str, str]]] = {
    "failover_replica_sql_error": lambda *a: make_finding("failover_replica_sql_error", *a),
    "failover_replica_io_stopped": lambda *a: make_finding("failover_replica_io_stopped", *a),
    "failover_replica_lagging": lambda *a: make_finding("failover_replica_lagging", *a),
    "failover_replica_gtid_gap": lambda *a: make_finding("failover_replica_gtid_gap", *a),
    "failover_replica_errant_gtid": lambda *a: make_finding("failover_replica_errant_gtid", *a),
    "failover_replica_relay_incomplete": lambda *a: make_finding(
        "failover_replica_relay_incomplete", *a
    ),
    "failover_replica_not_read_only": lambda *a: make_finding("failover_replica_not_read_only", *a),
    "failover_replica_no_binlog": lambda *a: make_finding("failover_replica_no_binlog", *a),
    "failover_replica_no_log_replica_updates": lambda *a: make_finding(
        "failover_replica_no_log_replica_updates", *a
    ),
    "failover_replica_binlog_format": lambda *a: make_finding("failover_replica_binlog_format", *a),
    "failover_replica_not_gtid": lambda *a: make_finding("failover_replica_not_gtid", *a),
    "failover_replica_semi_sync": lambda *a: make_finding("failover_replica_semi_sync", *a),
    "failover_replica_filters": lambda *a: make_finding("failover_replica_filters", *a),
}


def _findings(candidates: Sequence[dict[str, Any]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for c in candidates:
        for chk in [*c["blockers"], *c["warnings"]]:
            code = chk.get("code")
            if code not in _TITLES:
                continue
            out.append(
                _EMIT[str(code)](
                    "critical" if chk["status"] == "fail" else "warning",
                    "replication",
                    f"Candidate {c['name']} {_TITLES[code]}",
                    chk["detail"],
                    "Resolve before promoting this replica, or pick a candidate without it "
                    "(explain_finding has the verification steps).",
                )
            )
    if candidates and not any(c["eligible"] for c in candidates):
        out.append(
            make_finding(
                "failover_no_eligible_candidate",
                "critical",
                "replication",
                "No replica is free of blockers",
                "Every inspected replica has at least one blocker.",
                "Fix the blockers listed per candidate before promoting any of them.",
            )
        )
    return out


# ---------------------------------------------------------------------------
# Discovery and the tool entry point


PRIVILEGE_ERRORS = {1044, 1045, 1142, 1143, 1227}
_SOURCE_PROBES = ("binlog", "connected_replicas", "semi_sync")


def _dump_hosts(s: Session) -> tuple[list[str], str | None]:
    """Client hosts of the Binlog Dump threads (each one is a connected replica) and, when the
    probe could not run, why (never raises)."""
    try:
        table = _processlist_table(s)
        rows = s.all(
            f"SELECT HOST FROM {table} WHERE COMMAND IN ('Binlog Dump', 'Binlog Dump GTID')"
        )
    except pymysql.err.MySQLError as exc:
        return [], str(exc.args[-1]) if exc.args else str(exc)
    hosts: list[str] = []
    for r in rows:
        host = str(r.get("HOST") or r.get("Host") or "").rsplit(":", 1)[0].lower()
        if host and host not in hosts:
            hosts.append(host)
    return hosts[: MAX_REPLICAS * 2], None


def _source_probes(here: dict[str, Any], dump_error: str | None) -> dict[str, dict[str, Any]]:
    """Source-side probes that could not run (privilege or other error), each with a reason."""
    errors = here.get("errors") or {}
    out: dict[str, dict[str, Any]] = {}
    for key in _SOURCE_PROBES:
        block = here.get(key)
        if isinstance(block, dict) and block.get("available") is False:
            out[key] = {"available": False, "reason": block.get("reason")}
        elif key in errors:
            out[key] = {"available": False, "reason": errors[key]}
    if dump_error is not None:
        out["binlog_dump_threads"] = {"available": False, "reason": dump_error}
    return out


def _probe_finding(probes: dict[str, dict[str, Any]]) -> dict[str, str]:
    names = ", ".join(sorted(probes))
    return make_finding(
        "failover_privilege_missing",
        "warning",
        "replication",
        "Source-side failover probes are unavailable to this account",
        f"These probes could not run: {names}. The ranking may be incomplete (replicas, binary "
        "log position or semi-sync state unknown).",
        "Grant the monitor account REPLICATION SLAVE (SHOW REPLICAS) and REPLICATION CLIENT, "
        "PROCESS (MariaDB: REPLICATION MASTER ADMIN, SLAVE MONITOR), or run failover_readiness "
        "with an account that has them.",
    )


def _reported(res: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for r in ((res.get("connected_replicas") or {}).get("replicas")) or []:
        norm = {normalize_replication_key(k): v for k, v in r.items()}
        sid = norm.get("Server_id", norm.get("Server_Id"))
        port = norm.get("Port")
        out.append(
            {
                "server_id": str(sid) if sid not in (None, "") else None,
                "host": str(norm.get("Host") or "").lower() or None,
                "port": str(port) if port not in (None, "") else None,
            }
        )
    return out


def _aurora_read_only(s: Session, here: dict[str, Any]) -> bool | None:
    """None unless this is Aurora; otherwise whether the instance is a reader."""
    # Aurora is MySQL and always has a server_uuid
    if s.info.flavor != "mysql" or not (here.get("variables") or {}).get("server_uuid"):
        return None
    try:
        variables = s.variables(("aurora_version", "innodb_read_only"))
    except pymysql.err.MySQLError:
        return None
    if detect_platform(variables)["name"] != "aurora":
        return None
    return _on(variables.get("innodb_read_only"))


def _proxy_block(s: Session, out: dict[str, Any]) -> None:
    """Record proxies in front of this server; promotion must update them as well."""
    try:
        info = detect_proxies(s)
    except pymysql.err.MySQLError as exc:
        out["proxy_in_path"] = {
            "detected": False,
            "reason": str(exc.args[-1]) if exc.args else str(exc),
        }
        return
    out["proxy_in_path"] = info
    if not info["detected"]:
        return
    names = ", ".join(sorted({f"{p['name']} at {p['host']}" for p in info["proxies"]})[:5])
    out["findings"].append(
        make_finding(
            "failover_proxy_in_path",
            "info",
            "replication",
            "A proxy is in the client path",
            f"Detected {names}. Promoting a replica does not redirect clients until the proxy "
            "is reconfigured.",
            "Update the proxy (writer target, backend list, health checks) as part of the "
            "promotion and verify client_activity afterwards.",
        )
    )
    extra = "Promotion must also update the proxy in front of the topology."
    out["note"] = f"{out['note']} {extra}" if out.get("note") else extra


def failover_readiness(
    s: Session,
    settings: Settings | None = None,
    source_name: str | None = None,
    opener: Opener = open_session,
    mapper: ErrorMapper | None = None,
) -> dict[str, Any]:
    """Ranked promotion candidates with blockers and warnings. Read-only."""
    from .fleet import _run_all

    try:
        here = replication_status(s, include_raw=True)
    except pymysql.err.MySQLError as exc:
        reason = str(exc.args[-1]) if exc.args else str(exc)
        denied = bool(exc.args) and exc.args[0] in PRIVILEGE_ERRORS
        return {
            "flavor": s.info.flavor,
            "version": s.info.version_str,
            "limits": {"max_replicas": MAX_REPLICAS, "checks_per_candidate": _FIXED_CHECKS},
            "role": "unknown",
            "available": False,
            "reason": reason,
            "candidates": [],
            "findings": [_probe_finding({"replication_status": {"reason": reason}})]
            if denied
            else [],
            "note": "failover_privilege_missing: replication state is not visible to this account."
            if denied
            else "Replication state could not be read.",
        }
    out: dict[str, Any] = {
        "flavor": here.get("flavor"),
        "version": here.get("version"),
        "limits": {"max_replicas": MAX_REPLICAS, "checks_per_candidate": _FIXED_CHECKS},
    }
    if _channels(here):
        out["role"] = "replica"
        cand = assess_replica(source_name or "this server", here, None)
        out["candidates"] = [{**cand, "rank": 1}]
        out["recommended"] = cand["name"] if cand["eligible"] else None
        out["note"] = (
            "Assessed alone: GTID gap and semi-sync need the source. Run failover_readiness on "
            "the source to rank every replica."
        )
        out["findings"] = _findings([cand])
        _proxy_block(s, out)
        return out

    reported = _reported(here)
    dump_hosts, dump_error = _dump_hosts(s)
    probes = _source_probes(here, dump_error)
    if not reported and not dump_hosts:
        out.update(
            role="standalone",
            available=False,
            reason="not a replica and no replicas are connected (SHOW REPLICAS and Binlog Dump "
            "threads are empty)",
            candidates=[],
            findings=[],
        )
        if probes:
            out["unavailable_probes"] = probes
            out["reason"] += "; some source-side probes were unavailable, so replicas may exist"
            out["findings"] = [_probe_finding(probes)]
            out["note"] = (
                "failover_privilege_missing: the account cannot see the replicas; grant "
                "REPLICATION SLAVE and REPLICATION CLIENT to the monitor."
            )
        reader = _aurora_read_only(s, here)
        if reader is not None:
            out["role"] = "aurora_reader" if reader else "aurora_writer"
            out["reason"] = (
                f"Aurora cluster {'reader' if reader else 'writer'}: cluster replicas share the "
                "storage volume and are not visible through SHOW REPLICA STATUS or SHOW REPLICAS"
            )
            out["note"] = (
                "Check the cluster members and failover targets in the RDS console or API."
            )
        return out

    out["role"] = "source"
    src = source_state(here)
    own = source_name or "default"
    names = [n for n in (settings.target_names() if settings else []) if n != own]
    checked = names[: MAX_REPLICAS * 2]

    def work(name: str, st: Settings, rs: Session) -> dict[str, Any]:
        return {"result": replication_status(rs, include_raw=True)}

    if mapper is None:
        from ..server.core import map_error  # actionable hint without secrets

        mapper = map_error

    entries = (
        [e for _n, e in _run_all(checked, settings, work, opener, mapper, None, time.monotonic)]
        if settings is not None and checked
        else []
    )
    ids = {r["server_id"] for r in reported if r["server_id"]}
    hostports = {(r["host"], r["port"]) for r in reported if r["host"]}
    matched: list[tuple[str, dict[str, Any]]] = []
    seen_ids: set[str] = set()
    unreachable: list[dict[str, Any]] = []
    for e in entries:
        if e["status"] != "ok":
            unreachable.append(
                {"name": e["name"], "endpoint": e["endpoint"], "hint": e.get("hint")}
            )
            continue
        res = e["result"]
        sid = str((res.get("variables") or {}).get("server_id") or "")
        st = settings.for_target(e["name"]) if settings is not None else None
        host = (st.host or "").lower() if st else ""
        port = str(st.port) if st else ""
        if _channels(res) and (
            sid in ids or (host, port) in hostports or (host in dump_hosts and not ids)
        ):
            matched.append((e["name"], res))
            seen_ids.add(sid)
    cands = [
        assess_replica(name, res, src, peers=len(matched)) for name, res in matched[:MAX_REPLICAS]
    ]
    cands.sort(key=_rank_key)
    for i, c in enumerate(cands, 1):
        c["rank"] = i
    unmatched = [r for r in reported if r["server_id"] and r["server_id"] not in seen_ids]
    over_cap = [
        {
            "server_id": str((res.get("variables") or {}).get("server_id") or "") or None,
            "host": settings.for_target(name).host if settings is not None else None,
            "port": str(settings.for_target(name).port) if settings is not None else None,
            "name": name,
            "reason": f"over the {MAX_REPLICAS}-replica cap",
        }
        for name, res in matched[MAX_REPLICAS:]
    ]
    not_checked = names[MAX_REPLICAS * 2 :]
    out.update(
        candidates=cands,
        recommended=next((c["name"] for c in cands if c["eligible"]), None),
        discovery={
            "reported_replicas": len(reported),
            "binlog_dump_hosts": len(dump_hosts),
            "targets_checked": len(checked),
            "inspected": len(cands),
            "matched": len(matched),
            "targets_not_checked": not_checked,
        },
        not_inspected=over_cap + unmatched[:MAX_REPLICAS],
        unreachable_targets=unreachable[:MAX_REPLICAS],
        source={k: v for k, v in src.items() if k in ("binlog_file", "binlog_position")},
    )
    notes = []
    if over_cap or not_checked:
        notes.append(
            f"The ranking is partial: at most {MAX_REPLICAS * 2} targets are checked and "
            f"{MAX_REPLICAS} replicas assessed per call (see not_inspected and "
            "discovery.targets_not_checked)."
        )
    if unmatched or (not cands and dump_hosts):
        if not_checked:
            notes.append("Replicas that match no checked target are not assessed.")
        else:
            notes.append(
                "Replicas the source reports that match no configured target (or whose target "
                "could not be reached) are not assessed; add them to MYSQL_TARGETS_FILE."
            )
    if notes:
        out["note"] = " ".join(notes)
    out["findings"] = _findings(cands)
    if probes:
        out["unavailable_probes"] = probes
        out["findings"].append(_probe_finding(probes))
        extra = "failover_privilege_missing: some source-side probes could not run."
        out["note"] = f"{out['note']} {extra}" if out.get("note") else extra
    _proxy_block(s, out)
    return out
