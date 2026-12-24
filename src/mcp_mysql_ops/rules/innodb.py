"""Advisor rules: innodb. Pure functions; no I/O."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from typing import Any

from ._core import Finding, _mib, _skipped, _to_float, _unavailable_reason, make_finding

ROLLBACK_MIN_SAMPLE = 1000  # commits + rollbacks since startup before the ratio means anything
ROLLBACK_WARN_PCT = 20.0
XA_PREPARED_WARN_SECONDS = 300
XA_PREPARED_CRITICAL_SECONDS = 3600


def transaction_health_findings(tx: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from ``transaction_health``: a high rollback ratio (with a minimum sample) and
    long-lived PREPARED XA branches. Instrumentation that is off goes to ``skipped``."""
    out: list[Finding] = []
    inst = tx.get("instrumentation") or {}
    if inst.get("available") is False and inst.get("setting_needed"):
        skipped.append(
            _skipped(
                "innodb.transactions",
                f"{inst.get('reason')}; {inst['setting_needed']}",
            )
        )
    total = int(_to_float(tx.get("total")) or 0)
    pct = _to_float(tx.get("rollback_pct"))
    if pct is not None and total >= ROLLBACK_MIN_SAMPLE and pct >= ROLLBACK_WARN_PCT:
        out.append(
            make_finding(
                "transaction_rollback_ratio_high",
                "warning",
                "transactions",
                "A high share of transactions end in ROLLBACK",
                f"{int(_to_float(tx.get('rollbacks')) or 0)} of {total} transactions "
                f"({pct:.1f}%) ended in ROLLBACK since startup (threshold {ROLLBACK_WARN_PCT:.0f}% "
                f"over at least {ROLLBACK_MIN_SAMPLE}).",
                "Look for deadlock retries, lock wait timeouts and application errors that "
                "abort work after it started; the error log and the deadlock analysis name the "
                "usual causes. Rolled back work still costs undo and lock time.",
            )
        )
    prepared = tx.get("xa_prepared") or {}
    count = int(_to_float(prepared.get("count")) or 0)
    oldest = _to_float(prepared.get("oldest_seconds"))
    if prepared.get("available") and count and (oldest or 0) >= XA_PREPARED_WARN_SECONDS:
        out.append(
            make_finding(
                "xa_prepared_long",
                "critical" if (oldest or 0) >= XA_PREPARED_CRITICAL_SECONDS else "warning",
                "transactions",
                "XA transactions have been PREPARED for a long time",
                f"{count} XA branch(es) in PREPARED state, the oldest for {int(oldest or 0)}s. "
                "A prepared branch keeps its locks and blocks purge until the transaction "
                "manager commits or rolls it back, and it survives a restart.",
                "Find the owner (the transaction manager or application). After confirming the "
                "global transaction is finished, the operator can resolve it with XA RECOVER and "
                "XA COMMIT or XA ROLLBACK with the listed xid.",
            )
        )
    return out


def innodb_findings(innodb: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from the innodb_metrics summary: checkpoint age and dirty page share."""
    out: list[Finding] = []
    redo = innodb.get("redo") or {}
    reason = _unavailable_reason(redo)
    if reason:
        skipped.append(_skipped("innodb.engine_status", reason))
    for key, msg in (innodb.get("errors") or {}).items():
        if not (key == "engine_status" and reason):
            skipped.append(_skipped(f"innodb.{key}", msg))
    age_pct = _to_float(redo.get("checkpoint_age_pct")) if not reason else None
    if age_pct is not None and age_pct > 75:
        out.append(
            make_finding(
                "innodb_checkpoint_age",
                "critical" if age_pct > 90 else "warning",
                "innodb",
                "InnoDB checkpoint age is close to the redo log capacity",
                f"Checkpoint age is {age_pct:.0f}% of the redo capacity "
                f"({_mib(float(redo.get('checkpoint_age_bytes') or 0))} of "
                f"{_mib(float(redo.get('capacity_bytes') or 0))}).",
                "Writers will stall (async/sync flush) when the log fills. Raise "
                "innodb_redo_log_capacity (or innodb_log_file_size) and check innodb_io_capacity "
                "and disk latency.",
            )
        )
    bp = innodb.get("buffer_pool") or {}
    dirty = _to_float(bp.get("dirty_pct"))
    max_dirty = _to_float(bp.get("max_dirty_pages_pct"))
    if dirty is not None and max_dirty is not None and dirty > max_dirty:
        out.append(
            make_finding(
                "innodb_dirty_pages_over_max",
                "warning",
                "innodb",
                "Dirty pages exceed innodb_max_dirty_pages_pct",
                f"{dirty:.1f}% of buffer pool pages are dirty; innodb_max_dirty_pages_pct = "
                f"{max_dirty:g}%.",
                "Flushing is behind the write load: review innodb_io_capacity(_max), "
                "innodb_page_cleaners and storage latency.",
            )
        )
    out += _temp_tablespace_findings(innodb.get("temp_tablespace") or {})
    if innodb.get("transactions"):
        out += transaction_health_findings(innodb["transactions"], skipped)
    return out


TEMP_TABLESPACE_WARN_BYTES = 5 * 1024**3


def _temp_tablespace_findings(temp: dict[str, Any]) -> list[Finding]:
    total = _to_float(temp.get("total_bytes"))
    if not temp.get("available") or total is None or total < TEMP_TABLESPACE_WARN_BYTES:
        return []
    pool = temp.get("session_pool") or {}
    return [
        make_finding(
            "innodb_temp_tablespace_large",
            "warning",
            "innodb",
            "InnoDB temporary tablespaces are large",
            f"ibtmp1 holds {_mib(float(temp.get('ibtmp_bytes') or 0))} and the session temporary "
            f"pool {_mib(float(pool.get('size_bytes') or 0))} ({_mib(total)} together). The "
            "space is only returned on restart (ibtmp1) or when sessions disconnect.",
            "Find the statements building big temporary tables (digest_detail shows "
            "tmp_disk_tables), cap ibtmp1 with innodb_temp_data_file_path and keep disk headroom.",
        )
    ]


def _transaction_findings(trx: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    reason = _unavailable_reason(trx)
    if reason:
        skipped.append(_skipped("long_transactions", reason))
        return []
    out: list[Finding] = []
    rows = trx.get("transactions") or []
    if rows:
        oldest = max(int(_to_float(r.get("age_seconds")) or 0) for r in rows)
        out.append(
            make_finding(
                "long_transactions",
                "critical" if oldest > 3600 else "warning",
                "transactions",
                f"{len(rows)} transaction(s) open for more than 5 minutes",
                f"Oldest is {oldest}s old (thread {rows[0].get('pid')}).",
                "Commit or roll back the session; long transactions hold locks and block purge.",
            )
        )
    hll = _to_float(trx.get("history_list_length"))
    if hll is not None and hll > 100_000:
        out.append(
            make_finding(
                "history_list_length",
                "critical" if hll > 1_000_000 else "warning",
                "transactions",
                "InnoDB history list is long",
                f"History list length = {int(hll)}: purge is behind, usually because of an old "
                "read view.",
                "Find the oldest transaction (long_transactions) and end it.",
            )
        )
    return out


BLOCKING_FANOUT_WARNING = 5  # one root blocking this many sessions is a warning


def _pid_or_none(value: Any) -> int | None:
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _find_cycles(blockers_of: dict[int, set[int]]) -> list[list[int]]:
    """Cycles in the waiter -> blocker graph (iterative DFS; defensive, InnoDB resolves them)."""
    cycles: list[list[int]] = []
    seen_cycles: set[frozenset[int]] = set()
    done: set[int] = set()
    for start in sorted(blockers_of):
        if start in done:
            continue
        stack: list[tuple[int, Any]] = [(start, iter(sorted(blockers_of.get(start, ()))))]
        path = [start]
        on_path = {start}
        while stack:
            node, it = stack[-1]
            nxt = next(it, None)
            if nxt is None:
                stack.pop()
                path.pop()
                on_path.discard(node)
                done.add(node)
                continue
            if nxt in on_path:
                cyc = path[path.index(nxt) :]
                key = frozenset(cyc)
                if key not in seen_cycles:
                    seen_cycles.add(key)
                    cycles.append(cyc)
            elif nxt not in done:
                stack.append((nxt, iter(sorted(blockers_of.get(nxt, ())))))
                path.append(nxt)
                on_path.add(nxt)
    return cycles


def build_blocking_tree(
    row_waits: Sequence[dict[str, Any]], sessions: dict[Any, dict[str, Any]] | None = None
) -> dict[str, Any]:
    """Roots of the row-lock wait graph with waiter counts. Pure.

    ``row_waits``: rows of lock_waits (waiting_pid, blocking_pid, wait_seconds, blocking_query,
    object_schema, object_name). ``sessions``: pid -> {user, host, command, time, trx_started,
    trx_age_seconds}. A root is a blocking pid that is not itself waiting. It is ``idle_in_trx``
    when every blocking_query is NULL and its processlist COMMAND is 'Sleep'.
    """
    by_pid = {_pid_or_none(k): v for k, v in (sessions or {}).items()}
    waiters_of: dict[int, set[int]] = {}  # blocker -> direct waiters
    blockers_of: dict[int, set[int]] = {}  # waiter -> blockers
    wait_secs: dict[int, float] = {}
    info: dict[int, dict[str, Any]] = {}
    for w in row_waits:
        waiter, blocker = _pid_or_none(w.get("waiting_pid")), _pid_or_none(w.get("blocking_pid"))
        if waiter is None or blocker is None:
            continue
        waiters_of.setdefault(blocker, set()).add(waiter)
        blockers_of.setdefault(waiter, set()).add(blocker)
        secs = _to_float(w.get("wait_seconds")) or 0.0
        wait_secs[waiter] = max(wait_secs.get(waiter, 0.0), secs)
        rec = info.setdefault(blocker, {"queries": [], "tables": set()})
        rec["queries"].append(w.get("blocking_query"))
        if w.get("object_name"):
            schema = w.get("object_schema")
            rec["tables"].add(f"{schema}.{w['object_name']}" if schema else str(w["object_name"]))

    roots: list[dict[str, Any]] = []
    for pid in sorted(waiters_of):
        if pid in blockers_of:
            continue  # itself waiting: not a root
        reached: set[int] = set()
        frontier = list(waiters_of[pid])
        while frontier:
            n = frontier.pop()
            if n in reached or n == pid:
                continue
            reached.add(n)
            frontier.extend(waiters_of.get(n, ()))
        sess = by_pid.get(pid) or {}
        command = sess.get("command")
        idle = all(q is None for q in info[pid]["queries"]) and command == "Sleep"
        user, host = sess.get("user"), sess.get("host")
        action = (
            f"Investigate pid {pid}: idle in an open transaction holding locks for "
            f"{len(reached)} session(s); ask the owner to commit or roll back, or end it "
            f"with KILL {pid} after checking (nothing is executed by this server)."
            if idle
            else f"Investigate pid {pid} (blocks {len(reached)} session(s)); wait for it "
            "or end it only after checking what it is doing."
        )
        roots.append(
            {
                "pid": pid,
                "user": user,
                "host": host,
                "user_host": f"{user}@{host}" if user is not None else None,
                "command": command,
                "idle_in_trx": idle,
                "idle_seconds": sess.get("time") if idle else None,
                "trx_started": sess.get("trx_started"),
                "trx_age_seconds": sess.get("trx_age_seconds"),
                "direct_waiters": len(waiters_of[pid]),
                "waiter_count": len(reached),
                "max_wait_seconds": int(max((wait_secs.get(n, 0.0) for n in reached), default=0)),
                "tables": sorted(info[pid]["tables"]),
                "blocking_query": next((q for q in info[pid]["queries"] if q), None),
                "suggested_action": action,
            }
        )
    roots.sort(key=lambda r: (-r["waiter_count"], r["pid"]))
    return {
        "roots": roots,
        "waiting_sessions": len(blockers_of),
        "cycles": _find_cycles(blockers_of),
    }


def _blocking_findings(tree: Any) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(tree, dict):
        return out
    for r in tree.get("roots") or []:
        n, pid = r.get("waiter_count", 0), r.get("pid")
        if r.get("idle_in_trx"):
            out.append(
                make_finding(
                    "idle_transaction_blocking",
                    "critical",
                    "locks",
                    f"Idle transaction (pid {pid}) is blocking {n} session(s)",
                    f"Thread {pid} ({r.get('user_host')}) runs no statement (Sleep) but holds row "
                    f"locks on {', '.join(r.get('tables') or []) or 'unknown tables'}; "
                    f"{n} session(s) wait, longest {r.get('max_wait_seconds')}s; transaction age "
                    f"{r.get('trx_age_seconds')}s.",
                    f"Investigate pid {pid} in session_detail or long_transactions; ask the owner "
                    f"to commit/roll back, or kill pid {pid} if abandoned.",
                )
            )
        elif n >= BLOCKING_FANOUT_WARNING:
            out.append(
                make_finding(
                    "blocking_root_fanout",
                    "warning",
                    "locks",
                    f"Session {pid} is blocking {n} sessions",
                    f"Root blocker {pid} ({r.get('user_host')}) holds locks that {n} sessions "
                    f"wait for; longest wait {r.get('max_wait_seconds')}s.",
                    f"Investigate pid {pid} (session_detail); end it only after checking.",
                )
            )
    for cyc in tree.get("cycles") or []:
        out.append(
            make_finding(
                "lock_wait_cycle",
                "warning",
                "locks",
                "Cycle in the lock wait graph",
                f"Sessions {cyc} wait for each other; InnoDB normally rolls one back.",
                "Check deadlock_analysis.",
            )
        )
    return out


def _lock_findings(locks: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    out: list[Finding] = []
    row_waits = locks.get("row_lock_waits")
    reason = _unavailable_reason(row_waits)
    if reason:
        skipped.append(_skipped("lock_waits.row_locks", reason))
    elif row_waits:
        longest = max(int(_to_float(w.get("wait_seconds")) or 0) for w in row_waits)
        # one row per (requesting lock, blocking lock) pair: count waiters, not rows
        waiters = {
            w.get("waiting_trx_id") if w.get("waiting_pid") is None else w["waiting_pid"]
            for w in row_waits
        }
        out.append(
            make_finding(
                "row_lock_waits",
                "critical" if longest >= 60 else "warning",
                "locks",
                f"{len(waiters)} session(s) waiting for row locks",
                f"Longest wait {longest}s; blocking thread {row_waits[0].get('blocking_pid')}.",
                "Inspect lock_waits and end or fix the blocking transaction.",
            )
        )
    out += _blocking_findings(locks.get("blocking_tree"))
    mdl = locks.get("metadata_lock_waits")
    reason = _unavailable_reason(mdl)
    if reason:
        skipped.append(_skipped("lock_waits.metadata_locks", reason))
    elif mdl:
        pending = [m for m in mdl if m.get("lock_status") == "PENDING"]
        if pending:
            longest = max(int(_to_float(m.get("time_seconds")) or 0) for m in pending)
            tables = sorted({f"{m.get('object_schema')}.{m.get('object_name')}" for m in pending})
            out.append(
                make_finding(
                    "metadata_lock_waits",
                    "critical" if longest >= 300 else "warning",
                    "locks",
                    "DDL or statements waiting for a metadata lock",
                    f"{len(pending)} pending request(s) on {', '.join(tables[:5])}; longest "
                    f"{longest}s. New queries on those tables queue behind the pending ALTER.",
                    "Find the session holding the GRANTED lock (usually an open transaction) in "
                    "lock_waits and end it.",
                )
            )
    return out


DDL_LONG_SECONDS = 3600
DDL_BLOCKED_CRITICAL = 5


def _ddl_findings(ddl: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Warning for DDL running over an hour, critical when 5+ sessions queue behind its lock."""
    reason = _unavailable_reason(ddl)
    if reason:
        skipped.append(_skipped("ddl_progress", reason))
        return []
    skipped.extend(ddl.get("skipped_checks") or [])
    out: list[Finding] = []
    for d in ddl.get("ddl") or []:
        pid = d.get("pid")
        where = f"{d.get('schema') + '.' if d.get('schema') else ''}{d.get('table') or '?'}"
        blocked = int(_to_float(d.get("blocked_sessions")) or 0)
        elapsed = int(_to_float(d.get("elapsed_seconds")) or 0)
        pct = d.get("percent_done")
        progress = f", {pct}% done" if pct is not None else ""
        if blocked >= DDL_BLOCKED_CRITICAL:
            out.append(
                make_finding(
                    "ddl_blocking_sessions",
                    "critical",
                    "locks",
                    f"{blocked} session(s) queued behind DDL on {where}",
                    f"Thread {pid} has run DDL on {where} for {elapsed}s{progress}; {blocked} "
                    "sessions wait for its metadata lock and new queries on the table queue too.",
                    "Run ddl_progress and lock_waits: if the DDL waits on an older open "
                    "transaction, ask its owner to commit or roll back; otherwise let it finish. "
                    "Nothing is killed automatically.",
                )
            )
        if elapsed > DDL_LONG_SECONDS:
            out.append(
                make_finding(
                    "ddl_long_running",
                    "warning",
                    "locks",
                    f"DDL on {where} has run for over an hour",
                    f"Thread {pid} has run for {elapsed}s{progress}.",
                    "Check ddl_progress for the stage and a rough ETA; plan for the table to stay "
                    "locked for writes at the start and end of an online ALTER.",
                )
            )
    return out


DEADLOCK_RECENT_SECONDS = 3600  # a deadlock younger than this is a health warning


def _deadlock_findings(dl: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Warn when the latest detected deadlock is less than DEADLOCK_RECENT_SECONDS old."""
    reason = _unavailable_reason(dl)
    if reason:
        skipped.append(_skipped("deadlock", reason))
        return []
    latest = dl.get("latest") or {}
    age = dl.get("age_seconds")
    if not latest.get("found") or latest.get("parse_error") or age is None:
        return []
    if age >= DEADLOCK_RECENT_SECONDS:
        return []
    tables = latest.get("tables") or []
    indexes = sorted(
        {
            f"{lk['index']} on {lk['table']}"
            for tx in latest.get("transactions") or []
            for lk in [*tx.get("holds", []), tx.get("waits_for")]
            if lk and lk.get("index")
        }
    )
    victim = (latest.get("victim") or {}).get("trx_id")
    count = dl.get("deadlock_count")
    detail = (
        f"Deadlock at {latest.get('timestamp')} ({age // 60} min ago) between transactions on "
        f"{', '.join(tables) or 'unknown tables'}; index {', '.join(indexes) or 'unknown'}; "
        f"transaction {victim} was rolled back"
        + (f"; {count} deadlock(s) since start" if count is not None else "")
        + "."
    )
    return [
        make_finding(
            "recent_deadlock",
            "warning",
            "locks",
            "InnoDB deadlock in the last hour",
            detail,
            "Read deadlock_analysis for the statements and locks involved. Make transactions "
            "touch rows in the same order, keep them short, and retry on error 1213.",
        )
    ]


# ---------------------------------------------------------------------------
# Error log findings (feeds health_check)

CRITICAL_ERROR_CODES = {
    "MY-013183": "InnoDB assertion failure",
    "MY-012574": "InnoDB corruption",
}
ERROR_LOG_WINDOW_MINUTES = 60
_ERROR_PRIORITIES = {"System", "Error"}


def _error_log_findings(el: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    reason = _unavailable_reason(el)
    if reason:
        skipped.append(_skipped("error_log", reason))
        return []
    entries = [e for e in el.get("entries") or [] if e.get("prio") in _ERROR_PRIORITIES]
    if not entries:
        return []
    codes: dict[str, int] = defaultdict(int)
    for e in entries:
        codes[str(e.get("error_code") or "unknown")] += 1
    top = sorted(codes.items(), key=lambda kv: (-kv[1], kv[0]))[:5]
    top_text = ", ".join(f"{code} x{n}" for code, n in top)
    out: list[Finding] = []
    critical = sorted(c for c in codes if c in CRITICAL_ERROR_CODES)
    if critical:
        what = ", ".join(f"{c} ({CRITICAL_ERROR_CODES[c]})" for c in critical)
        out.append(
            make_finding(
                "error_log_critical",
                "critical",
                "errors",
                "Serious errors in the MySQL error log",
                f"Seen in the last {ERROR_LOG_WINDOW_MINUTES} minutes: {what}.",
                "Run error_log with min_priority='Error' and check the host and storage; "
                "plan a restore or failover if corruption is confirmed.",
            )
        )
    out.append(
        make_finding(
            "error_log_errors",
            "warning",
            "errors",
            f"{len(entries)} error-priority entries in the error log in the last "
            f"{ERROR_LOG_WINDOW_MINUTES} minutes",
            f"Top error codes: {top_text}.",
            "Run error_log to read the messages.",
        )
    )
    return out
