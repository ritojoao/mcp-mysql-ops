"""Advisor rules: status. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ..compat import ServerInfo, detect_platform
from ._core import (
    _RANK,
    Finding,
    _is_on,
    _skipped,
    _to_float,
    _unavailable_reason,
    counts_by_severity,
    make_finding,
    sort_findings,
)
from .accounts import _account_findings, client_findings
from .backup import backup_findings
from .config import review_config
from .innodb import (
    _ddl_findings,
    _deadlock_findings,
    _error_log_findings,
    _lock_findings,
    _transaction_findings,
    innodb_findings,
)
from .queries import _query_review_health, account_workload_findings, slow_log_findings
from .replication import _replication_findings, cluster_findings, role_from_replication
from .schema import capacity_findings, fk_mismatch_findings, stored_object_findings

# ---------------------------------------------------------------------------
# Status findings (turns SHOW GLOBAL STATUS counters into structured findings)


def status_findings(
    status: dict[str, Any], variables: dict[str, Any], info: ServerInfo | None = None
) -> list[Finding]:
    """Structured version of the findings list in tools.summarize_status."""

    def g(key: str) -> float:
        return _to_float(status.get(key)) or 0.0

    max_conn = _to_float(variables.get("max_connections")) or 0.0
    reads, read_requests = g("Innodb_buffer_pool_reads"), g("Innodb_buffer_pool_read_requests")
    hit_ratio = (1 - reads / read_requests) * 100 if read_requests else None
    tmp_tables = g("Created_tmp_tables")
    tmp_disk_pct = g("Created_tmp_disk_tables") / tmp_tables * 100 if tmp_tables else 0.0
    pages_total = g("Innodb_buffer_pool_pages_total")
    dirty_pct = g("Innodb_buffer_pool_pages_dirty") / pages_total * 100 if pages_total else 0.0
    conn_pct = g("Max_used_connections") / max_conn * 100 if max_conn else None
    aborted_pct = g("Aborted_connects") / g("Connections") * 100 if g("Connections") else 0.0

    out: list[Finding] = []
    if conn_pct is not None and conn_pct >= 85:
        out.append(
            make_finding(
                "status_connections_peak",
                "critical" if conn_pct >= 95 else "warning",
                "connections",
                "Connection peak close to max_connections",
                f"Peak connections reached {conn_pct:.0f}% of max_connections.",
                "Find leaking or oversized pools "
                "(connection_summary) before raising max_connections.",
            )
        )
    if hit_ratio is not None and read_requests > 10_000 and hit_ratio < 99:
        out.append(
            make_finding(
                "status_buffer_pool_hit_ratio",
                "warning" if hit_ratio < 95 else "info",
                "innodb",
                "Low InnoDB buffer pool hit ratio",
                f"InnoDB buffer pool hit ratio is {hit_ratio:.2f}% (< 99%).",
                "Compare innodb_buffer_pool_size with the working set; "
                "the counter also includes warm-up.",
            )
        )
    if tmp_tables > 100 and tmp_disk_pct > 25:
        out.append(
            make_finding(
                "status_tmp_disk_tables",
                "warning",
                "queries",
                "Many implicit temp tables spill to disk",
                f"{tmp_disk_pct:.0f}% of implicit temp tables went to disk.",
                "Run query_review to find the statements responsible (or top_queries ordered "
                "by tmp_disk_tables); review tmp_table_size/max_heap_table_size.",
            )
        )
    if aborted_pct > 5 and g("Connections") > 100:
        out.append(
            make_finding(
                "status_aborted_connects",
                "warning",
                "connections",
                "High share of aborted connection attempts",
                f"{aborted_pct:.1f}% of connection attempts were aborted.",
                "Look for bad credentials, network problems or health "
                "checks that open and drop sockets.",
            )
        )
    if g("Select_full_join") > 0:
        out.append(
            make_finding(
                "status_select_full_join",
                "info",
                "queries",
                "Joins without a usable index",
                f"Select_full_join = {int(g('Select_full_join'))} (joins without usable index).",
                "Run query_review to find the statements responsible (or top_queries ordered "
                "by no_index_used).",
            )
        )
    if dirty_pct > 75:
        out.append(
            make_finding(
                "status_dirty_pages",
                "warning",
                "innodb",
                "Buffer pool mostly dirty pages",
                f"{dirty_pct:.0f}% of buffer pool pages are dirty.",
                "Check redo log size and innodb_io_capacity; flushing may be falling behind.",
            )
        )
    out += status_counter_findings(status, variables)
    out += conn_saturation_findings(status, variables, info)
    return out


# ---------------------------------------------------------------------------
# Status-counter rule pack: redo log waits, binlog cache spill, temp-file churn

BINLOG_CACHE_SPILL_MIN_DISK_USE = 100  # ignore a handful of spills
BINLOG_CACHE_SPILL_PCT = 5.0  # Binlog_cache_disk_use / Binlog_cache_use
BINLOG_CACHE_SPILL_WARN_PCT = 25.0
TMP_FILES_PER_SECOND = 0.5  # sustained Created_tmp_files rate
TMP_FILES_MIN_UPTIME_SECONDS = 600


def _redo_hint(variables: dict[str, Any]) -> str:
    """Name the redo log size variable the server has (MySQL 8.0.30+ vs 5.7/MariaDB)."""
    if _to_float(variables.get("innodb_redo_log_capacity")):
        return "innodb_redo_log_capacity"
    return "innodb_log_file_size"


def _log_waits_finding(status: dict[str, Any], variables: dict[str, Any]) -> Finding | None:
    waits = _to_float(status.get("Innodb_log_waits"))
    if waits is None or waits <= 0:
        return None
    buf = variables.get("innodb_log_buffer_size")
    size_var = _redo_hint(variables)
    return make_finding(
        "status_innodb_log_waits",
        "warning",
        "innodb",
        "Transactions waited for space in the InnoDB log buffer",
        f"Innodb_log_waits = {int(waits)}"
        + (f" with innodb_log_buffer_size = {buf}" if buf not in (None, "") else "")
        + ": sessions had to wait for the log buffer to be flushed before they could write redo.",
        f"Raise innodb_log_buffer_size and check that the redo log ({size_var}) is large enough "
        "for the write rate; large BLOB or bulk writes need a bigger buffer.",
    )


def _binlog_cache_finding(status: dict[str, Any], variables: dict[str, Any]) -> Finding | None:
    parts: list[str] = []
    worst = 0.0
    for use_name, disk_name, size_var in (
        ("Binlog_cache_use", "Binlog_cache_disk_use", "binlog_cache_size"),
        ("Binlog_stmt_cache_use", "Binlog_stmt_cache_disk_use", "binlog_stmt_cache_size"),
    ):
        use, disk = _to_float(status.get(use_name)), _to_float(status.get(disk_name))
        if not use or disk is None or disk < BINLOG_CACHE_SPILL_MIN_DISK_USE:
            continue
        pct = disk / use * 100
        if pct < BINLOG_CACHE_SPILL_PCT:
            continue
        worst = max(worst, pct)
        size = variables.get(size_var)
        parts.append(
            f"{disk_name} / {use_name} = {pct:.0f}% ({int(disk)} of {int(use)})"
            + (f", {size_var} = {size}" if size not in (None, "") else "")
        )
    if not parts:
        return None
    return make_finding(
        "status_binlog_cache_spill",
        "warning" if worst >= BINLOG_CACHE_SPILL_WARN_PCT else "info",
        "replication",
        "Transactions spill the binary log cache to temporary files",
        "; ".join(parts)
        + ". Transactions larger than the cache are written to a temp file before commit.",
        "Raise binlog_cache_size (and binlog_stmt_cache_size for non-transactional work), "
        "mindful that it is allocated per session; or break up very large transactions.",
    )


def _tmp_files_finding(status: dict[str, Any], variables: dict[str, Any]) -> Finding | None:
    files, uptime = _to_float(status.get("Created_tmp_files")), _to_float(status.get("Uptime"))
    if files is None or not uptime or uptime < TMP_FILES_MIN_UPTIME_SECONDS:
        return None
    rate = files / uptime
    if rate <= TMP_FILES_PER_SECOND:
        return None
    return make_finding(
        "status_tmp_files_growth",
        "info",
        "queries",
        "Temporary files are created at a high rate",
        f"Created_tmp_files = {int(files)} ({rate:.2f}/s over the uptime). Filesorts and merges "
        "that outgrow sort_buffer_size, and binary log cache spills, create these files.",
        "Run query_review to find the sorts responsible; compare sort_buffer_size and "
        "tmpdir speed, and check Binlog_cache_disk_use before raising buffers.",
    )


def status_counter_findings(status: dict[str, Any], variables: dict[str, Any]) -> list[Finding]:
    """Rules over counters of SHOW GLOBAL STATUS; a counter the server lacks skips its rule.

    Table open churn (Table_open_cache_overflows, Opened_tables) is table_open_cache_small in
    rules/config.py and is not repeated here.
    """
    out: list[Finding] = []
    for rule in (_log_waits_finding, _binlog_cache_finding, _tmp_files_finding):
        found = rule(status, variables)
        if found:
            out.append(found)
    return out


# ---------------------------------------------------------------------------
# Connection saturation and thread-cache forecast (counters already in SHOW GLOBAL STATUS)

CONN_HEADROOM_WARN_PCT = 80.0  # Threads_connected / max_connections now
CONN_HEADROOM_CRIT_PCT = 95.0
CONN_MAX_USED_INFO_PCT = 70.0  # Max_used_connections / max_connections; from 85% on
CONN_MAX_USED_PEAK_PCT = 85.0  # status_connections_peak already reports the peak
THREAD_CACHE_MISS_WARN_PCT = 10.0  # Threads_created / Connections (config_review warns at 1%)
THREAD_CACHE_MIN_CONNECTIONS = 1000
CONN_ERRORS_CRIT_COUNT = 100
CONN_ERRORS_CRIT_PCT = 1.0  # of all connection attempts


def _pool_hint(info: ServerInfo | None) -> str:
    """Thread-pool advice that is valid on the flavor (a pool is not on every server)."""
    if info is None:
        return (
            "MariaDB: thread_handling = pool-of-threads. MySQL 8: the thread pool exists only in "
            "Enterprise Edition and Percona Server."
        )
    if info.is_mariadb:
        return "Consider thread_handling = pool-of-threads (set in the config, restart required)."
    return (
        "A server-side thread pool exists only in MySQL Enterprise Edition and Percona Server; "
        "on Community use an application or proxy connection pool."
    )


def conn_saturation_summary(status: dict[str, Any], variables: dict[str, Any]) -> dict[str, Any]:
    """Ratios behind the connection saturation rules; a missing counter yields None. Pure."""

    def g(key: str) -> float | None:
        return _to_float(status.get(key))

    max_conn = _to_float(variables.get("max_connections"))
    conns = g("Connections")
    created = g("Threads_created")

    def pct(num: float | None, den: float | None) -> float | None:
        return round(num / den * 100, 2) if num is not None and den else None

    tc = _to_float(variables.get("innodb_thread_concurrency"))
    running = g("Threads_running")
    miss = pct(created, conns)
    return {
        "max_connections": int(max_conn) if max_conn else None,
        "threads_connected": g("Threads_connected"),
        "threads_running": running,
        "headroom_pct": pct(g("Threads_connected"), max_conn),
        "max_used_pct": pct(g("Max_used_connections"), max_conn),
        "max_used_connections_time": status.get("Max_used_connections_time"),
        "innodb_thread_concurrency": int(tc) if tc is not None else None,
        "threads_running_vs_concurrency": (
            f"{int(running)} running vs innodb_thread_concurrency {int(tc)}"
            if running is not None and tc
            else None
        ),
        "aborted_connects_pct": pct(g("Aborted_connects"), conns),
        "aborted_clients_pct": pct(g("Aborted_clients"), conns),
        "connection_errors_max_connections": g("Connection_errors_max_connections"),
        "thread_cache_size": variables.get("thread_cache_size"),
        "thread_cache_miss_pct": miss,
        "thread_cache_hit_pct": round(100 - miss, 2) if miss is not None else None,
        "cpu_hint": "Threads_running well above the CPU core count means queueing on CPU; "
        "compare with nproc on the host (not readable through SQL).",
    }


def conn_saturation_findings(
    status: dict[str, Any], variables: dict[str, Any], info: ServerInfo | None = None
) -> list[Finding]:
    """Connection headroom, historic peak, thread-cache misses and refused connections. Pure.

    A counter or variable the server lacks skips its rule.
    """
    sm = conn_saturation_summary(status, variables)
    out: list[Finding] = []
    head = sm["headroom_pct"]
    if head is not None and head >= CONN_HEADROOM_WARN_PCT:
        out.append(
            make_finding(
                "conn_headroom_low",
                "critical" if head >= CONN_HEADROOM_CRIT_PCT else "warning",
                "connections",
                "Few free connection slots left",
                f"Threads_connected is {head:.0f}% of max_connections ({sm['max_connections']}); "
                f"Threads_running = {sm['threads_running']}.",
                "Find idle or leaking clients with connection_summary and shorten wait_timeout "
                "or pool sizes before raising max_connections (each connection costs memory). "
                + _pool_hint(info),
            )
        )
    used = sm["max_used_pct"]
    if used is not None and CONN_MAX_USED_INFO_PCT <= used < CONN_MAX_USED_PEAK_PCT:
        when = sm["max_used_connections_time"]
        out.append(
            make_finding(
                "conn_max_used_ratio_high",
                "info",
                "connections",
                "Connection peak has used most of max_connections",
                f"Max_used_connections is {used:.0f}% of max_connections"
                + (f", reached at {when}" if when else "")
                + ".",
                "Check whether the peak is a recurring burst (pool warm-up, deploys) with "
                "connection_summary; size max_connections for the real peak plus headroom.",
            )
        )
    miss = sm["thread_cache_miss_pct"]
    conns = _to_float(status.get("Connections")) or 0.0
    pooled = str(variables.get("thread_handling", "")).lower() == "pool-of-threads"
    if (
        miss is not None
        and not pooled
        and conns >= THREAD_CACHE_MIN_CONNECTIONS
        and miss >= THREAD_CACHE_MISS_WARN_PCT
    ):
        out.append(
            make_finding(
                "thread_cache_miss_high",
                "warning",
                "connections",
                "Most new connections need a freshly created thread",
                f"Thread cache hit ratio is {sm['thread_cache_hit_pct']:.1f}% "
                f"(Threads_created / Connections = {miss:.1f}% over {int(conns)} connections, "
                f"thread_cache_size = {variables.get('thread_cache_size', 'unknown')}).",
                "Raise thread_cache_size toward the usual concurrent client count (up to about "
                "100) or reuse connections with a pool. " + _pool_hint(info),
            )
        )
    refused = sm["connection_errors_max_connections"]
    if refused:
        share = refused / conns * 100 if conns else 0.0
        out.append(
            make_finding(
                "conn_errors_max_connections",
                "critical"
                if refused >= CONN_ERRORS_CRIT_COUNT or share >= CONN_ERRORS_CRIT_PCT
                else "warning",
                "connections",
                "Connections were refused because max_connections was reached",
                f"Connection_errors_max_connections = {int(refused)} "
                f"({share:.2f}% of {int(conns)} attempts).",
                "Clients got 'Too many connections'. Find the heaviest clients with "
                "client_activity, cap pool sizes, then raise max_connections only with memory "
                "headroom. " + _pool_hint(info),
            )
        )
    return out


# ---------------------------------------------------------------------------
# Status sample (per-second rates between two SHOW GLOBAL STATUS snapshots)

SAMPLE_MISS_RATIO_PCT = 1.0
SAMPLE_MISS_MIN_REQUESTS = 1000  # fewer buffer pool read requests than this say nothing
SAMPLE_TMP_DISK_PER_S = 1.0
SAMPLE_THREADS_RUNNING = 32


def status_sample_findings(sample: dict[str, Any]) -> list[Finding]:
    """Findings for the interval measured by tools.status_sample. Pure."""
    out: list[Finding] = []
    rates = sample.get("rates_per_second") or {}
    bp = sample.get("buffer_pool") or {}
    resets = sample.get("counter_resets") or []
    if resets:
        why = (
            "the server restarted"
            if sample.get("server_restarted")
            else "FLUSH STATUS or a restart reset them"
        )
        out.append(
            make_finding(
                "sample_counter_reset",
                "info",
                "status",
                "Status counters were reset during the sample",
                f"{len(resets)} counter(s) went backwards ({', '.join(resets[:6])}"
                f"{', ...' if len(resets) > 6 else ''}): {why}. Their rates are reported as null.",
                "Run status_sample again to get a clean interval.",
            )
        )
    miss = _to_float(bp.get("miss_ratio_pct"))
    if (
        miss is not None
        and miss > SAMPLE_MISS_RATIO_PCT
        and (_to_float(bp.get("read_requests_in_interval")) or 0) >= SAMPLE_MISS_MIN_REQUESTS
    ):
        out.append(
            make_finding(
                "sample_buffer_pool_misses",
                "warning",
                "innodb",
                "Buffer pool miss ratio is high right now",
                f"{miss:.2f}% of buffer pool read requests went to disk during the interval "
                f"(threshold {SAMPLE_MISS_RATIO_PCT:g}%).",
                "Check whether the working set fits innodb_buffer_pool_size; look for scans in "
                "query_review.",
            )
        )
    tmp = _to_float(rates.get("Created_tmp_disk_tables"))
    if tmp is not None and tmp > SAMPLE_TMP_DISK_PER_S:
        out.append(
            make_finding(
                "sample_tmp_disk_tables",
                "warning",
                "queries",
                "On-disk temporary tables are being created",
                f"{tmp:.1f} tables/s went to disk during the interval "
                f"(threshold {SAMPLE_TMP_DISK_PER_S:g}/s).",
                "Find the statements with query_review (tmp_disk_tables) and check "
                "tmp_table_size / max_heap_table_size.",
            )
        )
    running = _to_float((sample.get("gauges") or {}).get("Threads_running"))
    if running is not None and running > SAMPLE_THREADS_RUNNING:
        out.append(
            make_finding(
                "sample_threads_running",
                "warning",
                "connections",
                "Many threads are running at once",
                f"Threads_running = {running:.0f} at the end of the interval "
                f"(threshold {SAMPLE_THREADS_RUNNING}).",
                "Look at processlist and lock_waits for a pile-up behind a lock or a slow query.",
            )
        )
    aborted = _to_float(rates.get("Aborted_connects"))
    if aborted is not None and aborted > 0:
        out.append(
            make_finding(
                "sample_aborted_connects",
                "warning",
                "connections",
                "Connection attempts are failing",
                f"{aborted:.2f} aborted connects/s during the interval.",
                "Check for wrong credentials, a port scanner, SSL errors or connect_timeout "
                "problems (error_log, connection_summary).",
            )
        )
    return out


def evaluate_health(inputs: dict[str, Any]) -> dict[str, Any]:
    """Build the ranked health report from gathered inputs. Pure.

    Every key is optional; a missing key means that check was not run. A value shaped
    ``{"available": False, "reason": ...}`` moves the check to ``skipped_checks``.
    Keys: server, info, variables, status, user_data_bytes, replication, innodb, long_transactions,
    lock_waits, ddl, deadlock, users, cluster, access, error_log, query_review, clients,
    slow_log (optional), backup, skipped_checks.
    """
    skipped: list[dict[str, str]] = list(inputs.get("skipped_checks") or [])
    findings: list[Finding] = []
    variables = inputs.get("variables") or {}
    platform = inputs.get("platform") or detect_platform(variables)

    if inputs.get("status") is not None:
        findings += status_findings(inputs["status"], variables, inputs.get("info"))
    if inputs.get("info") is not None and variables:
        role = inputs.get("role")
        if role is None and inputs.get("replication") is not None:
            if _unavailable_reason(inputs["replication"]) is None:
                role = role_from_replication(inputs["replication"], variables)
                if role["replica"] is None:
                    skipped.append(
                        _skipped(
                            "config_review.replication_role",
                            "replica role could not be read; replication rules partly skipped",
                        )
                    )
        filters = (inputs.get("replication") or {}).get("filters")
        fvalues = filters.get("values") if isinstance(filters, dict) else None
        findings += review_config(
            # replica status and binlog status columns feed the filter rules (MySQL has no
            # replicate_* variables); only non-empty values are merged
            {**variables, **{k: v for k, v in (fvalues or {}).items() if v}},
            inputs.get("status") or {},
            inputs["info"],
            inputs.get("user_data_bytes"),
            role,
            platform,
            skipped,
        )
    if inputs.get("backup") is not None:
        reason = _unavailable_reason(inputs["backup"])
        if reason:
            skipped.append(_skipped("backup", reason))
        else:
            have = {f["id"] for f in findings}
            findings += [
                f
                for f in backup_findings(inputs["backup"])
                # config_review already reports a disabled binary log
                if not (f["id"] == "backup_no_pitr" and "binlog_disabled" in have)
            ]
            skipped += inputs["backup"].get("skipped_checks") or []
    if inputs.get("replication") is not None:
        findings += _replication_findings(
            inputs["replication"],
            skipped,
            float(inputs.get("heartbeat_warn_seconds") or 30.0),
            platform,
        )
    if inputs.get("innodb") is not None:
        findings += innodb_findings(inputs["innodb"], skipped)
    if inputs.get("long_transactions") is not None:
        findings += _transaction_findings(inputs["long_transactions"], skipped)
    if inputs.get("lock_waits") is not None:
        findings += _lock_findings(inputs["lock_waits"], skipped)
    if inputs.get("ddl") is not None:
        findings += _ddl_findings(inputs["ddl"], skipped)
    if inputs.get("deadlock") is not None:
        findings += _deadlock_findings(inputs["deadlock"], skipped)
    if inputs.get("users") is not None:
        findings += _account_findings(inputs["users"], skipped, inputs.get("info"), platform)
    if inputs.get("cluster") is not None:
        findings += cluster_findings(inputs["cluster"], skipped)
    if inputs.get("access") is not None:
        reason = _unavailable_reason(inputs["access"])
        if reason:
            skipped.append(_skipped("access", reason))
        else:
            findings += inputs["access"].get("findings") or []
            skipped += inputs["access"].get("skipped_checks") or []
    if inputs.get("error_log") is not None:
        before = len(skipped)
        findings += _error_log_findings(inputs["error_log"], skipped)
        if platform.get("managed"):  # the server error log is read through the provider
            for item in skipped[before:]:
                item["reason"] = (
                    f"managed platform ({platform['name']}): the error log is available through "
                    f"the provider console or API; {item['reason']}"
                )
    if inputs.get("query_review") is not None:
        findings += _query_review_health(inputs["query_review"], findings, skipped)
    if inputs.get("schema_columns") is not None:
        findings += fk_mismatch_findings(inputs["schema_columns"], skipped)
    if inputs.get("schema_objects") is not None:
        findings += stored_object_findings(inputs["schema_objects"], skipped)
    if inputs.get("capacity") is not None:
        findings += capacity_findings(inputs["capacity"], skipped)
    if inputs.get("engine_review") is not None:
        reason = _unavailable_reason(inputs["engine_review"])
        if reason:
            skipped.append(_skipped("engine_review", reason))
        else:
            findings += inputs["engine_review"].get("findings") or []
    if inputs.get("clients") is not None:
        findings += client_findings(inputs["clients"], skipped)
    if inputs.get("account_workload") is not None:
        findings += account_workload_findings(inputs["account_workload"], skipped)
    if inputs.get("slow_log") is not None:
        findings += slow_log_findings(inputs["slow_log"], skipped)
    if inputs.get("perf_schema_readiness") is not None:
        findings += perf_schema_readiness_findings(
            inputs["perf_schema_readiness"], skipped, inputs.get("info")
        )
    if variables.get("performance_schema") is not None and not _is_on(
        variables["performance_schema"]
    ):
        findings.append(
            make_finding(
                "perf_schema_off",
                "info",
                "observability",
                "performance_schema is OFF",
                "top_queries, unused_indexes, explain_digest and metadata lock checks are "
                "unavailable.",
                "Set performance_schema = ON in the server config and restart.",
            )
        )

    best: dict[str, Finding] = {}  # one finding per (id, title); keep the most severe
    for f in findings:
        key = f"{f['id']}|{f['title']}"
        if key not in best or _RANK[f["severity"]] < _RANK[best[key]["severity"]]:
            best[key] = f
    ranked = sort_findings(best.values())
    counts = counts_by_severity(ranked)
    overall = "critical" if counts["critical"] else "warning" if counts["warning"] else "ok"
    return {
        "overall": overall,
        "counts_by_severity": counts,
        "findings": ranked,
        "skipped_checks": skipped,
        "server": inputs.get("server") or {},
        "platform": platform,
    }


# ---------------------------------------------------------------------------
# performance_schema readiness (instrumentation and consumer coverage)

READINESS_OVERFLOW_PCT = 1.0  # NULL-digest share of statements that raises the finding
READINESS_TRUNCATED_MIN = 1  # digests at the length limit before the finding fires


def _consumer_option(name: str) -> str:
    return "performance-schema-consumer-" + name.replace("_", "-") + "=ON"


def perf_schema_readiness_findings(
    ps: dict[str, Any], skipped: list[dict[str, str]], info: ServerInfo | None = None
) -> list[Finding]:
    """Findings from perf_schema_readiness(). Pure. Advice is text only: it names startup options
    and variables for the operator and never contains statements that change settings. With
    performance_schema OFF the existing perf_schema_off finding covers it."""
    reason = _unavailable_reason(ps)
    if reason:
        skipped.append(_skipped("perf_schema_readiness", reason))
        return []
    for item in ps.get("skipped_checks") or []:
        skipped.append(
            _skipped(f"perf_schema_readiness.{item.get('check')}", str(item.get("reason")))
        )
    if ps.get("performance_schema") is False:
        return []
    out: list[Finding] = []
    disabled = (ps.get("consumers") or {}).get("disabled") or []
    if disabled:
        parts = [f"{c['name']} ({', '.join(c['needed_by'])})" for c in disabled]
        options = ", ".join(_consumer_option(str(c["name"])) for c in disabled[:4])
        out.append(
            make_finding(
                "perf_schema_consumers_disabled",
                "info",
                "observability",
                f"{len(disabled)} performance_schema consumer(s) disabled",
                "Disabled consumers and the tools that lose data: " + "; ".join(parts) + ".",
                "To get the data back, an operator enables the consumers in the setup_consumers "
                f"table or at startup in the server config ({options}). This server never "
                "changes settings.",
            )
        )
    groups = (ps.get("instruments") or {}).get("groups") or []
    bad = [g for g in groups if not g.get("ok", True)]
    if bad:
        parts = [
            f"{g['instruments']}: {g['disabled']} of {g['total']} off ({', '.join(g['needed_by'])})"
            for g in bad
        ]
        out.append(
            make_finding(
                "perf_schema_instruments_disabled",
                "info",
                "observability",
                f"{len(bad)} performance_schema instrument group(s) partly or fully disabled",
                "; ".join(parts) + ".",
                "An operator enables the instruments in the setup_instruments table (ENABLED and "
                "TIMED) or at startup with performance-schema-instrument in the server config; "
                "timing every wait adds overhead, so enable only the groups the listed tools need.",
            )
        )
    digest = ps.get("digest") or {}
    overflow = _to_float(digest.get("overflow_count")) or 0.0
    pct = _to_float(digest.get("overflow_pct")) or 0.0
    if overflow > 0 and pct >= READINESS_OVERFLOW_PCT:
        out.append(
            make_finding(
                "perf_schema_digest_overflow",
                "warning",
                "observability",
                f"Statement digest table is full ({pct:g}% of statements under a NULL digest)",
                f"{int(overflow)} statements were counted in the NULL-digest row because "
                f"performance_schema_digests_size ({digest.get('digests_size')}) is exhausted; "
                "top_queries and query_review cannot see them individually.",
                "Raise performance_schema_digests_size in the server config and restart, or "
                "truncate events_statements_summary_by_digest as an operator after reading the "
                "counters. Fewer distinct statement texts (bind parameters instead of literal "
                "lists) also keeps the table from filling.",
            )
        )
    truncated = int(_to_float(digest.get("truncated_digests")) or 0)
    if truncated >= READINESS_TRUNCATED_MIN:
        out.append(
            make_finding(
                "perf_schema_digest_truncated",
                "info",
                "observability",
                f"{truncated} statement digest(s) reach performance_schema_max_digest_length",
                f"Digest text is cut at {digest.get('max_digest_length')} bytes, so long "
                "statements that differ only after that point share one digest and "
                "explain_digest sees an incomplete text.",
                "Raise performance_schema_max_digest_length (and, on MySQL 8, "
                "performance_schema_max_sql_text_length for the stored sample) in the server "
                "config and restart; both multiply per-row memory.",
            )
        )
    lost = ps.get("lost_counters") or {}
    if lost:
        names = ", ".join(f"{k}={v}" for k, v in lost.items())
        out.append(
            make_finding(
                "perf_schema_lost_counters",
                "warning",
                "observability",
                f"{len(lost)} Performance_schema_*_lost counter(s) above zero",
                f"{names}. performance_schema dropped instrumentation data because a fixed-size "
                "table or buffer was full, so its totals undercount.",
                "Raise the matching performance_schema_*_size variable (for example "
                "performance_schema_digests_size for digest_lost, "
                "performance_schema_max_table_handles for table_handles_lost) in the server "
                "config and restart; the counters reset only at restart.",
            )
        )
    return out
