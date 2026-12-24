"""Advisor rules: replication. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import (
    _SKIP,
    GIB,
    Finding,
    Rule,
    _Ctx,
    _is_on,
    _mib,
    _skipped,
    _to_float,
    _unavailable_reason,
    make_finding,
)

# ---------------------------------------------------------------------------
# Replication and HA topology rules. Pure functions over (variables, role, ServerInfo): they run
# only when the caller knows the role ({"replica": bool|None, "source": bool|None}).

WRITE_HEAVY_PER_S = 100.0  # Com_insert+update+delete+replace per second of uptime
_WRITE_COUNTERS = ("Com_insert", "Com_update", "Com_delete", "Com_replace")


def role_from_replication(rep: Any, variables: dict[str, Any]) -> dict[str, Any]:
    """Derive the role from a replication_status result. ``None`` means "could not be read"."""
    role: dict[str, Any] = {"replica": None, "source": None}
    if not isinstance(rep, dict):
        return role
    replica = rep.get("replica")
    if isinstance(replica, dict) and "is_replica" in replica:
        role["replica"] = bool(replica["is_replica"])
    log_bin = variables.get("log_bin")
    if log_bin is not None and not _is_on(log_bin):
        role["source"] = False
    else:
        hosts = rep.get("connected_replicas")
        if isinstance(hosts, dict) and "replicas" in hosts and log_bin is not None:
            role["source"] = bool(hosts["replicas"])
    return role


def _first_var(c: _Ctx, *names: str) -> tuple[str, Any] | None:
    for n in names:
        if c.has(n):
            return n, c.v[n]
    return None


def _role_is(c: _Ctx, which: str) -> bool | None:
    """True/False when the role is known, None when it was not detected."""
    return None if c.role is None else c.role.get(which)


def _replica_read_only(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    if known is None or not c.has("read_only"):
        return _SKIP
    if not known:
        return None
    mariadb = c.info.flavor == "mariadb"
    if not c.on("read_only"):
        off = "read_only"
    elif not mariadb and c.has("super_read_only") and not c.on("super_read_only"):
        off = "super_read_only"
    else:
        return None
    detail = (
        f"This server is a replica and {off} is OFF: an application or an administrator "
        "can write to it and make it diverge from the source, which breaks replication or "
        "silently corrupts failover."
    )
    if off == "read_only" and not mariadb:
        detail += " Both read_only and super_read_only should be ON on a MySQL replica."
    return make_finding(
        "replica_not_read_only",
        "warning",
        "replication",
        f"Replica has {off} OFF",
        detail,
        "Set read_only = ON"
        + ("" if mariadb else " and super_read_only = ON")
        + (
            " on replicas (the config file"
            + ("" if mariadb or not c.info.at_least(8, 0, 0) else " or SET PERSIST")
            + "); promote by turning them OFF."
        ),
    )


def _replica_relay_log_recovery(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    if known is None or not c.has("relay_log_recovery"):
        return _SKIP
    if not known or c.on("relay_log_recovery"):
        return None
    return make_finding(
        "replica_relay_log_recovery_off",
        "warning",
        "replication",
        "Replica is not crash-safe (relay_log_recovery is OFF)",
        "After a crash the replica reuses relay logs that may be incomplete or corrupt, which can "
        "duplicate or skip transactions unless GTID auto-positioning is in use.",
        "Set relay_log_recovery = ON (needs a restart on most versions) on every replica.",
    )


def _binlog_format_row(c: _Ctx) -> Any:
    replica, source = _role_is(c, "replica"), _role_is(c, "source")
    if (replica is None and source is None) or not c.has("log_bin", "binlog_format"):
        return _SKIP
    if not (replica or source) or not c.on("log_bin"):
        return None
    fmt = str(c.v["binlog_format"]).upper()
    if fmt == "ROW":
        return None
    return make_finding(
        "binlog_format_not_row",
        "warning",
        "replication",
        f"binlog_format is {fmt} on a replicating server",
        f"binlog_format = {fmt}: non-deterministic statements (UUID(), LIMIT without ORDER BY, "
        "triggers, user variables) can make replicas diverge, and statement-based events need "
        "stronger locking on the source.",
        "Use binlog_format = ROW (the MySQL 8 default; MariaDB defaults to MIXED).",
    )


def _gtid_mode(c: _Ctx) -> Any:
    replica, source = _role_is(c, "replica"), _role_is(c, "source")
    if (replica is None and source is None) or c.info.flavor == "mariadb":
        return _SKIP  # MariaDB GTIDs are always available (see gtid_strict_mode)
    if not c.has("gtid_mode"):
        return _SKIP
    if not (replica or source) or str(c.v["gtid_mode"]).upper() == "ON":
        return None
    return make_finding(
        "gtid_mode_not_on",
        "info",
        "replication",
        f"gtid_mode is {c.v['gtid_mode']} while replicating",
        "Without GTIDs, failover and re-pointing a replica depend on file/position coordinates, "
        "which are easy to get wrong and are not portable between servers.",
        "Plan a move to gtid_mode = ON with enforce_gtid_consistency = ON (online procedure, "
        "one step at a time).",
    )


def _log_replica_updates(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    var = _first_var(c, "log_replica_updates", "log_slave_updates")
    if known is None or var is None or not c.has("log_bin"):
        return _SKIP
    if not known or not c.on("log_bin") or _is_on(var[1]):
        return None
    return make_finding(
        "replica_log_updates_off",
        "info",
        "replication",
        f"Replica does not log replicated changes ({var[0]} is OFF)",
        "Replicated transactions are not written to this replica's own binary log, so it cannot "
        "feed chained replicas, be promoted without a rebuild of its replicas, or be backed up "
        "for point-in-time recovery of replicated data.",
        f"Set {var[0]} = ON if this replica has replicas or may be promoted.",
    )


def _replica_preserve_commit_order(c: _Ctx) -> Any:
    known = _role_is(c, "replica")
    workers = _first_var(c, "replica_parallel_workers", "slave_parallel_workers")
    order = _first_var(c, "replica_preserve_commit_order", "slave_preserve_commit_order")
    if known is None or c.info.flavor == "mariadb" or workers is None or order is None:
        return _SKIP
    if not known or (_to_float(workers[1]) or 0) <= 1 or _is_on(order[1]):
        return None
    return make_finding(
        "replica_parallel_without_commit_order",
        "warning",
        "replication",
        f"{workers[0]} > 1 with {order[0]} OFF",
        f"{workers[0]} = {workers[1]} but transactions may commit out of order on the replica: "
        "readers can see states the source never had, and a crash can leave gaps "
        "(especially without GTID auto-positioning).",
        f"Set {order[0]} = ON (requires log_bin and log_replica_updates / log_slave_updates ON), "
        "or accept the gap risk knowingly.",
    )


def _binlog_row_image(c: _Ctx) -> Any:
    known = _role_is(c, "source")
    if known is None or not c.has("binlog_row_image", "log_bin"):
        return _SKIP
    counters = [c.status.get(k) for k in _WRITE_COUNTERS]
    uptime = _to_float(c.status.get("Uptime"))
    if not uptime or all(v is None for v in counters):
        return _SKIP
    if not known or not c.on("log_bin") or str(c.v["binlog_row_image"]).upper() != "FULL":
        return None
    per_s = sum(_to_float(v) or 0.0 for v in counters) / uptime
    if per_s < WRITE_HEAVY_PER_S:
        return None
    return make_finding(
        "binlog_row_image_full",
        "info",
        "replication",
        "binlog_row_image is FULL on a write-heavy source",
        f"About {per_s:.0f} write statements per second with full before/after row images: "
        "binary log volume and replica I/O are larger than needed.",
        "Consider binlog_row_image = MINIMAL (or NOBLOB) if every replicated table has a primary "
        "key and no tool reads full images from the binlog.",
    )


# Replication and binlog filters ---------------------------------------------------------------
# Database-level filters match the default database of a statement, not the tables it changes.

FILTER_DB_VARIABLES = ("replicate_do_db", "replicate_ignore_db", "binlog_do_db", "binlog_ignore_db")
BINLOG_FILTER_VARIABLES = ("binlog_do_db", "binlog_ignore_db")


def _filter_names(c: _Ctx, names: tuple[str, ...]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for n in names:
        raw = c.v.get(n)
        items = [p.strip() for p in str(raw).split(",") if p.strip()] if raw else []
        if items:
            out[n] = items
    return out


def _shown(found: dict[str, list[str]]) -> str:
    return "; ".join(f"{k} = {','.join(v)[:120]}" for k, v in found.items())


def _filters_statement_based(c: _Ctx) -> Any:
    if (_role_is(c, "replica") is None and _role_is(c, "source") is None) or not c.has(
        "binlog_format"
    ):
        return _SKIP
    found = _filter_names(c, FILTER_DB_VARIABLES)
    fmt = str(c.v["binlog_format"]).upper()
    if not found or fmt == "ROW":
        return None
    how = (
        "replicate_wild_do_table / replicate_wild_ignore_table patterns in the server configuration"
        if c.info.is_mariadb
        else "replicate_wild_do_table / replicate_wild_ignore_table (CHANGE REPLICATION FILTER)"
    )
    return make_finding(
        "replication_filter_statement_based",
        "warning",
        "replication",
        "Database filters with statement-based binary logging",
        f"binlog_format = {fmt} with database-level filters ({_shown(found)}). Under "
        "statement logging a database filter tests the default database (USE), so a statement "
        "that changes a table in another database is kept or dropped by the wrong rule and "
        "the replica silently diverges.",
        f"Use binlog_format = ROW (filters then follow the table's database) or switch to {how}; "
        "check cross-database statements before relying on the filter.",
    )


def _binlog_filter_pitr(c: _Ctx) -> Any:
    if (_role_is(c, "replica") is None and _role_is(c, "source") is None) or not c.has("log_bin"):
        return _SKIP
    found = _filter_names(c, BINLOG_FILTER_VARIABLES)
    if not c.on("log_bin") or not found:
        return None
    kind = "binlog_ignore_db" if "binlog_ignore_db" in found else "binlog_do_db"
    return make_finding(
        "binlog_filter_pitr_gap",
        "warning",
        "replication",
        "Binary log filter leaves databases out of point-in-time recovery",
        f"The binary log is on with {_shown(found)}. Changes to the filtered-out databases "
        "never reach the binary log, so point-in-time recovery and downstream replicas cannot "
        "replay them (the filter also tests the default database under statement logging).",
        f"If binary-log recovery matters, remove {kind} and filter on the replica instead, or "
        "take frequent full backups of the excluded databases.",
    )


FILTER_RULES: tuple[tuple[str, Rule], ...] = (
    ("replication_filter_statement_based", _filters_statement_based),
    ("binlog_filter_pitr_gap", _binlog_filter_pitr),
)


def filter_findings(
    variables: dict[str, Any], values: dict[str, str], info: Any, role: dict[str, Any] | None = None
) -> list[Finding]:
    """Filter findings for replication_status: the config rules over the variables plus the
    filter values read from the replica status and binary log status columns."""
    merged = {**variables, **{k: v for k, v in values.items() if v}}
    # replication_status is itself the role evidence, so the role-gated rules always run here
    ctx = _Ctx(merged, info, None, role or {"replica": False, "source": False})
    out: list[Finding] = []
    for _, rule in FILTER_RULES:
        found = rule(ctx)
        if found is not _SKIP and found:
            out.append(found)
    return out


REPLICATION_RULES: tuple[tuple[str, Rule], ...] = (
    ("replica_not_read_only", _replica_read_only),
    ("replica_relay_log_recovery_off", _replica_relay_log_recovery),
    ("binlog_format_not_row", _binlog_format_row),
    ("gtid_mode_not_on", _gtid_mode),
    ("replica_log_updates_off", _log_replica_updates),
    ("replica_parallel_without_commit_order", _replica_preserve_commit_order),
    ("binlog_row_image_full", _binlog_row_image),
    *FILTER_RULES,
)


HEARTBEAT_CRITICAL_FACTOR = 10
HEARTBEAT_DISAGREE_SECONDS = 60


def _delay(channel: dict[str, Any]) -> float:
    """The intentional apply delay of a replica channel (SQL_Delay), in seconds."""
    return _to_float(channel.get("SQL_Delay")) or 0.0


def heartbeat_findings(rep: dict[str, Any], warn_seconds: float = 30.0) -> list[Finding]:
    """Heartbeat-table lag per source server_id, plus a check against Seconds_Behind_Source."""
    hb = rep.get("heartbeat")
    if not isinstance(hb, dict):
        return []
    out: list[Finding] = []
    replica = rep.get("replica")
    channels = (replica.get("channels") if isinstance(replica, dict) else None) or []
    # the channel fed by each source server_id, and the intentional delay of each
    by_source = {
        str(ch["Source_Server_Id"]): ch
        for ch in channels
        if ch.get("Source_Server_Id") not in (None, "")
    }
    min_delay = min((_delay(ch) for ch in channels), default=0.0)
    rows: dict[str, float] = {}
    for row in hb.get("rows") or []:
        lag = _to_float(row.get("lag_seconds"))
        if lag is not None:
            rows[str(row.get("server_id"))] = lag

    def behind_delay(sid: str) -> float:
        return rows[sid] - (_delay(by_source[sid]) if sid in by_source else min_delay)

    freshest = min(rows, key=behind_delay, default=None)
    for row in hb.get("rows") or []:
        lag = _to_float(row.get("lag_seconds"))
        sid = str(row.get("server_id"))
        if lag is None or behind_delay(sid) <= warn_seconds:
            continue
        if (
            by_source
            and sid not in by_source
            and freshest is not None
            and behind_delay(freshest) <= warn_seconds
        ):
            out.append(
                make_finding(
                    "heartbeat_lag",
                    "info",
                    "replication",
                    f"Heartbeat row from server_id {row.get('server_id')} may be left over",
                    f"{hb.get('table')}: the row is {lag:.1f}s old, it is not from a direct "
                    "source of this replica, and another row is fresh.",
                    "If that server is a former source, delete its row on the current source. "
                    "In a chained topology, check pt-heartbeat and replication upstream.",
                )
            )
            continue
        critical_at = warn_seconds * HEARTBEAT_CRITICAL_FACTOR
        out.append(
            make_finding(
                "heartbeat_lag",
                "critical" if behind_delay(sid) > critical_at else "warning",
                "replication",
                f"Heartbeat lag from server_id {row.get('server_id')}",
                f"{hb.get('table')}: newest heartbeat is {lag:.1f}s old "
                f"(warn above {warn_seconds:g}s, critical above {critical_at:g}s).",
                "Either this replica is behind, or pt-heartbeat stopped updating the source. "
                "Check that the pt-heartbeat process runs on the source before blaming apply "
                "speed.",
            )
        )
    if rows:
        for ch in channels:
            behind = _to_float(ch.get("lag_seconds"))
            source = str(ch.get("Source_Server_Id") or "")
            if source in rows:
                worst = rows[source]
            else:  # no row for this source (chain): the freshest; source unknown: the oldest
                worst = min(rows.values()) if source else max(rows.values())
            if behind is None or abs(worst - behind) <= HEARTBEAT_DISAGREE_SECONDS:
                continue
            name = ch.get("channel") or ""
            out.append(
                make_finding(
                    "heartbeat_lag_mismatch",
                    "warning",
                    "replication",
                    "Heartbeat lag and Seconds_Behind_Source disagree"
                    + (f" on channel '{name}'" if name else ""),
                    f"Seconds_Behind_Source = {behind:g}s, heartbeat table = {worst:.1f}s "
                    f"(more than {HEARTBEAT_DISAGREE_SECONDS}s apart).",
                    "Trust the heartbeat: Seconds_Behind_Source is unreliable on chained, idle "
                    "or multi-threaded replicas. Also confirm pt-heartbeat is running.",
                )
            )
    return out


GTID_EXECUTED_ROWS_WARN = 50000
CLONE_FAILED_WINDOW_HOURS = 24


def housekeeping_findings(rep: dict[str, Any]) -> list[Finding]:
    """Findings from the ``gtid_housekeeping`` and ``clone`` blocks of replication_status. Pure."""
    out: list[Finding] = []
    g = rep.get("gtid_housekeeping")
    if isinstance(g, dict) and g.get("available"):
        rows = g.get("rows_estimate")
        period = g.get("compression_period")
        log_bin = str(g.get("log_bin") or "").strip().upper() in ("ON", "1")
        updates = g.get("log_replica_updates")
        updates_off = updates is not None and str(updates).strip().upper() in ("OFF", "0")
        writes_every_trx = not log_bin or updates_off
        if (
            rows is not None
            and rows > GTID_EXECUTED_ROWS_WARN
            and period == 0
            and writes_every_trx
            and not g.get("persister_compresses")
        ):
            out.append(
                make_finding(
                    "gtid_executed_table_bloat",
                    "warning",
                    "replication",
                    "mysql.gtid_executed is large and not being compressed",
                    f"mysql.gtid_executed has about {rows} rows (warning above "
                    f"{GTID_EXECUTED_ROWS_WARN}) with gtid_executed_compression_period = 0 while "
                    "binary logging or log_replica_updates is off, so the table gets a row per "
                    "transaction batch and grows without bound.",
                    "Set gtid_executed_compression_period to a positive value (1000 is the "
                    "usual default) in the server config, or enable the binary log with "
                    "log_replica_updates on the replica; the table shrinks as compression runs.",
                )
            )
    clone = rep.get("clone")
    latest = clone.get("latest") if isinstance(clone, dict) else None
    if isinstance(latest, dict) and str(latest.get("state") or "").strip().lower() == "failed":
        age = latest.get("age_hours")
        if age is None or age <= CLONE_FAILED_WINDOW_HOURS:
            err = latest.get("error_no")
            out.append(
                make_finding(
                    "clone_failed",
                    "warning",
                    "replication",
                    "The latest clone operation failed",
                    f"performance_schema.clone_status shows STATE Failed (error {err}"
                    + (f": {latest['error_message']}" if latest.get("error_message") else "")
                    + f") within the last {CLONE_FAILED_WINDOW_HOURS} hours.",
                    "Read the clone error in the donor and recipient error logs, fix the cause, "
                    "and run the clone again; do not start the recipient from a half-cloned "
                    "data directory.",
                )
            )
    return out


def _replication_findings(
    rep: dict[str, Any],
    skipped: list[dict[str, str]],
    heartbeat_warn: float = 30.0,
    platform: dict[str, Any] | None = None,
) -> list[Finding]:
    out: list[Finding] = []
    for section in ("replica", "binlog", "appliers", "binlog_files"):
        value = rep.get(section)
        reason = _unavailable_reason(value)
        if reason and not (isinstance(value, dict) and value.get("log_bin") is False):
            skipped.append(_skipped(f"replication.{section}", reason))
    for key, msg in (rep.get("errors") or {}).items():
        skipped.append(_skipped(f"replication.{key}", msg))
    out += binlog_findings(rep, platform)
    out += heartbeat_findings(rep, heartbeat_warn)
    out += semi_sync_findings(rep.get("semi_sync"))
    out += housekeeping_findings(rep)
    out += relay_findings(rep.get("relay"))
    replica = rep.get("replica")
    if not isinstance(replica, dict) or _unavailable_reason(replica):
        return out
    for ch in replica.get("channels") or []:
        name = ch.get("Channel_Name") or ch.get("Connection_name") or ""
        label = f"channel '{name}'" if name else "replica"
        health = ch.get("health")
        if health == "broken":
            out.append(
                make_finding(
                    "replication_broken",
                    "critical",
                    "replication",
                    f"Replication {label} is broken",
                    f"IO thread: {ch.get('Replica_IO_Running')}, SQL thread: "
                    f"{ch.get('Replica_SQL_Running')}.",
                    "Read Last_IO_Error / Last_SQL_Error in replication_status and fix the cause "
                    "before restarting the threads.",
                )
            )
        elif health == "connecting":
            out.append(
                make_finding(
                    "replication_connecting",
                    "warning",
                    "replication",
                    f"Replication {label} is still connecting to the source",
                    "The IO thread is in state Connecting.",
                    "Check network, credentials and the source host/port.",
                )
            )
        lag = ch.get("lag_seconds")
        delay = _delay(ch)
        if lag is not None and lag - delay > 60:
            detail = f"Seconds_Behind_Source = {lag}."
            if delay:
                detail += (
                    f" SQL_Delay = {delay:g}s is intentional, so {lag - delay:g}s behind beyond it."
                )
            out.append(
                make_finding(
                    "replication_lag",
                    "critical" if lag - delay > 600 else "warning",
                    "replication",
                    f"Replication lag on {label}",
                    detail,
                    "Look for long transactions on the source, single-threaded apply and slow "
                    "disks on the replica.",
                )
            )
        for kind, thread in (("io", "IO"), ("sql", "SQL")):
            errno = ch.get(f"Last_{thread}_Errno")
            text = ch.get(f"Last_{thread}_Error")
            if text or (errno not in (None, "", 0, "0")):
                out.append(
                    make_finding(
                        f"replication_{kind}_error",
                        "critical",
                        "replication",
                        f"Replication {thread} error on {label}",
                        f"Last_{thread}_Errno = {errno}: {str(text)[:300]}",
                        "Fix the error shown; do not skip transactions without checking drift.",
                    )
                )
    delays = {
        ch.get("Channel_Name") or ch.get("Connection_name") or "": _delay(ch)
        for ch in replica.get("channels") or []
    }
    out += _applier_findings(rep.get("appliers"), delays)
    out += _errant_gtid_findings(rep.get("gtid"))
    return out


RELAY_SPACE_WARN_PCT = 80.0
RELAY_SPACE_CRITICAL_PCT = 95.0
RELAY_SPACE_UNLIMITED_WARN_BYTES = 10 * GIB  # no relay_log_space_limit: absolute size to flag


def relay_findings(relay: Any) -> list[Finding]:
    """Findings from the replication_status ``relay`` block. Pure; advice is text only."""
    if not isinstance(relay, dict):
        return []
    out: list[Finding] = []
    limit = relay.get("relay_log_space_limit")
    for ch in relay.get("channels") or []:
        space = ch.get("relay_log_space")
        if space is None:
            continue
        name = ch.get("channel")
        label = f"channel '{name}'" if name else "replica"
        behind = ch.get("sql_behind")
        tail = f" The SQL thread is {behind} behind the I/O thread." if behind else ""
        pct = ch.get("relay_log_space_pct")
        if limit and pct is not None and pct >= RELAY_SPACE_WARN_PCT:
            out.append(
                make_finding(
                    "replica_relay_space_high",
                    "critical" if pct >= RELAY_SPACE_CRITICAL_PCT else "warning",
                    "replication",
                    f"Relay log space near its limit on {label}",
                    f"Relay_Log_Space is {_mib(space)}, {pct:.0f}% of relay_log_space_limit "
                    f"({_mib(limit)}); the I/O thread stops reading when the limit is reached."
                    + tail,
                    "Find why the SQL thread is slow (replication_status appliers, long "
                    "transactions on the replica) or raise relay_log_space_limit with the "
                    "operator after checking disk space.",
                )
            )
        elif not limit and space >= RELAY_SPACE_UNLIMITED_WARN_BYTES:
            out.append(
                make_finding(
                    "replica_relay_space_high",
                    "warning",
                    "replication",
                    f"Relay logs are large on {label}",
                    f"Relay_Log_Space is {_mib(space)} and relay_log_space_limit is 0 "
                    "(unlimited), so a stalled SQL thread can fill the disk." + tail,
                    "Find why the SQL thread is behind, watch the disk, and consider setting "
                    "relay_log_space_limit.",
                )
            )
    if relay.get("relay_log_purge") is False and relay.get("channels"):
        out.append(
            make_finding(
                "replica_relay_purge_off",
                "warning",
                "replication",
                "relay_log_purge is OFF on a replica",
                "Relay logs are not removed after the SQL thread has applied them, so they "
                "accumulate until someone deletes them.",
                "Set relay_log_purge to ON unless a tool such as MHA purges relay logs itself.",
            )
        )
    return out


SEMI_SYNC_NO_TX_MIN = 1000  # yes_tx + no_tx before the fallback ratio means anything
SEMI_SYNC_NO_TX_RATIO = 0.01
SEMI_SYNC_TIMEOUT_HIGH_MS = 10000


def semi_sync_findings(semi: Any) -> list[Finding]:
    """Findings from the replication_status ``semi_sync`` block. Pure; advice is text only.

    Nothing is reported when the plugin is absent or semi-sync is not enabled on the source.
    """
    if not isinstance(semi, dict) or not semi.get("enabled"):
        return []
    out: list[Finding] = []
    clients = semi.get("clients")
    wait_for = semi.get("wait_for_count") or 1
    if semi.get("status") == "OFF":
        out.append(
            make_finding(
                "semi_sync_fell_back_async",
                "critical",
                "replication",
                "Semi-synchronous replication fell back to asynchronous",
                "Semi-sync is enabled but the source status is OFF: commits are no longer "
                "acknowledged by a replica, so a source failure can lose committed "
                f"transactions. Connected semi-sync replicas: {clients}.",
                "Check that a semi-sync replica is connected and running with "
                "rpl_semi_sync_replica_enabled (rpl_semi_sync_slave_enabled) ON, and compare "
                "network latency with the timeout.",
            )
        )
    if clients is not None and clients < wait_for:
        out.append(
            make_finding(
                "semi_sync_no_replicas",
                "warning",
                "replication",
                "Too few semi-synchronous replicas connected",
                f"{clients} semi-sync replica(s) connected, {wait_for} required to acknowledge "
                "each commit.",
                "Reconnect the replica, enable semi-sync on it and restart its IO thread, or "
                "lower the required replica count.",
            )
        )
    yes_tx, no_tx = semi.get("yes_tx"), semi.get("no_tx")
    if yes_tx is not None and no_tx is not None:
        total = yes_tx + no_tx
        if total >= SEMI_SYNC_NO_TX_MIN and no_tx / total > SEMI_SYNC_NO_TX_RATIO:
            out.append(
                make_finding(
                    "semi_sync_no_tx_high",
                    "warning",
                    "replication",
                    "Many commits were not acknowledged by a semi-sync replica",
                    f"{no_tx} of {total} commits ({100 * no_tx / total:.1f}%) timed out waiting "
                    "for a replica acknowledgement.",
                    "Check replica load and network latency; the timeout may be too low or the "
                    "replica too slow.",
                )
            )
    timeout = semi.get("timeout_ms")
    if timeout is not None and timeout > SEMI_SYNC_TIMEOUT_HIGH_MS:
        out.append(
            make_finding(
                "semi_sync_timeout_high",
                "info",
                "replication",
                "Semi-sync timeout is very long",
                f"The timeout is {timeout} ms: when the replica stops answering, every commit "
                "stalls that long before the source falls back to asynchronous.",
                "Consider a timeout of a few seconds so a lost replica does not stall writes.",
            )
        )
    if semi.get("wait_point") == "AFTER_COMMIT":
        out.append(
            make_finding(
                "semi_sync_wait_point_after_commit",
                "info",
                "replication",
                "Semi-sync wait point is AFTER_COMMIT",
                "With AFTER_COMMIT other sessions can see a transaction before the replica has "
                "it, and a failover can lose a transaction clients already read.",
                "Prefer rpl_semi_sync_source_wait_point = AFTER_SYNC (lossless).",
            )
        )
    return out


def _errant_gtid_findings(gtid: Any) -> list[Finding]:
    """A finding per possibly errant GTID source; advice is text only, nothing is executed.

    Only writes under this server's own uuid or server_id are a warning. The rest cannot be
    told apart from a former source's history on the replica alone, so it is info.
    """
    if not isinstance(gtid, dict) or not gtid.get("applicable"):
        return []
    out: list[Finding] = []
    entries = [(e, False) for e in gtid.get("errant") or []]
    entries += [(e, True) for e in gtid.get("unverified") or []]
    for e, unverified in entries:
        severity, title = "warning", "Errant GTIDs on this replica"
        if "uuid" in e:  # MySQL
            who = f"uuid {e['uuid']}" + (f" tag {e['tag']}" if e.get("tag") else "")
            found = f"{e['count']} transaction(s) under {who} (intervals {e.get('intervals')})"
            if e.get("reason") == "own_server_uuid":
                title = "Transactions under this replica's own uuid (verify against the source)"
                detail = (
                    f"{found} are in gtid_executed and {_ERRANT_WHY['own_server_uuid']}. This is "
                    "expected if it was once a primary; otherwise they are errant."
                )
            else:
                severity, title = "info", "Unverified GTIDs on this replica"
                detail = (
                    f"{found} are in gtid_executed but {_ERRANT_WHY['unknown_source_uuid']}. "
                    "This is normal after a failover or a relay log purge."
                )
        else:  # MariaDB
            who = f"domain {e.get('domain_id')} server_id {e.get('server_id')}"
            if unverified:
                severity, title = "info", "Unverified GTIDs on this replica"
                detail = (
                    f"gtid_binlog_state reaches sequence {e.get('last_seq')} for {who}: local "
                    "writes, or history from when this server was a primary."
                )
            else:
                where = (
                    "gtid_binlog_state"
                    if e.get("reason") == "own_server_id_in_gtid_binlog_state"
                    else "gtid_binlog_pos"
                )
                detail = (
                    f"{where} reaches sequence {e.get('last_seq')} for {who}, written by "
                    "this server itself, and gtid_slave_pos does not account for it."
                )
        check = (
            "Run SELECT GTID_SUBTRACT('<replica gtid_executed>', @@GLOBAL.gtid_executed) on "
            "the source and act only if the result is not empty."
            if "uuid" in e
            else "Check on the source that it has these sequences in gtid_binlog_state or its "
            "binary log, and act only if it does not."
        )
        out.append(
            make_finding(
                "errant_gtid",
                severity,
                "replication",
                f"{title}: {who}",
                detail,
                f"{check} In that case, if it must stay a replica, inject empty transactions "
                "with these GTIDs on the source (SET GTID_NEXT, BEGIN, COMMIT) or rebuild the "
                "replica from a fresh backup; otherwise a failover to it loses or conflicts "
                "with data. This server executes nothing.",
            )
        )
    return out


_ERRANT_WHY = {
    "own_server_uuid": "were written on this replica itself",
    "unknown_source_uuid": "match no replication source or retrieved set",
}


def _applier_findings(appliers: Any, delays: dict[str, float] | None = None) -> list[Finding]:
    out: list[Finding] = []
    if not isinstance(appliers, dict) or _unavailable_reason(appliers):
        return out
    for ch in appliers.get("channels") or []:
        name = ch.get("channel") or ""
        label = f"channel '{name}'" if name else "default channel"
        for w in ch.get("workers") or []:
            errno = w.get("last_error_number")
            text = w.get("last_error_message")
            if text or (_to_float(errno) or 0) != 0:
                out.append(
                    make_finding(
                        "replication_worker_error",
                        "critical",
                        "replication",
                        f"Replication applier worker {w.get('worker_id')} failed on {label}",
                        f"LAST_ERROR_NUMBER = {errno}: {str(text)[:300]} "
                        f"(at {w.get('last_error_timestamp')}).",
                        "Fix the error shown (see applying_transaction in replication_status); "
                        "do not skip transactions without checking drift.",
                    )
                )
        lag = _to_float(ch.get("lag_seconds"))
        behind = bool(ch.get("applying")) or bool(
            (ch.get("connection") or {}).get("queued_gtid_set")
        )
        delay = (delays or {}).get(name, 0.0)
        if lag is not None and lag - delay > 60 and behind:
            note = f" SQL_Delay = {delay:g}s of it is intentional." if delay else ""
            out.append(
                make_finding(
                    "replication_applier_lag",
                    "critical" if lag - delay > 600 else "warning",
                    "replication",
                    f"Applier lag on {label}",
                    f"The last applied transaction took {lag:.0f}s from original commit to end of "
                    "apply and the channel still has transactions queued or in progress." + note,
                    "Check worker parallelism (replica_parallel_workers), large transactions on "
                    "the source and replica disk speed.",
                )
            )
    return out


# ---------------------------------------------------------------------------
# Cluster (Group Replication / Galera)

CLUSTER_MIN_MEMBERS = 3
APPLIER_QUEUE_LIMIT = 100
GALERA_FLOW_CONTROL_PAUSED = 0.1
GALERA_RECV_QUEUE_AVG = 10.0


def cluster_findings(cluster: dict[str, Any], skipped: list[dict[str, str]]) -> list[Finding]:
    """Findings from tools.cluster_status. Pure."""
    reason = _unavailable_reason(cluster)
    if reason:
        skipped.append(_skipped("cluster", reason))
        return []
    for key, msg in (cluster.get("errors") or {}).items():
        skipped.append(_skipped(f"cluster.{key}", msg))
    kind = cluster.get("type")
    out: list[Finding] = []
    if kind == "group_replication":
        members = cluster.get("members") or []
        for m in members:
            state = str(m.get("state") or "").upper()
            if state != "ONLINE":
                label = f"{m.get('host')}:{m.get('port')}"
                out.append(
                    make_finding(
                        "cluster_member_not_online",
                        "warning" if state == "RECOVERING" else "critical",
                        "cluster",
                        "Group Replication member is not ONLINE",
                        f"Member {label} is {state or 'in an unknown state'}.",
                        "RECOVERING members are catching up; for UNREACHABLE, ERROR or OFFLINE "
                        "check the member's error log and network.",
                    )
                )
        if members and len(members) < CLUSTER_MIN_MEMBERS:
            out.append(_few_members(len(members), "Group Replication"))
        names = {m.get("id"): f"{m.get('host')}:{m.get('port')}" for m in members}
        for st in cluster.get("stats") or []:
            who = names.get(st.get("member_id")) or st.get("member_id") or "member"
            for key, label in (
                ("remote_applier_queue", "remote applier queue"),
                ("transactions_in_queue", "certification queue"),
            ):
                depth = _to_float(st.get(key)) or 0
                if depth > APPLIER_QUEUE_LIMIT:
                    out.append(
                        make_finding(
                            "cluster_applier_queue",
                            "warning",
                            "cluster",
                            "Group Replication queue is growing",
                            f"{who}: {depth:.0f} transactions in the {label} "
                            f"(limit {APPLIER_QUEUE_LIMIT}).",
                            "The member applies slower than the group commits: check disk and "
                            "replica_parallel_workers, and flow control settings.",
                        )
                    )
    elif kind == "galera":
        if str(cluster.get("cluster_status")) != "Primary":
            out.append(
                make_finding(
                    "cluster_not_primary",
                    "critical",
                    "cluster",
                    "Galera node is not in the Primary component",
                    f"wsrep_cluster_status = {cluster.get('cluster_status')}: the node refuses "
                    "queries when it has lost quorum.",
                    "Check network between nodes; bootstrap only the node with the highest seqno.",
                )
            )
        if cluster.get("ready") is False:
            out.append(
                make_finding(
                    "cluster_not_ready",
                    "critical",
                    "cluster",
                    "Galera node is not ready (wsrep_ready OFF)",
                    "The node cannot accept queries (wsrep_ready = OFF, "
                    f"state {cluster.get('local_state_comment')}).",
                    "Wait for the node to reach Synced, or check the Galera log for the cause.",
                )
            )
        size = _to_float(cluster.get("cluster_size"))
        if size is not None and 0 < size < CLUSTER_MIN_MEMBERS:
            out.append(_few_members(int(size), "Galera"))
        paused = _to_float(cluster.get("flow_control_paused"))
        if paused is not None and paused > GALERA_FLOW_CONTROL_PAUSED:
            out.append(
                make_finding(
                    "cluster_flow_control",
                    "warning",
                    "cluster",
                    "Galera flow control is pausing writes",
                    f"wsrep_flow_control_paused = {paused:.2f} (threshold "
                    f"{GALERA_FLOW_CONTROL_PAUSED:g}): the cluster spent that fraction of time "
                    "paused by a slow node.",
                    "Find the slowest node (wsrep_local_recv_queue_avg) and raise "
                    "wsrep_slave_threads or fix its disk.",
                )
            )
        recv = _to_float(cluster.get("local_recv_queue_avg"))
        if recv is not None and recv > GALERA_RECV_QUEUE_AVG:
            out.append(
                make_finding(
                    "cluster_recv_queue",
                    "warning",
                    "cluster",
                    "Galera receive queue is long",
                    f"wsrep_local_recv_queue_avg = {recv:.1f} (threshold "
                    f"{GALERA_RECV_QUEUE_AVG:g}): this node applies writesets slower than it "
                    "receives them.",
                    "Raise wsrep_slave_threads and check disk latency on this node.",
                )
            )
    return out


def _few_members(count: int, what: str) -> Finding:
    return make_finding(
        "cluster_few_members",
        "warning",
        "cluster",
        f"{what} has fewer than {CLUSTER_MIN_MEMBERS} members",
        f"Only {count} member(s): the group cannot lose a node and keep quorum.",
        f"Run at least {CLUSTER_MIN_MEMBERS} members (an odd number) for fault tolerance.",
    )


# ---------------------------------------------------------------------------
# Binary log disk usage

BINLOG_TOTAL_BYTES_LIMIT = 50 * GIB
BINLOG_VS_BUFFER_POOL = 2.0
BINLOG_VS_BUFFER_POOL_FLOOR = 10 * GIB  # a tiny buffer pool must not make small logs "large"
BINLOG_FILE_COUNT_LIMIT = 1000


def _retention_seconds(variables: dict[str, Any]) -> float | None:
    """Binlog retention in seconds; None when unknown, 0 when logs are never purged."""
    seconds = _to_float(variables.get("binlog_expire_logs_seconds"))
    days = _to_float(variables.get("expire_logs_days"))
    if seconds is None and days is None:
        return None
    switch = variables.get("binlog_expire_logs_auto_purge")
    if switch is not None and not _is_on(switch):
        return 0.0
    return seconds if seconds else (days or 0.0) * 86400


MANAGED_BINLOG_HINTS = {
    "rds": "On Amazon RDS set the retention with the stored procedure "
    "mysql.rds_set_configuration('binlog retention hours', N) and read it back with "
    "mysql.rds_show_configuration (advice only; this server never calls them). "
    "PURGE BINARY LOGS is not available there.",
    "cloud_sql": "On Cloud SQL binary log retention follows the instance backup / point-in-time "
    "recovery settings (log retention days); change it in the console or gcloud, not with "
    "PURGE BINARY LOGS.",
    "azure": "On Azure Database for MySQL set binlog_expire_logs_seconds in the server "
    "parameters; PURGE BINARY LOGS is not permitted.",
}
MANAGED_BINLOG_HINTS["aurora"] = MANAGED_BINLOG_HINTS["rds"].replace("Amazon RDS", "Aurora MySQL")


def managed_binlog_hint(platform: dict[str, Any] | None, default: str) -> str:
    """Retention advice: text only. Replaces PURGE BINARY LOGS advice on managed services."""
    if platform and platform.get("managed"):
        return MANAGED_BINLOG_HINTS.get(str(platform.get("name")), default)
    return default


def binlog_findings(rep: dict[str, Any], platform: dict[str, Any] | None = None) -> list[Finding]:
    """Binlog size, file count and retention-vs-lag findings from replication_status. Pure."""
    bf = rep.get("binlog_files")
    if not isinstance(bf, dict) or bf.get("available") is not True:
        return []
    out: list[Finding] = []
    variables = rep.get("variables") or {}
    total = _to_float(bf.get("total_bytes")) or 0.0
    count = int(_to_float(bf.get("count")) or 0)
    pool = _to_float(variables.get("innodb_buffer_pool_size"))
    reason = None
    if total > BINLOG_TOTAL_BYTES_LIMIT:
        reason = f"above {BINLOG_TOTAL_BYTES_LIMIT // GIB} GiB"
    elif pool and total > BINLOG_VS_BUFFER_POOL * pool and total > BINLOG_VS_BUFFER_POOL_FLOOR:
        reason = f"more than {BINLOG_VS_BUFFER_POOL:g}x innodb_buffer_pool_size"
    if reason:
        out.append(
            make_finding(
                "binlog_disk_usage",
                "warning",
                "storage",
                "Binary logs use a lot of disk",
                f"{count} binlog file(s) hold {_mib(total)} ({reason}).",
                managed_binlog_hint(
                    platform,
                    "Lower binlog_expire_logs_seconds, or find the replica or backup that needs "
                    "the old files; PURGE BINARY LOGS only after checking replicas have read "
                    "them.",
                ),
            )
        )
    if count > BINLOG_FILE_COUNT_LIMIT:
        out.append(
            make_finding(
                "binlog_file_count",
                "warning",
                "storage",
                "Very many binary log files",
                f"{count} binlog files (limit {BINLOG_FILE_COUNT_LIMIT}).",
                "Raise max_binlog_size or shorten retention; many files slow SHOW BINARY LOGS "
                "and purge.",
            )
        )
    replicas = (rep.get("connected_replicas") or {}).get("replicas")
    # RDS and Aurora purge by 'binlog retention hours', which the expiry variables do not reflect
    blind = platform is not None and platform.get("name") in ("rds", "aurora")
    retention = None if blind else _retention_seconds(variables)
    channels = ((rep.get("replica") or {}).get("channels")) or []
    lags = [v for c in channels if isinstance(c, dict) and (v := _to_float(c.get("lag_seconds")))]
    if replicas and retention and lags and retention < 2 * max(lags):
        out.append(
            make_finding(
                "binlog_retention_vs_lag",
                "warning",
                "replication",
                "Binary log retention is short compared with replica lag",
                f"Retention is {retention:.0f}s while the observed lag is {max(lags):.0f}s and "
                f"{len(replicas)} replica(s) are connected: a replica can lose its position "
                "when the source purges.",
                "Keep retention well above the worst lag (several times larger).",
            )
        )
    return out
