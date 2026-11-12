"""Guided triage prompts."""

from __future__ import annotations

from . import core
from .core import (
    mcp,
)

READ_ONLY_NOTE = (
    "This server is read-only. It never runs KILL, DDL or SET GLOBAL. Where a fix needs one of "
    "those, describe it for the human operator to decide and run; do not attempt it."
)


def _note() -> str:
    """READ_ONLY_NOTE plus, when tools were disabled, which ones the prompt steps must skip."""
    if not core._REMOVED:
        return READ_ONLY_NOTE
    return (
        f"{READ_ONLY_NOTE} Tools disabled on this deployment: {', '.join(sorted(core._REMOVED))}. "
        "Skip any step that calls them and say which evidence is therefore missing."
    )


@mcp.prompt
def triage_overview() -> str:
    """First look at a MySQL/MariaDB server: ranked findings, then the area that needs attention."""
    return (
        "Triage this MySQL/MariaDB server.\n"
        "1. Call health_check and read the findings from critical down, plus skipped_checks "
        "(a skipped check is not a clean bill of health). On a noisy server call it again with "
        "min_severity='warning', or with sections=[...] to re-run only the areas you are "
        "chasing; counts_by_severity still shows the totals.\n"
        "2. For each critical or warning finding, call the tool that drills into its area: "
        "processlist or lock_waits (sessions and locks), long_transactions, "
        "replication_status, innodb_metrics, config_review, query_review, "
        "deadlock_analysis, access_check.\n"
        "   With several targets (list_targets), call fleet_overview first to see which instance "
        "is worst, then run the steps above with that target; config_drift compares variables "
        "between a source and its replicas.\n"
        "3. Report: what is wrong, the evidence from the tool output, how sure you are, and "
        "what to check next.\n"
        f"{_note()}"
    )


@mcp.prompt
def slow_query_investigation(schema: str | None = None) -> str:
    """Find the statements that cost the most and say what would make them cheaper."""
    scope = f" Restrict to schema '{schema}' by passing schema={schema!r}." if schema else ""
    return (
        "Investigate slow queries on this MySQL/MariaDB server.\n"
        f"1. Call query_review (and top_queries for the raw ranking).{scope}\n"
        "2. For the worst digests, call explain_digest with the digest value; it explains only "
        "the sample the server captured, never SQL you write.\n"
        "3. Call index_advice for candidate indexes on full-scan digests. Treat each suggestion "
        "as a hypothesis: say what to verify with EXPLAIN after the operator creates the index "
        "and what the write cost is.\n"
        "4. Check schema_review and unused_indexes before suggesting a new index, in case an "
        "existing one is redundant or unused.\n"
        "5. Report per digest: symptom, plan evidence, proposed change, risk.\n"
        f"{_note()}"
    )


@mcp.prompt
def replication_lag(channel: str | None = None) -> str:
    """Work out why a replica is behind and whether the cause is on the source or the replica."""
    scope = (
        f" Focus on replication channel '{channel}' (look for that channel in the output)."
        if channel
        else ""
    )
    return (
        "Diagnose replication lag.\n"
        f"1. Call replication_status.{scope} Note the IO and SQL thread state, seconds behind "
        "source, last errors, and the GTID or position gap.\n"
        "2. Call status_sample for a short interval to see whether the replica is applying "
        "events or stalled, and innodb_metrics for purge and history list length.\n"
        "3. Call long_transactions and lock_waits on the replica: a long transaction or lock "
        "wait blocks the applier. Call processlist to see what the applier threads are doing.\n"
        "4. Call error_log for recent replication errors.\n"
        "5. Conclude whether the cause is source write volume, a single large or slow "
        "transaction, replica I/O or CPU, or a blocked applier, with the evidence.\n"
        f"{_note()}"
    )


@mcp.prompt
def lock_contention() -> str:
    """Find who blocks whom and whether deadlocks are recurring."""
    return (
        "Investigate lock contention.\n"
        "0. If a running schema change (DDL) is involved, call ddl_progress: it shows whether it "
        "is progressing (percent, naive ETA) and how many sessions queue behind its metadata "
        "lock.\n"
        "1. Call lock_waits to see waiting and blocking sessions (its blocking tree lists the root "
        "blockers and flags those idle in transaction), then session_detail with the root pid, "
        "plus processlist and long_transactions, to identify the blocker: its statement, how "
        "long its transaction has been open, and whether it is idle in transaction.\n"
        "2. Call deadlock_analysis for the latest deadlock: the two statements, the index and "
        "lock modes, and which transaction was the victim. Check the deadlock counter and "
        "innodb_print_all_deadlocks.\n"
        "3. Call innodb_metrics for row lock waits and time.\n"
        "4. Report the blocker, the victim, the tables and index involved, and a remedy such as "
        "consistent row ordering, shorter transactions or a missing index, for the "
        "application owner to apply.\n"
        f"{_note()}"
    )


@mcp.prompt
def backup_and_capacity() -> str:
    """Check that the server can be recovered and how soon disk, memory or schema limits bite."""
    return (
        "Review backup readiness and capacity for this MySQL/MariaDB server, in this order.\n"
        "1. Call health_check first and note every finding and skipped_checks entry; the later "
        "steps explain the ones in the backup, innodb, replication and schema areas.\n"
        "2. Call backup_readiness: binary log on or off, retention in days, binlog_format, "
        "durability settings, GTID mode, lock options for a consistent copy, and whether this "
        "node is a replica that could serve as the backup source. It cannot see the backup "
        "files or their age, so ask the operator when the last restore was tested.\n"
        "3. Call table_sizes for the largest tables and the data, index and free space they "
        "hold; compare the total with the binary log size reported in step 2 and the disk the "
        "operator says is available.\n"
        "4. Call schema_review for tables without a primary key (slow and risky to restore or "
        "replicate), fragmentation, partitions near their limit and AUTO_INCREMENT columns "
        "close to overflow.\n"
        "5. Call memory_usage to see what the instance holds against the host memory the "
        "operator gives you, and whether the buffer pool is sized for the data in step 3.\n"
        "6. Report: can this server be restored to a point in time, how much headroom there is "
        "(disk, memory, key space), and the first three things the operator should do, with "
        "the evidence from each tool.\n"
        f"{_note()}"
    )


@mcp.prompt
def security_audit() -> str:
    """Review accounts, privileges, TLS and plugins, then write a prioritised security report."""
    return (
        "Audit the security posture of this MySQL/MariaDB server, in this order.\n"
        "1. Call access_check: what the monitoring account itself can do, missing grants, and "
        "whether it has privileges beyond monitoring.\n"
        "2. Call users: anonymous accounts, empty passwords, remote superusers, accounts without "
        "TLS, native password hashes and passwords that never expire (roles are expanded on "
        "MySQL 8.0+).\n"
        "3. Call config_review and read the security findings: require_secure_transport, "
        "local_infile, skip_name_resolve, secure_file_priv, plus the plugins inventory (audit "
        "logging, password validation, deprecated or inactive plugins).\n"
        "4. Call client_activity for connections by host and user, aborted connects and "
        "dominant clients that may point at scanning or a leaked credential.\n"
        "5. Report by severity: finding, the evidence from the tool output, the risk, and the "
        "change for the human operator to make (REVOKE, password rotation, enabling TLS or "
        "audit logging). Say which checks were skipped for lack of privilege.\n"
        f"{_note()}"
    )


@mcp.prompt
def upgrade_readiness() -> str:
    """Check whether the server can move to the next MySQL series and write an upgrade plan."""
    return (
        "Assess upgrade readiness for this MySQL/MariaDB server, in this order.\n"
        "1. Call server_info: flavor, version and support_status (lts, innovation, eol). Decide "
        "the target series from it; MariaDB is not upgraded to a MySQL release.\n"
        "2. Call upgrade_check (pass the target when the operator names one): removed and "
        "deprecated variables, sql_mode, native password accounts, utf8mb3 objects, reserved "
        "words and other blockers, per step of the path.\n"
        "3. Call config_review: version lifecycle findings and settings that behave differently "
        "on the target, and note anything a managed platform controls.\n"
        "4. Call schema_review for tables and columns that the target treats differently: "
        "missing primary keys, old column types and partitioning.\n"
        "5. Write the plan: blockers first, then warnings, the order of steps, what to test on "
        "a copy, how to roll back, and what could not be checked. The operator runs every "
        "step; this server never changes anything.\n"
        f"{_note()}"
    )


@mcp.prompt
def failover_readiness() -> str:
    """Judge which replica is the safest promotion candidate and what blocks a failover."""
    return (
        "Prepare a failover decision for this MySQL/MariaDB topology, in this order.\n"
        "1. Call replication_status on the source (or the replica under review): threads, lag, "
        "errors, GTID state and the replicas the source reports.\n"
        "2. Call failover_readiness on the source: the ranked candidates, each with blockers "
        "(applier error, errant transactions, binary log off) and warnings (lag, GTID gap, "
        "unapplied relay log, read-only off, replicated-update logging, binlog format, semi-sync, "
        "filters). Replicas the tool lists as not inspected or unreachable were not "
        "assessed; say so.\n"
        "3. Call config_drift across the candidates: variables that differ and would change "
        "behaviour once one of them becomes the source.\n"
        "4. Call lock_waits (and ddl_progress if a schema change is running) on the source: "
        "long transactions and DDL that a switchover would interrupt or lose.\n"
        "5. Report: the recommended candidate and why, the blockers to clear first, the "
        "transactions at risk of loss (the GTID gap) and the steps for the human operator, "
        "including repointing the other replicas. Never promote or run STOP/CHANGE yourself.\n"
        f"{_note()}"
    )


@mcp.prompt
def maintenance_window() -> str:
    """Check that a planned schema change or restart window is safe, then write the runbook."""
    return (
        "Plan a maintenance window for this MySQL/MariaDB server, in this order.\n"
        "1. Call ddl_advice for the change the operator describes: the algorithm and lock the "
        "server will use, whether it copies the table, and the replica lag it will cause.\n"
        "2. Call ddl_progress: any online schema change or index build already running, its "
        "ETA, and the "
        "sessions queued behind it.\n"
        "3. Call backup_readiness: binary log and retention, so the change can be undone or "
        "restored to a point in time, and whether a replica could serve as the backup source.\n"
        "4. Call lock_waits: blocking transactions and idle-in-transaction sessions that would "
        "stall the metadata lock the change needs.\n"
        "5. Write the runbook: go or no-go, the best time, what to check right before, what to "
        "watch during, the rollback, and what could not be verified. The operator runs every "
        "step; this server never changes anything.\n"
        f"{_note()}"
    )
