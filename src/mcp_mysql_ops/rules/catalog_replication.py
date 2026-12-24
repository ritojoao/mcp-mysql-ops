"""Finding catalog entries: replication, cluster and failover findings. Pure data; no I/O.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
    # replication and cluster
    "replica_not_read_only": (
        "warning",
        "replication",
        "Replica is writable",
        "read_only (or super_read_only) is OFF on a replica, so writes can cause drift. Not "
        "raised on managed platforms.",
        "SELECT @@read_only, @@super_read_only; replication_status.",
        "Set read_only = ON (and super_read_only = ON on MySQL) on replicas; turn them off only "
        "when promoting.",
    ),
    "replica_relay_log_recovery_off": (
        "warning",
        "replication",
        "Replica is not crash-safe (relay_log_recovery is OFF)",
        "After a crash the replica may resume from corrupt relay logs.",
        "SELECT @@relay_log_recovery.",
        "Set relay_log_recovery = ON (restart needed on most versions) on every replica.",
    ),
    "binlog_format_not_row": (
        "warning",
        "replication",
        "binlog_format is not ROW on a replicating server",
        "STATEMENT and MIXED formats can replicate non-deterministic statements differently.",
        "SELECT @@binlog_format.",
        "Use binlog_format = ROW (the MySQL 8 default; MariaDB defaults to MIXED).",
    ),
    "gtid_mode_not_on": (
        "info",
        "replication",
        "GTID is not enabled while replicating",
        "Position-based replication makes failover and replica rebuilds harder.",
        "SELECT @@gtid_mode (MySQL); replication_status.",
        "Plan a move to gtid_mode = ON with enforce_gtid_consistency = ON, one online step at "
        "a time.",
    ),
    "replica_log_updates_off": (
        "info",
        "replication",
        "Replica does not log replicated changes",
        "log_replica_updates (log_slave_updates) is OFF, so this replica cannot feed replicas "
        "or be promoted cleanly.",
        "SELECT @@log_replica_updates (or @@log_slave_updates).",
        "Turn it ON if this replica has replicas or may be promoted.",
    ),
    "replica_parallel_without_commit_order": (
        "warning",
        "replication",
        "Parallel replication without preserve-commit-order",
        "Several applier workers run with preserve-commit-order OFF, so transactions can commit "
        "out of order and leave gaps.",
        "SELECT @@replica_parallel_workers, @@replica_preserve_commit_order.",
        "Set replica_preserve_commit_order = ON (needs log_bin and log_replica_updates), or "
        "accept the gap risk knowingly.",
    ),
    "binlog_row_image_full": (
        "info",
        "replication",
        "binlog_row_image is FULL on a write-heavy source",
        "Full row images enlarge the binary log and replication traffic.",
        "SELECT @@binlog_row_image; replication_status.",
        "Consider MINIMAL or NOBLOB if every replicated table has a primary key and nothing "
        "reads full images from the binlog.",
    ),
    "cluster_few_members": (
        "warning",
        "cluster",
        "Cluster has too few members",
        "A cluster with fewer than three members cannot tolerate a failure and keep quorum.",
        "Run cluster_status.",
        "Run at least three members (an odd number).",
    ),
    "heartbeat_lag": (
        "warning",
        "replication",
        "Heartbeat lag",
        "The pt-heartbeat timestamp is older than expected: the replica is behind or the writer "
        "stopped (critical at ten times the warning threshold).",
        "Run replication_status; check the pt-heartbeat process on the source.",
        "Confirm pt-heartbeat runs on the source before blaming the replica, then look at apply "
        "speed and long transactions.",
    ),
    "heartbeat_lag_mismatch": (
        "warning",
        "replication",
        "Heartbeat lag and Seconds_Behind_Source disagree",
        "Seconds_Behind_Source is unreliable on chained, idle or multi-threaded replicas.",
        "Run replication_status and compare both figures.",
        "Trust the heartbeat and confirm pt-heartbeat is running.",
    ),
    "replication_filter_statement_based": (
        "warning",
        "replication",
        "Database filters with statement-based binary logging",
        "A database-level filter (replicate_do_db, replicate_ignore_db, binlog_do_db, "
        "binlog_ignore_db) tests the default database under statement or mixed logging, so a "
        "cross-database statement is kept or dropped by the wrong rule and the replica diverges.",
        "Run replication_status and read the filters section; SELECT @@binlog_format.",
        "Use binlog_format = ROW or switch to table-level wild filters; test cross-database "
        "statements first.",
    ),
    "binlog_filter_pitr_gap": (
        "warning",
        "replication",
        "Binary log filter leaves databases out of point-in-time recovery",
        "binlog_do_db or binlog_ignore_db keeps changes to some databases out of the binary "
        "log, so point-in-time recovery and downstream replicas cannot replay them.",
        "Run replication_status; the filters.binlog section lists the databases.",
        "Remove the binlog filter and filter on the replica, or back up the excluded databases "
        "often.",
    ),
    "ibtmp1_unbounded_autoextend": (
        "warning",
        "innodb",
        "The InnoDB temporary tablespace can grow without a limit",
        "innodb_temp_data_file_path has autoextend without a max size, so a runaway temporary "
        "table can fill the data disk and ibtmp1 only shrinks on restart.",
        "SELECT @@innodb_temp_data_file_path.",
        "Set a cap such as ibtmp1:12M:autoextend:max:20G (needs a restart).",
    ),
    "tmp_table_size_exceeds_heap": (
        "info",
        "config",
        "tmp_table_size is larger than max_heap_table_size",
        "The smaller of the two is the real in-memory limit, so the larger value is misleading "
        "and temporary tables already spill to disk.",
        "SELECT @@tmp_table_size, @@max_heap_table_size; SHOW GLOBAL STATUS LIKE "
        "'Created_tmp_disk_tables'.",
        "Set both to the same value, or fix the queries that spill.",
    ),
    "innodb_temp_tablespace_large": (
        "warning",
        "innodb",
        "InnoDB temporary tablespaces are large",
        "ibtmp1 plus the session temporary pool hold gigabytes that are only returned on "
        "restart or when sessions disconnect.",
        "Run innodb_metrics and read temp_tablespace.",
        "Find the statements building big temporary tables and cap ibtmp1.",
    ),
    "semi_sync_fell_back_async": (
        "critical",
        "replication",
        "Semi-synchronous replication fell back to asynchronous",
        "No replica acknowledged in time, so commits are no longer protected by an "
        "acknowledgement.",
        "Run replication_status and read the semi_sync section.",
        "Check that a semi-sync replica is connected with semi-sync enabled; compare network "
        "latency with the timeout.",
    ),
    "semi_sync_no_replicas": (
        "warning",
        "replication",
        "Too few semi-synchronous replicas connected",
        "Fewer replicas than the required count are connected as semi-sync clients.",
        "Run replication_status.",
        "Reconnect the replica, enable semi-sync on it and restart its IO thread, or lower the "
        "required count.",
    ),
    "semi_sync_timeout_high": (
        "info",
        "replication",
        "Semi-sync timeout is very long",
        "A lost replica stalls writes for the whole timeout.",
        "SELECT @@rpl_semi_sync_source_timeout (or the master equivalent).",
        "Use a timeout of a few seconds.",
    ),
    "semi_sync_wait_point_after_commit": (
        "info",
        "replication",
        "Semi-sync wait point is AFTER_COMMIT",
        "A crash after the commit but before the acknowledgement can lose data a client saw.",
        "SELECT @@rpl_semi_sync_source_wait_point.",
        "Prefer AFTER_SYNC (lossless).",
    ),
    "semi_sync_no_tx_high": (
        "warning",
        "replication",
        "Many commits were not acknowledged by a semi-sync replica",
        "A large share of transactions timed out waiting for an acknowledgement.",
        "Run replication_status; compare Rpl_semi_sync_*_no_tx with the yes counter.",
        "Check replica load and network latency; the timeout may be too low or the replica too "
        "slow.",
    ),
    "errant_gtid": (
        "warning",
        "replication",
        "Errant GTIDs on this replica",
        "The replica holds GTIDs that the source may lack: local writes, or (info severity, "
        "unverified) history from a former source.",
        "Run replication_status and read the errant GTID set.",
        "Verify with GTID_SUBTRACT on the source first. If they are missing there and it must "
        "stay a replica, inject empty transactions with these GTIDs on the source; otherwise "
        "rebuild it.",
    ),
    "binlog_disk_usage": (
        "warning",
        "storage",
        "Binary logs use a lot of disk",
        "Binary logs take a large amount of space.",
        "Run replication_status for the binlog size and file list.",
        "Lower binlog_expire_logs_seconds, or find the replica or backup that needs the old "
        "files; PURGE BINARY LOGS is the operator call.",
    ),
    "binlog_file_count": (
        "warning",
        "storage",
        "Very many binary log files",
        "Many files slow SHOW BINARY LOGS and purge.",
        "Run replication_status.",
        "Raise max_binlog_size or shorten retention.",
    ),
    "binlog_retention_vs_lag": (
        "warning",
        "replication",
        "Binary log retention is short compared with replica lag",
        "A replica that lags nearly as long as retention may lose the logs it still needs.",
        "Run replication_status and compare lag with binlog_expire_logs_seconds.",
        "Keep retention several times larger than the worst lag.",
    ),
    "replication_broken": (
        "critical",
        "replication",
        "Replication is broken",
        "The IO or SQL thread is not running.",
        "Run replication_status; read Last_IO_Error and Last_SQL_Error.",
        "Fix the cause before restarting the threads.",
    ),
    "replication_lag": (
        "warning",
        "replication",
        "Replication lag",
        "The replica is behind the source (critical above 600 seconds).",
        "Run replication_status, status_sample and long_transactions.",
        "Look for long transactions on the source, single-threaded apply and slow replica disks.",
    ),
    "replication_applier_lag": (
        "warning",
        "replication",
        "Applier lag",
        "The applier is behind the received events (critical above 600 seconds).",
        "Run replication_status and read the applier section.",
        "Check replica_parallel_workers, large source transactions and replica disk speed.",
    ),
    "replication_connecting": (
        "warning",
        "replication",
        "Replication is still connecting to the source",
        "The IO thread cannot establish the connection.",
        "Run replication_status and read the IO error.",
        "Check network, credentials and the source host and port.",
    ),
    "replication_io_error": (
        "critical",
        "replication",
        "Replication IO thread error",
        "The IO thread reported an error (Last_IO_Error).",
        "Run replication_status and read Last_IO_Errno and Last_IO_Error.",
        "Fix the error shown; do not skip transactions without checking drift.",
    ),
    "replication_sql_error": (
        "critical",
        "replication",
        "Replication SQL thread error",
        "The SQL thread reported an error (Last_SQL_Error).",
        "Run replication_status and read Last_SQL_Errno and Last_SQL_Error.",
        "Fix the error shown; do not skip transactions without checking drift.",
    ),
    "replication_worker_error": (
        "critical",
        "replication",
        "Replication applier worker failed",
        "A parallel applier worker stopped with an error.",
        "Run replication_status; read the failed worker error.",
        "Fix the error shown; do not skip transactions without checking drift.",
    ),
    "cluster_member_not_online": (
        "warning",
        "cluster",
        "Group Replication member is not ONLINE",
        "A member is RECOVERING (warning) or UNREACHABLE, ERROR or OFFLINE (critical).",
        "Run cluster_status.",
        "RECOVERING members are catching up; for the others check the member error log and "
        "network.",
    ),
    "cluster_not_primary": (
        "critical",
        "cluster",
        "Galera node is not in the Primary component",
        "The node lost quorum and refuses queries.",
        "Run cluster_status; SHOW STATUS LIKE 'wsrep_cluster_status'.",
        "Check the network between nodes; bootstrap only the node with the highest seqno.",
    ),
    "cluster_not_ready": (
        "critical",
        "cluster",
        "Galera node is not ready",
        "wsrep_ready is OFF, so the node does not accept queries.",
        "Run cluster_status.",
        "Wait for the node to reach Synced, or check the Galera log.",
    ),
    "cluster_flow_control": (
        "warning",
        "cluster",
        "Galera flow control is pausing writes",
        "A slow node makes the cluster pause replication.",
        "Run cluster_status; wsrep_flow_control_paused.",
        "Find the slowest node (wsrep_local_recv_queue_avg); raise wsrep_slave_threads or fix "
        "its disk.",
    ),
    "cluster_recv_queue": (
        "warning",
        "cluster",
        "Galera receive queue is long",
        "The node applies write sets slower than it receives them.",
        "Run cluster_status.",
        "Raise wsrep_slave_threads and check disk latency on the node.",
    ),
    "cluster_applier_queue": (
        "warning",
        "cluster",
        "Group Replication queue is growing",
        "A member applies slower than the group commits.",
        "Run cluster_status and read the queue sizes.",
        "Check disk, replica_parallel_workers and the flow control settings.",
    ),
    # failover_readiness
    "failover_replica_sql_error": (
        "critical",
        "replication",
        "Replica cannot apply changes",
        "The replica's SQL (applier) thread is stopped, in error, or the server is not a replica; "
        "it cannot catch up before promotion.",
        "Run failover_readiness and replication_status; read Last_SQL_Error.",
        "Fix or deliberately skip the failing transaction (after checking drift) and let the "
        "applier drain before choosing this candidate.",
    ),
    "failover_replica_io_stopped": (
        "warning",
        "replication",
        "Replica IO thread is not running",
        "The receiver is stopped or reconnecting. Expected when the source is down, but the relay "
        "log must be fully applied before promotion.",
        "Run failover_readiness and replication_status; read Last_IO_Error.",
        "Confirm the relay log is drained (relay_log check) and that no newer events exist on "
        "another replica.",
    ),
    "failover_replica_lagging": (
        "warning",
        "replication",
        "Candidate is lagging or delayed",
        "Seconds_Behind_Source is 30 or more, or SQL_Delay makes the replica deliberately late.",
        "Run failover_readiness and replication_status.",
        "Let it catch up, or prefer a candidate without lag; a delayed replica is a recovery tool, "
        "not a promotion target.",
    ),
    "failover_replica_gtid_gap": (
        "warning",
        "replication",
        "Candidate is missing source transactions",
        "The source has committed transactions (GTID_SUBTRACT of the executed sets, or binlog "
        "bytes without GTIDs) that this replica has not executed.",
        "Run failover_readiness on the source; compare gtid_executed on both servers.",
        "Wait for the replica to apply them, or accept the loss; with the source down, pick the "
        "candidate with the smallest gap.",
    ),
    "failover_replica_errant_gtid": (
        "critical",
        "replication",
        "Candidate has errant transactions",
        "The replica executed transactions that the source does not have. Promoting it would "
        "replicate them to every other server.",
        "Run failover_readiness on the source; compare gtid_executed on both servers with "
        "GTID_SUBTRACT.",
        "Do not promote it as is. Inspect the transactions with binlog_events and resolve them "
        "(for example with empty transactions on the others) as the operator.",
    ),
    "failover_replica_relay_incomplete": (
        "warning",
        "replication",
        "Candidate has an unapplied relay log",
        "The SQL thread is behind the IO thread: received events are not applied yet.",
        "Run failover_readiness and replication_status (relay section).",
        "Let the applier drain the relay log before promoting; otherwise those transactions are "
        "lost.",
    ),
    "failover_replica_not_read_only": (
        "warning",
        "replication",
        "Candidate is not read-only",
        "read_only is OFF on a replica; any write there becomes an errant transaction.",
        "SELECT @@read_only, @@super_read_only; failover_readiness.",
        "Set read_only and super_read_only on replicas as the operator, and find the writer.",
    ),
    "failover_replica_no_binlog": (
        "critical",
        "replication",
        "Candidate has the binary log off",
        "Without log_bin the server cannot act as a source for the other replicas.",
        "SELECT @@log_bin; failover_readiness.",
        "Pick another candidate, or enable the binary log (a restart) before a planned switchover.",
    ),
    "failover_replica_no_log_replica_updates": (
        "warning",
        "replication",
        "Candidate does not log replicated changes",
        "log_replica_updates (log_slave_updates) is OFF, so transactions it received are missing "
        "from its own binary log and replicas repointed to it cannot catch up.",
        "SELECT @@log_replica_updates; failover_readiness.",
        "Enable log_replica_updates on the candidate before a planned switchover.",
    ),
    "failover_replica_binlog_format": (
        "warning",
        "replication",
        "Candidate does not use ROW binlog format",
        "As the new source it would write STATEMENT or MIXED events.",
        "SELECT @@binlog_format; failover_readiness.",
        "Use binlog_format = ROW on sources.",
    ),
    "failover_replica_not_gtid": (
        "warning",
        "replication",
        "Candidate does not use GTIDs",
        "Without GTIDs the other replicas must be repointed by binary log file and position.",
        "SELECT @@gtid_mode (MySQL); SHOW REPLICA STATUS Using_Gtid (MariaDB).",
        "Record the exact position on the candidate before repointing, or enable GTIDs in advance.",
    ),
    "failover_replica_semi_sync": (
        "warning",
        "replication",
        "Candidate does not acknowledge semi-sync",
        "The source uses semi-sync but this replica is not a semi-sync replica, so a commit "
        "acknowledged to clients may be missing here.",
        "failover_readiness; replication_status (semi_sync section).",
        "Prefer a semi-sync replica as candidate, or enable the replica plugin on this one.",
    ),
    "failover_replica_filters": (
        "warning",
        "replication",
        "Candidate has replication or binlog filters",
        "Replicate or binlog filters mean this server does not hold, or will not log, every "
        "change.",
        "failover_readiness; replication_status (filters section).",
        "Do not promote a filtered replica unless the filters are intended on the new source.",
    ),
    "failover_proxy_in_path": (
        "info",
        "replication",
        "A proxy sits in front of the topology",
        "ProxySQL, MaxScale, MySQL Router or HAProxy routes clients to this server, so promoting "
        "a replica does not move traffic until the proxy is updated as well.",
        "Run failover_readiness and read proxy_in_path; client_activity shows the proxy hosts.",
        "Add the proxy reconfiguration (writer hostgroup, backend list, health checks) to the "
        "failover runbook and verify it after promotion.",
    ),
    "failover_privilege_missing": (
        "warning",
        "replication",
        "Source-side failover probes are unavailable to this account",
        "SHOW REPLICAS, the binary log status, semi-sync counters or the Binlog Dump threads were "
        "refused (error 1227, 1142, 1045 class), so the replica list and source position may be "
        "incomplete.",
        "Read unavailable_probes in the failover_readiness result for the refused probes and "
        "reasons.",
        "Grant the monitor account REPLICATION SLAVE and REPLICATION CLIENT (MariaDB: REPLICATION "
        "MASTER ADMIN and SLAVE MONITOR) with PROCESS, or run the tool with an account that has "
        "them.",
    ),
    "failover_no_eligible_candidate": (
        "critical",
        "replication",
        "No replica is free of blockers",
        "Every inspected replica has a blocker (applier error, errant transactions or no binary "
        "log).",
        "failover_readiness.",
        "Fix the blockers per candidate before any promotion.",
    ),
}
