"""Finding catalog: every finding code this server can emit, explained. Pure data; no I/O.

``tests/test_finding_catalog.py`` collects the codes passed to the finding constructors in
``rules/`` and ``collectors/`` statically and fails when one is missing here or when an entry here
is never emitted. Remediation text is advice for the human operator; this server never runs it.
"""

from __future__ import annotations

import difflib
import re
from typing import Any

from ._core import SEVERITIES

# code -> (default severity, category, title, meaning, how to verify, remediation)
_RAW: dict[str, tuple[str, str, str, str, str, str]] = {
    # accounts and access
    "access_excess_privileges": (
        "critical",
        "security",
        "Monitoring account has privileges beyond monitoring",
        "The account this server connects with can do more than read monitoring data (write, "
        "DDL, SUPER or GRANT OPTION), so a leaked session could change the database.",
        "Run access_check and read the excess privileges list; SHOW GRANTS FOR CURRENT_USER().",
        "Connect with an account that only has PROCESS, REPLICATION CLIENT and SELECT on the "
        "monitoring schemas; REVOKE the rest as the operator.",
    ),
    "access_missing_grants": (
        "warning",
        "security",
        "Monitoring account lacks recommended grants",
        "Some tools return unavailable sections because the account misses a privilege.",
        "Run access_check; the missing list names each grant and the tools it affects.",
        "GRANT the listed privileges to the monitoring account (see the README grant block).",
    ),
    "account_anonymous": (
        "critical",
        "security",
        "Anonymous account exists",
        "An account with an empty user name matches any user connecting from its host.",
        "Run users and look for accounts flagged anonymous.",
        "DROP the anonymous account after checking that nothing depends on it.",
    ),
    "account_empty_password": (
        "critical",
        "security",
        "Account has no password",
        "Anyone who can reach the server from the account host can log in without credentials.",
        "Run users; the account is flagged empty_password.",
        "Set a strong password, or lock or drop the account.",
    ),
    "account_native_password": (
        "info",
        "security",
        "Accounts use mysql_native_password",
        "The weaker SHA-1 based plugin is deprecated in MySQL 8.4 and removed in 9.0 "
        "(warning level when the server is 8.0 or newer).",
        "Run users and filter by auth plugin; upgrade_check lists the same accounts.",
        "Move accounts to caching_sha2_password after checking client library support.",
    ),
    "account_password_never_expires": (
        "info",
        "security",
        "Accounts have passwords that never expire",
        "No rotation is enforced for these accounts.",
        "Run users; SHOW VARIABLES LIKE 'default_password_lifetime'.",
        "Set default_password_lifetime or PASSWORD EXPIRE INTERVAL if policy requires rotation; "
        "service accounts are often exempt.",
    ),
    "account_remote_superuser": (
        "warning",
        "security",
        "Remote account holds SUPER-level privileges",
        "An account that can connect from a non-local host has administrative privileges.",
        "Run users; the account is flagged remote and SUPER. Check its host pattern.",
        "Restrict the host to the administration network, require TLS and use a role with only "
        "the needed privileges.",
    ),
    "account_remote_without_tls": (
        "info",
        "security",
        "Remote accounts do not require TLS",
        "Credentials and data from these accounts can cross the network unencrypted.",
        "Run users and check the ssl_type column for remote accounts.",
        "Set require_secure_transport = ON or ALTER USER ... REQUIRE SSL once clients use TLS.",
    ),
    "session_not_read_only": (
        "warning",
        "security",
        "Session is not in read-only transaction mode",
        "The monitoring session could not be put in READ ONLY mode; the server relies on its "
        "statement allow-list and the account grants instead.",
        "Run access_check; SELECT @@session.transaction_read_only.",
        "Use an account with only monitoring privileges.",
    ),
    "instrumentation_disabled": (
        "info",
        "observability",
        "Some performance_schema instrumentation is disabled",
        "Consumers or instruments that statement, lock or memory tools read are OFF, so those "
        "tools see little or nothing.",
        "SELECT * FROM performance_schema.setup_consumers; access_check lists them.",
        "Enable the consumers or instruments in the server configuration or with UPDATE on the "
        "setup tables, as the operator.",
    ),
    "instrumentation_perf_schema_off": (
        "warning",
        "observability",
        "performance_schema is OFF",
        "Statement, lock, memory and I/O tools depend on performance_schema and report "
        "unavailable.",
        "SELECT @@performance_schema.",
        "Set performance_schema = ON in the server configuration and restart.",
    ),
    "perf_schema_off": (
        "warning",
        "observability",
        "performance_schema is OFF",
        "Most workload tools need performance_schema; on MariaDB it is OFF by default, so the "
        "level drops to info there.",
        "SELECT @@performance_schema.",
        "Set performance_schema = ON in the server configuration and restart.",
    ),
    "client_host_blocked": (
        "critical",
        "connections",
        "Client hosts blocked by max_connect_errors",
        "The server refuses new connections from these hosts after too many interrupted "
        "connection attempts (error 1129).",
        "Run client_activity; SHOW GLOBAL STATUS LIKE 'Connection_errors%'.",
        "Find why connections fail (network checks, credentials, load balancer probes); the "
        "operator can FLUSH HOSTS once fixed.",
    ),
    "client_host_near_block": (
        "warning",
        "connections",
        "Client hosts near the max_connect_errors limit",
        "These hosts have used most of their error allowance and will be blocked soon.",
        "Run client_activity and compare errors with max_connect_errors.",
        "Find the failing connection attempts before the host is blocked.",
    ),
    "client_account_dominant": (
        "info",
        "connections",
        "One account holds most of the connections",
        "A single account uses a large share of the connections and can starve other clients.",
        "Run connection_summary and client_activity.",
        "Check the application pool size and that other clients still fit in max_connections.",
    ),
    "account_latency_dominant": (
        "info",
        "queries",
        "One account causes most of the statement latency",
        "A single account accounts for more than 70% of the total statement latency recorded "
        "in performance_schema, so its workload shapes the whole server.",
        "Run account_workload and compare latency_share_pct; then top_queries and query_review.",
        "Identify the application behind the account and its heaviest statements; consider a "
        "separate account per workload and per-account limits applied by the operator.",
    ),
    "account_error_rate_high": (
        "warning",
        "queries",
        "Account with a high share of failing statements",
        "More than 5% of an account's statements end in an error (duplicate keys, deadlocks, "
        "lock wait timeouts, missing objects).",
        "Run account_workload (errors, error_pct), then top_queries order_by=errors and error_log.",
        "Fix the failing statements in the application; retry storms multiply the load.",
    ),
    "account_no_index_high": (
        "warning",
        "queries",
        "Account whose statements mostly use no index",
        "More than half of an account's statements ran without a usable index (full scans).",
        "Run account_workload (no_index_pct), then query_review and index_advice.",
        "Add the missing indexes after checking them on a replica; this server never runs DDL.",
    ),
    "perf_schema_consumers_disabled": (
        "info",
        "observability",
        "performance_schema consumers are disabled",
        "One or more setup_consumers rows that tools read (statement history, waits, "
        "transactions, digests) are off, so the tools that depend on them return no data.",
        "Run perf_schema_readiness: consumers.disabled lists each consumer and degraded_tools "
        "the tools it affects.",
        "Enable the consumers in the server config (performance-schema-consumer-* = ON) or in "
        "setup_consumers as the operator; this server never changes settings.",
    ),
    "perf_schema_instruments_disabled": (
        "info",
        "observability",
        "performance_schema instrument groups are disabled",
        "Statement, wait/io, metadata lock, memory, transaction or stage/innodb/alter "
        "instruments are partly or fully off, so tools reading them show gaps.",
        "Run perf_schema_readiness: instruments.groups shows enabled against total per group.",
        "Enable only the groups the affected tools need (setup_instruments or "
        "performance-schema-instrument at startup); timing every wait adds overhead.",
    ),
    "perf_schema_digest_overflow": (
        "warning",
        "observability",
        "Statement digest table is full",
        "events_statements_summary_by_digest has no room for new digests, so further "
        "statements are counted under one NULL-digest row and top_queries cannot see them.",
        "Run perf_schema_readiness: digest.overflow_count, overflow_pct and digests_size.",
        "Raise performance_schema_digests_size in the server config and restart, and keep "
        "statement texts parameterised.",
    ),
    "perf_schema_digest_truncated": (
        "info",
        "observability",
        "Statement digests reach performance_schema_max_digest_length",
        "Digest text is cut at the maximum length, so long statements that differ only past "
        "it share one digest and the text shown is incomplete.",
        "Run perf_schema_readiness: digest.truncated_digests and max_digest_length.",
        "Raise performance_schema_max_digest_length (and max_sql_text_length on MySQL 8) in "
        "the server config and restart; both increase memory per row.",
    ),
    "perf_schema_lost_counters": (
        "warning",
        "observability",
        "performance_schema dropped instrumentation data",
        "A Performance_schema_*_lost status counter is above zero: a fixed-size table or buffer "
        "was full and the totals undercount.",
        "Run perf_schema_readiness: lost_counters, or SHOW GLOBAL STATUS LIKE "
        "'Performance_schema%lost'.",
        "Raise the matching performance_schema_*_size variable in the server config and "
        "restart; the counters reset only at restart.",
    ),
    # configuration
    "sync_binlog_not_durable": (
        "warning",
        "durability",
        "sync_binlog is not 1",
        "Binary log writes are not flushed at every commit; a crash can lose committed "
        "transactions from the binlog.",
        "SHOW VARIABLES LIKE 'sync_binlog'; config_review.",
        "Set sync_binlog = 1 on sources and on replicas that feed others or take backups.",
    ),
    "innodb_flush_log_not_durable": (
        "warning",
        "durability",
        "innodb_flush_log_at_trx_commit is not 1",
        "The redo log is not flushed at every commit; a crash can lose the last transactions.",
        "SHOW VARIABLES LIKE 'innodb_flush_log_at_trx_commit'.",
        "Use 1 unless the data is rebuildable and the loss window is accepted.",
    ),
    "binlog_large_transaction": (
        "info",
        "replication",
        "Large transaction or statement in the binary log",
        "A transaction with many row events or many bytes, or a very large statement event, is "
        "applied by a replica in one piece: it delays everything behind it and raises lag.",
        "binlog_events (the large_transactions list has the GTID, positions and tables).",
        "Find the writer and split the change into smaller batches; on replicas consider "
        "parallel applier settings only after the transaction size is under control.",
    ),
    "backup_no_pitr": (
        "warning",
        "backup",
        "No point-in-time recovery is possible (binary log is off)",
        "With log_bin OFF a restore returns only to the last full backup; later changes are lost.",
        "backup_readiness; SELECT @@log_bin.",
        "Enable log_bin and keep the binary logs for longer than the backup interval.",
    ),
    "backup_retention_short": (
        "warning",
        "backup",
        "Binary log retention is under 3 days",
        "Binary logs are purged before a weekend outage or a missed backup can be rolled forward.",
        "backup_readiness retention; SELECT @@binlog_expire_logs_seconds (or @@expire_logs_days).",
        "Keep binary logs for the longest backup gap plus a margin (7 days is common).",
    ),
    "backup_binlog_format_not_row": (
        "info",
        "backup",
        "binlog_format is not ROW",
        "STATEMENT or MIXED events can replay differently during point-in-time recovery.",
        "SELECT @@binlog_format; backup_readiness.",
        "Use binlog_format = ROW on sources and servers whose binary logs are used for recovery.",
    ),
    "backup_gtid_off": (
        "info",
        "backup",
        "gtid_mode is not ON",
        "Without GTIDs, restores and replica rebuilds need file and position bookkeeping.",
        "SELECT @@gtid_mode; backup_readiness.",
        "Consider enabling GTIDs (enforce_gtid_consistency first, then staged gtid_mode changes).",
    ),
    "backup_lock_unavailable": (
        "info",
        "backup",
        "No lightweight backup lock on this server",
        "The version has no LOCK INSTANCE FOR BACKUP, BACKUP STAGE or Percona backup locks.",
        "backup_readiness backup_lock; SELECT VERSION().",
        "Back up from a replica, use a transactional tool on InnoDB only, or upgrade.",
    ),
    "binlog_disabled": (
        "warning",
        "durability",
        "Binary log is disabled",
        "Without a binary log there is no point-in-time recovery and no replication source.",
        "SELECT @@log_bin.",
        "Enable log_bin (on by default in MySQL 8) if backups or replicas are needed.",
    ),
    "slow_query_log_off": (
        "warning",
        "observability",
        "Slow query log is OFF",
        "Slow statements are not recorded, so regressions are hard to find after the fact.",
        "SELECT @@slow_query_log, @@long_query_time, @@log_output.",
        "Enable slow_query_log with a sensible long_query_time in the server configuration.",
    ),
    "long_query_time_high": (
        "warning",
        "observability",
        "long_query_time is above 10 seconds",
        "Only very slow statements reach the slow log.",
        "SELECT @@long_query_time.",
        "Lower it (1 s is common) to see regressions earlier.",
    ),
    "deadlocks_not_logged": (
        "info",
        "observability",
        "Only the latest deadlock is kept",
        "innodb_print_all_deadlocks is OFF, so earlier deadlocks are lost once a new one occurs.",
        "SELECT @@innodb_print_all_deadlocks; deadlock_analysis shows only the latest one.",
        "Turn innodb_print_all_deadlocks ON to keep every deadlock in the error log.",
    ),
    "insecure_transport_allowed": (
        "warning",
        "security",
        "Unencrypted client connections are allowed",
        "require_secure_transport is OFF, so clients can connect without TLS.",
        "SELECT @@require_secure_transport.",
        "Set require_secure_transport = ON once clients use TLS.",
    ),
    "sql_mode_not_strict": (
        "warning",
        "correctness",
        "sql_mode is not strict",
        "Invalid or truncated values are accepted with a warning instead of an error.",
        "SELECT @@sql_mode.",
        "Add STRICT_TRANS_TABLES (default on MySQL 5.7+ and MariaDB 10.2.4+).",
    ),
    "buffer_pool_small": (
        "warning",
        "memory",
        "Buffer pool smaller than the data and under 1 GiB",
        "The InnoDB buffer pool cannot hold the working set, which causes avoidable disk reads.",
        "SELECT @@innodb_buffer_pool_size; compare with table_sizes and the host RAM.",
        "Size the buffer pool to the working set, often 50-70% of RAM on a dedicated host.",
    ),
    "max_connections_high": (
        "warning",
        "connections",
        "max_connections is very high",
        "A very high limit lets connection storms exhaust memory and threads.",
        "SELECT @@max_connections; connection_summary shows real use.",
        "Use pooling (ProxySQL, application pools) and keep max_connections in the hundreds.",
    ),
    "wait_timeout_high": (
        "info",
        "connections",
        "wait_timeout allows idle connections for 8 hours or more",
        "Abandoned idle connections linger and hold a connection slot.",
        "SELECT @@wait_timeout; processlist with include_sleeping.",
        "Lower it (for example 600) when clients use pools with validation.",
    ),
    "redo_log_small": (
        "warning",
        "innodb",
        "Redo log is small relative to the buffer pool",
        "A small redo log forces frequent checkpoints and write stalls under load.",
        "SELECT @@innodb_redo_log_capacity (8.0.30+) or @@innodb_log_file_size.",
        "Raise innodb_redo_log_capacity (dynamic) or innodb_log_file_size.",
    ),
    "per_connection_memory_high": (
        "info",
        "memory",
        "Per-connection buffers could exceed twice the buffer pool",
        "Sort, join and read buffers multiplied by max_connections exceed what the host can "
        "supply if many sessions use them at once.",
        "Run memory_usage for actual allocation; compare buffer sizes with max_connections.",
        "Keep sort/join/read buffers small globally and raise them per session where needed.",
    ),
    "table_open_cache_small": (
        "warning",
        "capacity",
        "table_open_cache is too small for the workload",
        "Tables are opened and closed repeatedly (Table_open_cache_overflows grows).",
        "SHOW GLOBAL STATUS LIKE 'Table_open_cache%'; server_status.",
        "Raise table_open_cache (and open_files_limit with it) until overflows stop growing.",
    ),
    "table_definition_cache_small": (
        "warning",
        "capacity",
        "table_definition_cache is too small for the number of tables",
        "Table definitions are evicted and re-read, costing CPU and I/O.",
        "SELECT @@table_definition_cache and the table count in information_schema.TABLES.",
        "Raise table_definition_cache above the number of tables in active use.",
    ),
    "thread_cache_small": (
        "info",
        "capacity",
        "thread_cache_size is too small",
        "New threads are created for many connections instead of reusing cached ones.",
        "SHOW GLOBAL STATUS LIKE 'Threads_created'; compare with Connections.",
        "Raise thread_cache_size (up to about 100) or use a connection pool.",
    ),
    "open_files_limit_low": (
        "warning",
        "capacity",
        "open_files_limit is below what the server needs",
        "table_open_cache and max_connections need more file descriptors than allowed; the "
        "server may fail with error 24 (too many open files).",
        "SELECT @@open_files_limit, @@table_open_cache, @@max_connections.",
        "Raise LimitNOFILE in the service unit and open_files_limit, or lower table_open_cache "
        "and max_connections.",
    ),
    "query_cache_enabled": (
        "warning",
        "performance",
        "The query cache is enabled",
        "The query cache serializes access and hurts throughput on multi-core servers; it is "
        "removed in MySQL 8.0.",
        "SELECT @@query_cache_type, @@query_cache_size.",
        "Set query_cache_type = 0 and query_cache_size = 0; cache in the application instead.",
    ),
    "local_infile_on": (
        "warning",
        "security",
        "local_infile is ON",
        "A malicious server or injected statement can make clients read local files.",
        "SELECT @@local_infile. Not raised on managed platforms.",
        "Set local_infile = OFF unless an import job needs it, and enable it per client.",
    ),
    "skip_name_resolve_off": (
        "info",
        "security",
        "Client host names are resolved through DNS on every connection",
        "DNS lookups slow connection setup and a DNS outage can stall logins.",
        "SELECT @@skip_name_resolve.",
        "Set skip_name_resolve = ON after checking that every account host is an IP, a netmask "
        "or localhost.",
    ),
    "secure_file_priv_empty": (
        "warning",
        "security",
        "secure_file_priv is empty",
        "File import and export are allowed from any directory the server can write.",
        "SELECT @@secure_file_priv. Not raised on managed platforms.",
        "Set secure_file_priv to a dedicated directory, or NULL to disable (restart required).",
    ),
    "innodb_file_per_table_off": (
        "info",
        "storage",
        "innodb_file_per_table is OFF",
        "Tables share the system tablespace, which never shrinks and complicates maintenance.",
        "SELECT @@innodb_file_per_table.",
        "Set innodb_file_per_table = ON; move existing tables with ALTER TABLE ... "
        "ENGINE=InnoDB as a planned operator change.",
    ),
    "transaction_isolation_non_default": (
        "info",
        "configuration",
        "Default transaction isolation is not REPEATABLE-READ",
        "A non-default isolation level changes locking and phantom behaviour for every session.",
        "SELECT @@transaction_isolation (or @@tx_isolation).",
        "Keep it if deliberate; otherwise set it back to REPEATABLE-READ.",
    ),
    "binlog_never_purged": (
        "warning",
        "storage",
        "Binary logs are never purged automatically",
        "Binlog retention is unlimited, so binary logs grow until the disk is full.",
        "SELECT @@binlog_expire_logs_seconds, @@expire_logs_days; replication_status.",
        "Set binlog_expire_logs_seconds to at least the backup interval plus the replica lag "
        "budget; on managed platforms use the provider retention setting.",
    ),
    "binlog_retention_short": (
        "warning",
        "storage",
        "Binary log retention is under one day",
        "Replicas or backups that fall behind by more than a day lose the logs they need.",
        "SELECT @@binlog_expire_logs_seconds, @@expire_logs_days.",
        "Keep at least a few days of binlogs.",
    ),
    "config_drift_other": (
        "info",
        "config",
        "Other variables differ between targets",
        "Variables outside the replication and durability set differ across the compared "
        "targets; often intended (hardware sizing).",
        "Run config_drift and read the differences list.",
        "Check that the differences are intended; align the ones that are not.",
    ),
    "config_drift_<variable>": (
        "warning",
        "replication",
        "A replication or durability variable differs between targets",
        "The code is config_drift_ followed by the variable name (binlog_format, gtid_mode, "
        "sync_binlog, sql_mode and others).",
        "Run config_drift for the targets and compare the value per target.",
        "Align the variable across members through the configuration file (and SET PERSIST "
        "on MySQL 8.0+, or a restart), as the operator.",
    ),
    "config_drift_max_allowed_packet_replica": (
        "warning",
        "replication",
        "max_allowed_packet is smaller on a replica than on the source",
        "A row event larger than the replica limit stops the applier with error 1153.",
        "Run config_drift and compare max_allowed_packet on source and replica.",
        "Raise the replica to at least the source value.",
    ),
    # InnoDB, locks, transactions, errors
    "recent_deadlock": (
        "warning",
        "locks",
        "InnoDB deadlock in the last hour",
        "Transactions deadlocked recently; InnoDB rolled one back.",
        "Run deadlock_analysis; SHOW GLOBAL STATUS LIKE 'Innodb_deadlocks'.",
        "Make transactions touch rows in the same order, keep them short and retry on error 1213.",
    ),
    "error_log_errors": (
        "warning",
        "errors",
        "Error-priority entries in the error log",
        "The server logged errors in the recent window.",
        "Run error_log and read the messages.",
        "Fix the cause named in the messages.",
    ),
    "error_log_critical": (
        "critical",
        "errors",
        "Serious errors in the MySQL error log",
        "System-priority entries (crash recovery, corruption, out of resources) were logged.",
        "Run error_log with min_priority='Error' and check the host and storage.",
        "Plan a restore or failover if corruption is confirmed.",
    ),
    "innodb_checkpoint_age": (
        "warning",
        "innodb",
        "InnoDB checkpoint age is close to the redo log capacity",
        "Writers stall when the redo log fills; critical above 90%.",
        "Run innodb_metrics and read the checkpoint age and redo capacity.",
        "Raise innodb_redo_log_capacity (or innodb_log_file_size); check innodb_io_capacity and "
        "storage latency.",
    ),
    "innodb_dirty_pages_over_max": (
        "warning",
        "innodb",
        "Dirty pages exceed innodb_max_dirty_pages_pct",
        "Flushing is behind the write load.",
        "Run innodb_metrics; SHOW GLOBAL STATUS LIKE 'Innodb_buffer_pool_pages_dirty'.",
        "Review innodb_io_capacity(_max), innodb_page_cleaners and storage latency.",
    ),
    "long_transactions": (
        "warning",
        "transactions",
        "Transactions open for more than 5 minutes",
        "Long transactions hold locks and block purge; critical when the oldest exceeds an hour.",
        "Run long_transactions and session_detail on the pid.",
        "Ask the owner to commit or roll back the session.",
    ),
    "history_list_length": (
        "warning",
        "transactions",
        "InnoDB history list is long",
        "Purge is behind (usually an old open transaction), which bloats undo and slows reads; "
        "critical above one million.",
        "Run innodb_metrics or innodb_status; long_transactions finds the oldest transaction.",
        "End the oldest transaction.",
    ),
    "lock_wait_cycle": (
        "warning",
        "locks",
        "Cycle in the lock wait graph",
        "Sessions wait on each other in a loop; InnoDB breaks it with a deadlock rollback.",
        "Run lock_waits and deadlock_analysis.",
        "Make transactions take locks in a consistent order.",
    ),
    "idle_transaction_blocking": (
        "critical",
        "locks",
        "Idle transaction is blocking other sessions",
        "A session in a transaction that runs nothing holds locks others wait for.",
        "Run lock_waits and session_detail on the blocking pid.",
        "Ask the owner to commit or roll back; the operator may KILL it if abandoned.",
    ),
    "row_lock_waits": (
        "warning",
        "locks",
        "Sessions waiting for row locks",
        "Sessions queue behind row locks; critical when the longest wait is a minute or more.",
        "Run lock_waits.",
        "End or fix the blocking transaction.",
    ),
    "ddl_blocking_sessions": (
        "critical",
        "locks",
        "Sessions queued behind DDL",
        "A DDL statement waits for or holds a metadata lock and sessions pile up behind it.",
        "Run ddl_progress and lock_waits.",
        "If the DDL waits on an older open transaction, ask its owner to commit; otherwise let "
        "the DDL finish.",
    ),
    "ddl_long_running": (
        "warning",
        "locks",
        "DDL has run for over an hour",
        "A long ALTER or index build can lock writes at its start and end.",
        "Run ddl_progress for the stage and a rough ETA.",
        "Plan for the table to stay locked for writes at the start and end of an online ALTER.",
    ),
    "blocking_root_fanout": (
        "warning",
        "locks",
        "One session is blocking several others",
        "A single root blocker holds the locks that a group of sessions wait for.",
        "Run lock_waits and session_detail on the root pid.",
        "Investigate the root session; end it only after checking what it is doing.",
    ),
    "metadata_lock_waits": (
        "warning",
        "locks",
        "DDL or statements waiting for a metadata lock",
        "Statements wait for a metadata lock held by an open transaction; critical after "
        "5 minutes.",
        "Run lock_waits and look for the GRANTED lock holder.",
        "End the session holding the granted lock (usually an open transaction).",
    ),
    # queries
    "query_no_index_used": (
        "warning",
        "queries",
        "Statement runs without a usable index",
        "A digest executes mostly without an index (full scans).",
        "Run query_review, then explain_digest on the digest.",
        "Add or adjust an index (index_advice suggests candidates) as a planned change.",
    ),
    "query_latency_regressed": (
        "warning",
        "queries",
        "Statement got at least 2x slower since the previous call",
        "Average latency per execution over the interval between two query_review or "
        "top_queries calls is at least twice the baseline average, with at least 20 "
        "executions in both. The baseline is the previous call in this server process.",
        "Run query_review again later and read the regression block; explain_digest on the "
        "digest shows the current plan.",
        "Compare the plan with an earlier one, check for a dropped index, stale statistics, "
        "a plan flip after an upgrade or data growth, then fix as a planned change.",
    ),
    "query_rows_examined_per_sent": (
        "warning",
        "queries",
        "Statement examines far more rows than it returns",
        "The statement reads many more rows than it sends back, wasting I/O and CPU.",
        "Run query_review and explain_digest on the digest.",
        "Add a selective index or rewrite the predicate.",
    ),
    "query_tmp_disk_tables": (
        "warning",
        "queries",
        "Statement spills temporary tables to disk",
        "Intermediate results exceed tmp_table_size or contain BLOB/TEXT columns.",
        "Run query_review; top_queries ordered by tmp_disk_tables.",
        "Reduce the intermediate result, or review tmp_table_size and max_heap_table_size.",
    ),
    "query_sort_merge_passes": (
        "info",
        "queries",
        "Statement sorts need merge passes",
        "Sorts spill to disk because sort_buffer_size is too small for the result.",
        "Run query_review for the digest.",
        "Support the ORDER BY with an index, or raise sort_buffer_size for the session.",
    ),
    "query_full_joins": (
        "warning",
        "queries",
        "Statement joins without an index on the joined table",
        "A joined table is read in full for every row of the previous table, so cost grows "
        "with the product of the table sizes.",
        "Run query_review, then explain_digest on the digest and look for access type ALL.",
        "Index the join column of the joined table; keep type and collation equal on both sides.",
    ),
    "query_errors": (
        "warning",
        "queries",
        "Statement fails often",
        "A digest returns errors on a notable share of its executions.",
        "Run query_review; error_log and the application logs show the messages.",
        "Fix the statement or the data it trips over.",
    ),
    "query_dominant_statement": (
        "info",
        "queries",
        "One statement dominates total latency",
        "A single digest accounts for most of the workload time.",
        "Run top_queries ordered by total_latency.",
        "Optimising this statement gives the largest gain; start with explain_digest.",
    ),
    "slow_log_disabled": (
        "info",
        "queries",
        "Slow query log is OFF or records almost nothing",
        "slow_query_log is OFF, or long_query_time is so high that few statements qualify.",
        "Run slow_log; SELECT @@slow_query_log, @@long_query_time, @@log_output.",
        "Set slow_query_log = ON, log_output = TABLE (or FILE,TABLE) and a long_query_time such "
        "as 1 in the server configuration.",
    ),
    "slow_log_examined_ratio": (
        "warning",
        "queries",
        "Slow statement examines many rows per row sent",
        "A grouped slow-log statement reads far more rows than it returns.",
        "Run slow_log and explain_digest on the matching digest from top_queries.",
        "Look for a missing index (index_advice).",
    ),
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
        "Writes reached the replica directly, so its executed set holds GTIDs the source lacks.",
        "Run replication_status and read the errant GTID set.",
        "If it must stay a replica, inject empty transactions with these GTIDs on the source; "
        "otherwise rebuild it.",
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
    # schema
    "fk_type_mismatch": (
        "warning",
        "schema",
        "Foreign key columns differ from the columns they reference",
        "Mismatched types or collations force implicit conversions and make FK changes fail.",
        "Run schema_review (fk_type_mismatch section) or table_detail on the table.",
        "Align the child column with the parent type and collation as a planned ALTER.",
    ),
    "table_stats_drift": (
        "warning",
        "schema",
        "Table statistics are far from the row estimate on a hot table",
        "Persisted InnoDB statistics (mysql.innodb_table_stats n_rows) differ strongly from "
        "TABLE_ROWS while the table is busy, so the optimizer plans with stale numbers.",
        "Run table_detail on the table: stats_freshness (rows_drift_pct, age_days, "
        "worst_drift_index, auto_recalc_effective, table_options) and io.operations.",
        "ANALYZE TABLE is a metadata-only write left to the operator; check "
        "innodb_stats_auto_recalc and the per-table STATS_* options.",
    ),
    "definer_missing": (
        "warning",
        "schema",
        "Stored objects have a definer account that does not exist",
        "Views, routines, triggers or events fail with error 1449 when run (critical when an "
        "object is in active use).",
        "Run schema_review (stored objects section).",
        "Recreate the missing account, or recreate the object with an existing definer.",
    ),
    "definer_superuser_sql_security_definer": (
        "warning",
        "schema",
        "SQL SECURITY DEFINER objects run with a SUPER account",
        "Callers get the privileges of the definer through these objects (info when the "
        "account is not exposed).",
        "Run schema_review (stored objects section).",
        "Use SQL SECURITY INVOKER, or a definer holding only the privileges the object needs.",
    ),
    "events_enabled_scheduler_off": (
        "warning",
        "schema",
        "Events are ENABLED but event_scheduler is OFF",
        "The events never run, which usually means a missed job.",
        "SELECT @@event_scheduler; schema_review.",
        "Enable event_scheduler in the server configuration, or disable the events on purpose.",
    ),
    # status and samples
    "status_connections_peak": (
        "warning",
        "connections",
        "Connection peak close to max_connections",
        "Max_used_connections is near the limit (critical at 95%).",
        "Run connection_summary and server_status.",
        "Find leaking or oversized pools before raising max_connections.",
    ),
    "status_buffer_pool_hit_ratio": (
        "warning",
        "innodb",
        "Low InnoDB buffer pool hit ratio",
        "Many reads go to disk (the counter includes warm-up).",
        "Run server_status and innodb_metrics.",
        "Compare innodb_buffer_pool_size with the working set.",
    ),
    "status_tmp_disk_tables": (
        "warning",
        "queries",
        "Many implicit temp tables spill to disk",
        "A large share of temporary tables is created on disk.",
        "Run query_review or top_queries ordered by tmp_disk_tables.",
        "Fix the statements responsible; review tmp_table_size and max_heap_table_size.",
    ),
    "status_aborted_connects": (
        "warning",
        "connections",
        "High share of aborted connection attempts",
        "Many connection attempts fail before authentication completes.",
        "Run client_activity and error_log.",
        "Look for bad credentials, network problems or health checks that open and drop sockets.",
    ),
    "status_select_full_join": (
        "info",
        "queries",
        "Joins without a usable index",
        "Select_full_join counts joins that scan a table fully for each row of another.",
        "Run query_review or top_queries ordered by no_index_used.",
        "Add the missing join index.",
    ),
    "status_innodb_log_waits": (
        "warning",
        "innodb",
        "Transactions waited for space in the InnoDB log buffer",
        "Innodb_log_waits counts waits for the log buffer to flush before redo could be written.",
        "SHOW GLOBAL STATUS LIKE 'Innodb_log_waits'; SELECT @@innodb_log_buffer_size.",
        "Raise innodb_log_buffer_size and size the redo log (innodb_redo_log_capacity or "
        "innodb_log_file_size) for the write rate.",
    ),
    "status_binlog_cache_spill": (
        "warning",
        "replication",
        "Transactions spill the binary log cache to temporary files",
        "Binlog_cache_disk_use (or Binlog_stmt_cache_disk_use) is a large share of the cache "
        "uses: transactions outgrow binlog_cache_size.",
        "SHOW GLOBAL STATUS LIKE 'Binlog%cache%'; SELECT @@binlog_cache_size.",
        "Raise binlog_cache_size (allocated per session) or split very large transactions.",
    ),
    "status_tmp_files_growth": (
        "info",
        "queries",
        "Temporary files are created at a high rate",
        "Created_tmp_files grows steadily: sorts, merges or binlog cache spills write to disk.",
        "SHOW GLOBAL STATUS LIKE 'Created_tmp%'; query_review for the statements responsible.",
        "Tune the offending sorts, review sort_buffer_size and put tmpdir on fast storage.",
    ),
    "status_dirty_pages": (
        "warning",
        "innodb",
        "Buffer pool mostly dirty pages",
        "Flushing may be falling behind the write load.",
        "Run innodb_metrics and server_status.",
        "Check redo log size and innodb_io_capacity.",
    ),
    "sample_counter_reset": (
        "info",
        "status",
        "Status counters were reset during the sample",
        "A counter went down between the two snapshots, so some rates are not valid.",
        "Run status_sample again.",
        "No action; rerun to get a clean interval.",
    ),
    "sample_buffer_pool_misses": (
        "warning",
        "innodb",
        "Buffer pool miss ratio is high right now",
        "During the sample many page reads missed the buffer pool.",
        "Run status_sample, then query_review for scans.",
        "Check whether the working set fits innodb_buffer_pool_size.",
    ),
    "sample_tmp_disk_tables": (
        "warning",
        "queries",
        "On-disk temporary tables are being created",
        "During the sample statements created temporary tables on disk.",
        "Run status_sample and query_review.",
        "Fix the statements responsible; review tmp_table_size and max_heap_table_size.",
    ),
    "sample_threads_running": (
        "warning",
        "connections",
        "Many threads are running at once",
        "Threads_running was high during the sample, usually a pile-up behind a lock or a slow "
        "query.",
        "Run processlist and lock_waits.",
        "Find and fix the blocker or the slow statement.",
    ),
    "sample_aborted_connects": (
        "warning",
        "connections",
        "Connection attempts are failing",
        "Aborted_connects grew during the sample.",
        "Run error_log and connection_summary.",
        "Check for wrong credentials, a port scanner, SSL errors or connect_timeout problems.",
    ),
    # upgrade
    "upgrade_native_password": (
        "warning",
        "upgrade",
        "Accounts use mysql_native_password",
        "The plugin is deprecated in 8.4 and removed in 9.0; accounts using it cannot log in "
        "after the upgrade unless it is re-enabled.",
        "Run upgrade_check and users.",
        "Move accounts to caching_sha2_password after checking client library support.",
    ),
    "upgrade_removed_variables": (
        "critical",
        "upgrade",
        "Configuration sets variables removed in the target version",
        "The server refuses to start when its configuration names a removed variable.",
        "Run upgrade_check and compare with the option file.",
        "Remove the variables from the configuration before upgrading.",
    ),
    "upgrade_deprecated_variables": (
        "info",
        "upgrade",
        "Configuration sets deprecated variables",
        "These variables still work but will be removed later.",
        "Run upgrade_check.",
        "Plan to replace them with their successors.",
    ),
    "upgrade_removed_sql_mode": (
        "critical",
        "upgrade",
        "sql_mode uses modes removed in the target version",
        "The server fails to start or sessions fail to set the mode.",
        "Run upgrade_check; SELECT @@global.sql_mode.",
        "Remove the modes from the global and application session settings.",
    ),
    "upgrade_utf8mb3": (
        "info",
        "upgrade",
        "Columns use the utf8mb3 character set",
        "utf8mb3 is deprecated; utf8mb4 is the default from 8.0.",
        "Run upgrade_check or schema_review.",
        "Plan a conversion to utf8mb4 as a separate, tested change.",
    ),
    "upgrade_deprecated_column_types": (
        "info",
        "upgrade",
        "Columns use deprecated types or attributes",
        "ZEROFILL, FLOAT(M,D) and integer display widths are deprecated.",
        "Run upgrade_check.",
        "Alter the columns as a planned change.",
    ),
    "upgrade_reserved_words": (
        "warning",
        "upgrade",
        "Identifiers collide with words reserved in the target version",
        "Statements that use these identifiers unquoted fail to parse after the upgrade.",
        "Run upgrade_check.",
        "Quote the identifiers with backticks in application SQL, or rename them.",
    ),
    "upgrade_non_innodb_partitions": (
        "critical",
        "upgrade",
        "Partitioned tables use an engine without native partitioning",
        "Only InnoDB supports partitioning in MySQL 8.0 and later; such tables block the upgrade.",
        "Run upgrade_check.",
        "Convert the tables to InnoDB or remove partitioning before upgrading.",
    ),
    "schema_scan_truncated": (
        "info",
        "schema",
        "A schema scan stopped at its row cap, so the review is incomplete",
        "A catalog scan (information_schema TABLES, COLUMNS, STATISTICS or PARTITIONS) returned "
        "as many rows as its cap, so tables beyond the cap were not reviewed.",
        "Run schema_review and read truncation: each entry has the cap and the real table count "
        "(SELECT COUNT(*) FROM information_schema.TABLES).",
        "Pass schema to scan one schema at a time, or raise MYSQL_SCHEMA_SCAN_LIMIT (1000 to "
        "1000000) in the server environment.",
    ),
    "capacity_top_table_dominates": (
        "info",
        "schema",
        "One table holds most of the data",
        "A single user table holds more than 60% of all user data bytes (and the instance holds "
        "at least 100 MiB), so its growth decides disk, backup and restore time.",
        "Run table_sizes with capacity=true and read capacity.tables[].share_of_data_pct.",
        "Set a retention policy for that table (archive or purge in small batches) or partition "
        "it by date so old data can be dropped cheaply.",
    ),
    "capacity_free_space_reclaimable": (
        "info",
        "schema",
        "Large tables hold reclaimable free space",
        "The largest tables hold at least 1 GiB (and 20%) of free space inside their files, "
        "left by deletes and updates.",
        "Run table_sizes with capacity=true (fresh_stats=true on MySQL 8) and read "
        "capacity.reclaimable_bytes and each table's free_bytes.",
        "In a quiet window run OPTIMIZE TABLE on the largest of them; it needs about the table "
        "size in free disk, and space returns to the filesystem only with file-per-table.",
    ),
    "optimizer_flag_disabled": (
        "warning",
        "performance",
        "Optimizer strategies that are on by default are switched off",
        "optimizer_switch has index_merge, mrr or hash_join (MariaDB: index_merge, "
        "index_condition_pushdown or rowid_filter) set to off although they default to on, so "
        "queries lose access paths.",
        "SELECT @@GLOBAL.optimizer_switch.",
        "Restore the default in the configuration file; use SET_VAR or a session setting for "
        "the one query the workaround was for.",
    ),
    "mariadb_optimizer_non_default": (
        "info",
        "configuration",
        "MariaDB optimizer_switch flags differ from the default",
        "Some MariaDB optimizer_switch flags were changed from their default; old tuning "
        "often hurts after an upgrade.",
        "SELECT @@GLOBAL.optimizer_switch.",
        "Confirm each flag is deliberate and remove the ones that are not.",
    ),
    "use_invisible_indexes_global": (
        "warning",
        "configuration",
        "use_invisible_indexes is ON for every session",
        "Invisible indexes are used by every session, so making an index invisible to test a "
        "drop shows nothing.",
        "SELECT @@GLOBAL.optimizer_switch.",
        "Remove use_invisible_indexes=on from the global value; enable it per session or with "
        "SET_VAR when testing.",
    ),
    "derived_merge_off": (
        "warning",
        "performance",
        "derived_merge is switched off",
        "Views and derived tables are always materialised, so filters are not pushed in and "
        "large temporary tables are written.",
        "SELECT @@GLOBAL.optimizer_switch.",
        "Restore derived_merge=on in the configuration file; use a NO_MERGE hint per query "
        "where needed.",
    ),
    "thread_pool_size_tiny": (
        "warning",
        "performance",
        "The MariaDB thread pool has only a few groups",
        "With thread_handling = pool-of-threads each group runs one statement at a time, so a "
        "tiny thread_pool_size caps parallelism below the CPU count.",
        "SELECT @@thread_handling, @@thread_pool_size; compare with nproc on the host.",
        "Set thread_pool_size to the core count (the default) unless the limit is deliberate.",
    ),
    "thread_pool_size_suspect": (
        "info",
        "performance",
        "thread_pool_size looks unrelated to the CPU count",
        "Percona Server or MySQL Enterprise thread_pool_size is 1 or above 64; the CPU count "
        "is not visible from SQL, so this is a plausibility check.",
        "SELECT @@thread_pool_size; compare with nproc on the host.",
        "Aim for about one group per core.",
    ),
    "max_connections_over_pool_threads": (
        "info",
        "performance",
        "max_connections is far above thread_pool_max_threads",
        "Once the pool reaches thread_pool_max_threads, statements queue while connections "
        "are still accepted, which looks like a hang.",
        "SELECT @@max_connections, @@thread_pool_max_threads.",
        "Make the two limits agree: lower max_connections or raise thread_pool_max_threads.",
    ),
    "transaction_rollback_ratio_high": (
        "warning",
        "transactions",
        "A high share of transactions end in ROLLBACK",
        "At least 20% of the transactions since startup (minimum 1000) ended in ROLLBACK: "
        "deadlock retries, lock wait timeouts or application errors.",
        "SHOW GLOBAL STATUS WHERE Variable_name IN ('Com_commit', 'Com_rollback', "
        "'Innodb_deadlocks', 'Innodb_row_lock_waits').",
        "Find what aborts the work (deadlock analysis, error log, application retries) and fix "
        "the cause; rolled back work still costs undo and lock time.",
    ),
    "xa_prepared_long": (
        "warning",
        "transactions",
        "XA transactions have been PREPARED for a long time",
        "A PREPARED XA branch keeps its locks and blocks purge until the transaction manager "
        "resolves it, and it survives a restart.",
        "SELECT THREAD_ID, XA_STATE, TIMER_WAIT FROM performance_schema."
        "events_transactions_current WHERE XA_STATE = 'PREPARED'; or XA RECOVER.",
        "Find the owning transaction manager; once the global transaction is known to be "
        "finished, the operator resolves the branch with XA COMMIT or XA ROLLBACK.",
    ),
    "audit_plugin_missing": (
        "info",
        "security",
        "No audit plugin while remote superuser accounts exist",
        "Accounts with SUPER can connect from outside localhost and no audit plugin or "
        "component is active (info for 1 to 2 accounts, warning from 3).",
        "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS WHERE PLUGIN_NAME "
        "LIKE '%audit%'.",
        "Install the audit plugin for your flavor following its manual, or restrict the "
        "superuser accounts to localhost.",
    ),
    "password_validation_missing": (
        "info",
        "security",
        "No password validation is active",
        "No validate_password component or plugin (MariaDB: simple_password_check or "
        "cracklib_password_check) is active, so password strength is not checked.",
        "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS.",
        "Enable the validation component or plugin for your version following the manual.",
    ),
    "version_eol": (
        "warning",
        "configuration",
        "Server series is end of life",
        "The MySQL series (5.7, 8.0) or MariaDB series (10.5 and older, 10.7-10.10) no longer "
        "receives security fixes.",
        "server_info reports support_status; compare version with the vendor lifecycle page.",
        "Upgrade to a supported LTS series (MySQL 8.4, MariaDB 10.6, 10.11, 11.4 or 11.8); "
        "run upgrade_check first on MySQL.",
    ),
    "version_innovation": (
        "info",
        "configuration",
        "Server runs an innovation or short-term series",
        "MySQL 9.x innovation releases and MariaDB short-term 11.x series are supported only "
        "until the next release.",
        "server_info reports support_status = innovation.",
        "Prefer the LTS series for long-lived production, or plan to upgrade with every release.",
    ),
    "replica_relay_space_high": (
        "warning",
        "replication",
        "Relay log space is high",
        "Relay_Log_Space is at least 80% of relay_log_space_limit (95% is critical), or above "
        "10 GiB when the limit is 0. The I/O thread pauses at the limit and a stalled SQL "
        "thread can fill the disk.",
        "replication_status returns a relay block per channel: relay_log_space, "
        "relay_log_space_pct and sql_behind_bytes (Read_Source_Log_Pos minus Exec_Source_Log_Pos "
        "on the same file).",
        "Find why the SQL thread is slow (applier errors, long transactions on the replica) "
        "or raise relay_log_space_limit as the operator after checking disk space.",
    ),
    "replica_relay_purge_off": (
        "warning",
        "replication",
        "relay_log_purge is OFF on a replica",
        "Relay logs are kept after they are applied, so they grow until deleted by hand.",
        "SHOW GLOBAL VARIABLES LIKE 'relay_log_purge'.",
        "Set relay_log_purge to ON unless an external tool purges relay logs.",
    ),
    "plugin_deprecated": (
        "info",
        "configuration",
        "Deprecated plugin still active",
        "mysql_native_password is still active on 8.4 (removed in 9.0), or MariaDB still "
        "loads mysql_old_password or the query cache plugin.",
        "SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS.",
        "Move accounts to caching_sha2_password (MySQL) or ed25519/unix_socket (MariaDB) and "
        "stop loading the plugin once nothing depends on it.",
    ),
    "plugin_not_active": (
        "warning",
        "configuration",
        "Loaded plugins are not ACTIVE",
        "A plugin loaded from a library has a status other than ACTIVE (DISABLED, DELETED, "
        "INACTIVE), so it does not do its job.",
        "SELECT PLUGIN_NAME, PLUGIN_STATUS, LOAD_OPTION FROM information_schema.PLUGINS WHERE "
        "PLUGIN_LIBRARY IS NOT NULL AND PLUGIN_STATUS <> 'ACTIVE'.",
        "Read the startup error log for the initialisation failure, or remove the plugin from "
        "the configuration if it is not needed.",
    ),
    # connection saturation and thread cache (health_check, server_status)
    "conn_headroom_low": (
        "warning",
        "connections",
        "Few free connection slots left",
        "Threads_connected is at least 80% of max_connections (critical from 95%), so a burst "
        "of new clients is refused with 'Too many connections'.",
        "SHOW GLOBAL STATUS LIKE 'Threads_connected'; SELECT @@max_connections; server_status "
        "reports the ratio under connection_saturation.",
        "Find idle or leaking clients with connection_summary, shorten wait_timeout or pool "
        "sizes, then raise max_connections only with memory headroom. A server-side thread pool "
        "is thread_handling = pool-of-threads on MariaDB; on MySQL 8 it exists only in "
        "Enterprise Edition and Percona Server.",
    ),
    "conn_max_used_ratio_high": (
        "info",
        "connections",
        "Connection peak has used most of max_connections",
        "Max_used_connections reached 70% to 85% of max_connections since the last restart "
        "(from 85% status_connections_peak reports it). MySQL 8.0+ also records when in "
        "Max_used_connections_time.",
        "SHOW GLOBAL STATUS LIKE 'Max_used_connections%'; SELECT @@max_connections.",
        "Check whether the peak is a recurring burst (pool warm-up, deploys) and size "
        "max_connections for the real peak plus headroom.",
    ),
    "thread_cache_miss_high": (
        "warning",
        "connections",
        "Most new connections need a freshly created thread",
        "Threads_created is at least 10% of Connections over 1000 or more connections, so the "
        "thread cache hit ratio is under 90% (config_review thread_cache_small warns from 1%). "
        "Not raised with MariaDB thread_handling = pool-of-threads.",
        "SHOW GLOBAL STATUS LIKE 'Threads_created'; SHOW GLOBAL STATUS LIKE 'Connections'; "
        "SELECT @@thread_cache_size.",
        "Raise thread_cache_size toward the usual concurrent client count (up to about 100) or "
        "reuse connections with a pool.",
    ),
    "conn_errors_max_connections": (
        "warning",
        "connections",
        "Connections were refused because max_connections was reached",
        "Connection_errors_max_connections is above 0: clients received 'Too many "
        "connections'. Critical from 100 refusals or 1% of attempts.",
        "SHOW GLOBAL STATUS LIKE 'Connection_errors%'.",
        "Find the heaviest clients with client_activity, cap pool sizes, then raise "
        "max_connections only with memory headroom.",
    ),
    # engine and row-format review (schema_review, health_check sections=['engine_review'])
    "schema_non_innodb_user_tables": (
        "warning",
        "schema",
        "User tables use a non-transactional engine",
        "MyISAM, Aria, MEMORY, ARCHIVE or CSV tables exist outside the system schemas. They "
        "have no crash recovery and MyISAM and Aria lock the whole table on writes (warning; "
        "MEMORY, ARCHIVE and CSV alone are info). Aria in system schemas is not reported.",
        "SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE FROM information_schema.TABLES WHERE ENGINE "
        "IN ('MyISAM','Aria','MEMORY','ARCHIVE','CSV'); schema_review lists them all.",
        "Plan a move to InnoDB per table with ALTER TABLE ... ENGINE=InnoDB, rehearsed on a "
        "replica (ddl_advice operation optimize explains the rebuild cost).",
    ),
    "encryption_default_off_with_keyring": (
        "info",
        "security",
        "A keyring is loaded but new tables are not encrypted by default",
        "default_table_encryption (MySQL 8.0.16+) or innodb_encrypt_tables (MariaDB) is OFF "
        "while a keyring or key management plugin is loaded. A policy choice, never critical.",
        "SHOW GLOBAL VARIABLES LIKE 'default_table_encryption'; SHOW PLUGINS.",
        "If policy requires encryption at rest, turn the default on in the server config; "
        "existing tables stay unencrypted until rebuilt.",
    ),
    "encryption_logs_unencrypted": (
        "info",
        "security",
        "Encryption at rest is in use but server logs are not encrypted",
        "A keyring is loaded or encrypted tables exist, yet binlog_encryption, "
        "innodb_redo_log_encrypt, innodb_undo_log_encrypt (MySQL 8.0+) or innodb_encrypt_log, "
        "encrypt_binlog (MariaDB) is OFF. Warning when encrypted tables exist, info otherwise.",
        "SHOW GLOBAL VARIABLES LIKE '%encrypt%'; config_review shows encryption_at_rest.",
        "Enable the log encryption variables as a planned change once the keyring works; some "
        "need a restart.",
    ),
    "encryption_keyring_missing": (
        "warning",
        "security",
        "Encrypted tables exist but no keyring or key management plugin is loaded",
        "Encrypted tables or tablespaces were counted, and the plugin and component inventory "
        "shows no keyring or key management plugin to supply the keys.",
        "SHOW PLUGINS; SELECT component_urn FROM mysql.component (MySQL 8.0+); config_review "
        "reports the count under encryption_at_rest.",
        "Load the keyring plugin or component in the server config before the next restart "
        "and back up the keys with the data.",
    ),
    "encryption_key_in_file": (
        "info",
        "security",
        "Encryption keys are kept in a file on the database host",
        "keyring_file, keyring_encrypted_file, component_keyring_file or file_key_management "
        "keeps keys in a file next to the data.",
        "SHOW PLUGINS; SELECT component_urn FROM mysql.component.",
        "Store the key file apart from the data directory with tight permissions and backups, "
        "or move to a key server provider.",
    ),
    "tls_cert_expired": (
        "critical",
        "security",
        "The server TLS certificate has expired",
        "Ssl_server_not_after is in the past, so clients that verify the certificate fail to "
        "connect and the rest get no authenticated encryption.",
        "SHOW GLOBAL STATUS LIKE 'Ssl_server_not%'; compare Ssl_server_not_after with today.",
        "Issue a new certificate and install it through ssl_cert, ssl_key and ssl_ca in the "
        "server config (or the parameter group on a managed service), then restart or reload TLS.",
    ),
    "tls_cert_expiring": (
        "warning",
        "security",
        "The server TLS certificate expires soon",
        "Ssl_server_not_after is within the warning window (30 days by default, key "
        "tls_cert_expiry_warn_days in MYSQL_FINDINGS_FILE).",
        "SHOW GLOBAL STATUS LIKE 'Ssl_server_not%'; the finding states the days left.",
        "Renew the certificate before it expires and install it through the server config (or "
        "the parameter group on a managed service).",
    ),
    "tls_legacy_protocols": (
        "warning",
        "security",
        "Legacy TLS protocol versions are enabled",
        "tls_version still lists TLSv1 or TLSv1.1, which are deprecated and weak. MySQL 5.7 and "
        "MariaDB 10.6 defaults include them.",
        "SHOW GLOBAL VARIABLES LIKE 'tls_version'.",
        "Limit tls_version to TLSv1.2,TLSv1.3 in the server config after checking that no old "
        "client library needs TLS 1.0 or 1.1; the change needs a restart.",
    ),
    "tls_not_configured": (
        "info",
        "security",
        "TLS is not configured on a network-facing server",
        "have_ssl is DISABLED, or ssl_cipher and Ssl_server_not_after are empty, while the "
        "server listens beyond loopback, so traffic and passwords on the wire are clear text.",
        "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('have_ssl','ssl_cipher','bind_address').",
        "Provide ssl_cert, ssl_key and ssl_ca in the server config and restart; then consider "
        "require_secure_transport = ON once every client uses TLS.",
    ),
    "gtid_executed_table_bloat": (
        "warning",
        "replication",
        "mysql.gtid_executed is large and not being compressed",
        "The table has more rows than expected (InnoDB estimate) while "
        "gtid_executed_compression_period is 0 and the server writes it per transaction "
        "(binary log or log_replica_updates off), so it grows without bound.",
        "replication_status, gtid_housekeeping block: rows_estimate, size_bytes and "
        "compression_period.",
        "Set gtid_executed_compression_period to a positive value in the server config, or "
        "enable the binary log with log_replica_updates on the replica.",
    ),
    "clone_failed": (
        "warning",
        "replication",
        "The latest clone operation failed",
        "performance_schema.clone_status shows STATE Failed for the most recent clone within "
        "the last day (MySQL 8.0.17+ only).",
        "replication_status, clone block: state, error_no, error_message and age_hours.",
        "Read the clone error in the donor and recipient error logs, fix the cause and run the "
        "clone again; do not start the recipient from a half-cloned data directory.",
    ),
    "tz_tables_not_loaded": (
        "info",
        "config",
        "Time zone tables are not loaded",
        "mysql.time_zone_name is empty, so named time zones in SET time_zone and CONVERT_TZ "
        "fail or return NULL; numeric offsets still work.",
        "config_review, session_defaults block: time_zone_tables.count (needs SELECT on "
        "mysql.time_zone_name).",
        "Load the zoneinfo data once with mysql_tzinfo_to_sql (mariadb-tzinfo-to-sql on "
        "MariaDB) run by the operator, or use numeric offsets in the applications.",
    ),
    "sql_mode_weak": (
        "warning",
        "correctness",
        "sql_mode lacks ONLY_FULL_GROUP_BY on a primary",
        "On a MySQL 5.7.5+ primary the sql_mode does not include ONLY_FULL_GROUP_BY, so "
        "GROUP BY queries can return arbitrary values for non-grouped columns. A missing "
        "STRICT mode is reported as sql_mode_not_strict.",
        "SELECT @@GLOBAL.sql_mode.",
        "Add ONLY_FULL_GROUP_BY to sql_mode in the server config after fixing queries that "
        "rely on the loose behavior.",
    ),
    "sql_mode_divergent": (
        "warning",
        "replication",
        "sql_mode differs between source and replica",
        "A statement valid on the source can fail or behave differently on the replica when "
        "the sql_mode values differ, which stops or silently skews replication.",
        "Run config_drift for the source and replica targets; the sql_mode difference is "
        "marked highlight.",
        "Align sql_mode through the server config on both sides after deciding which value is "
        "intended, and restart or set it at runtime as the operator.",
    ),
    "charset_server_non_default": (
        "info",
        "config",
        "Server character set or collation differs from the default",
        "character_set_server or collation_server is not the flavor default (MySQL 8.0+: "
        "utf8mb4 / utf8mb4_0900_ai_ci; MariaDB 11.6+: utf8mb4 / utf8mb4_uca1400_ai_ci). "
        "Mixed defaults cause collation mismatch errors in joins and replication.",
        "SHOW GLOBAL VARIABLES WHERE Variable_name IN ('character_set_server','collation_server').",
        "Set character_set_server and collation_server to the default in the server config if "
        "the difference is not deliberate; existing tables keep their own collation.",
    ),
    "osc_orphan_shadow_table": (
        "warning",
        "schema",
        "Leftover online-schema-change shadow tables",
        "Tables named _<t>_gho, _<t>_ghc, _<t>_del (gh-ost) or _<t>_new, _<t>_old "
        "(pt-online-schema-change) exist. They are copies left by an aborted or finished "
        "migration and hold disk space; the same names also appear while a migration runs.",
        "SELECT TABLE_SCHEMA, TABLE_NAME FROM information_schema.TABLES WHERE TABLE_NAME "
        "REGEXP '^_.+_(gho|ghc|del|new|old)$'; confirm no migration runs with ddl_progress.",
        "Verify no migration is running via ddl_progress and the processlist, then drop the "
        "tables as a planned change; DROP needs an exclusive metadata lock, so mind long "
        "transactions on the table and set a short lock_wait_timeout.",
    ),
    "osc_orphan_triggers": (
        "critical",
        "schema",
        "Leftover pt-online-schema-change triggers on a live table",
        "Triggers named pt_osc_<schema>_<table>_ins, _upd or _del are still attached to a "
        "live table. Each write also goes to the copy table, and fails if the copy is gone.",
        "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_TABLE FROM "
        "information_schema.TRIGGERS WHERE TRIGGER_NAME REGEXP '^pt_osc_.+_(ins|upd|del)$'.",
        "Verify no migration is running via ddl_progress and the processlist, then drop the "
        "triggers as a planned change; DROP TRIGGER needs an exclusive metadata lock on the "
        "table, so mind long transactions and set a short lock_wait_timeout.",
    ),
    "schema_old_row_format": (
        "info",
        "schema",
        "InnoDB tables use the REDUNDANT or COMPACT row format",
        "Both are legacy formats (MySQL 8.0+ and MariaDB 10.2+ default to DYNAMIC). They keep "
        "long column prefixes on the page and limit index key length.",
        "SELECT TABLE_SCHEMA, TABLE_NAME, ROW_FORMAT FROM information_schema.TABLES WHERE "
        "ENGINE = 'InnoDB' AND ROW_FORMAT IN ('Redundant','Compact').",
        "Switch with ALTER TABLE ... ROW_FORMAT=DYNAMIC as a planned operator change; it "
        "rebuilds the table, so rehearse it on a replica first.",
    ),
    "schema_myisam_with_replication": (
        "warning",
        "schema",
        "Non-transactional tables are written through the binary log",
        "The binary log is on and non-transactional tables exist. Their changes are not rolled "
        "back with a failed transaction and are not crash-safe, so a replica can diverge. "
        "read_only on suggests this server is a replica.",
        "SELECT @@log_bin, @@binlog_format; schema_review lists the tables.",
        "Move tables that take writes to InnoDB; keep MEMORY tables only for data that may be "
        "lost.",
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

CATALOG: dict[str, dict[str, str]] = {}
for _code, (_sev, _cat, _title, _means, _verify, _fix) in _RAW.items():
    if _sev not in SEVERITIES:
        raise ValueError(f"{_code}: unknown severity {_sev!r}")
    CATALOG[_code] = {
        "code": _code,
        "title": _title,
        "default_severity": _sev,
        "category": _cat,
        "meaning": _means,
        "verify": _verify,
        "remediation": _fix,
    }

_DRIFT = re.compile(r"^config_drift_[a-z0-9_]+$")


def _resolve(code: str) -> str | None:
    key = code.strip().lower()
    base = key.split(":", 1)[0]  # health_check query findings carry ":<digest prefix>"
    if base in CATALOG:
        return base
    if _DRIFT.match(base):
        return "config_drift_<variable>"
    return None


def known_code(code: str) -> bool:
    """True when ``code`` is a catalog finding code (or a config_drift_<variable> code)."""
    return _resolve(code) is not None and ":" not in code


def closest_codes(code: str, limit: int = 5) -> list[str]:
    key = code.strip().lower().split(":", 1)[0]
    found = difflib.get_close_matches(key, list(CATALOG), n=limit, cutoff=0.5)
    if len(found) < limit and len(key) >= 3:
        found += [c for c in sorted(CATALOG) if key in c and c not in found][: limit - len(found)]
    return found[:limit]


def explain(code: str) -> dict[str, Any]:
    """The catalog entry for ``code``, or ``found: false`` with the closest known codes."""
    resolved = _resolve(code)
    if resolved is None:
        return {
            "found": False,
            "code": code,
            "reason": "unknown finding code",
            "closest": closest_codes(code),
            "total_codes": len(CATALOG),
        }
    return {"found": True, **CATALOG[resolved]}


def all_entries() -> list[dict[str, str]]:
    return [CATALOG[c] for c in sorted(CATALOG)]
