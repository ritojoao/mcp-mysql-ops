"""Finding catalog entries: configuration and upgrade findings. Pure data; no I/O.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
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
        "optimizer_switch has index_merge, mrr, block_nested_loop (8.0.20+) or hash_join (8.0.18 "
        "only) (MariaDB: index_merge, index_condition_pushdown or rowid_filter) set to off "
        "although they default to on, so queries lose access paths.",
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
        "For an authentication plugin, move accounts to caching_sha2_password (MySQL) or "
        "ed25519/unix_socket (MariaDB). Stop loading the plugin once nothing depends on it (for "
        "the query cache plugin: no monitoring reads information_schema.QUERY_CACHE_INFO).",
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
}
