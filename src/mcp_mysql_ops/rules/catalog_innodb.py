"""Finding catalog entries: InnoDB, locks, transactions, engine and row-format findings.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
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
        "(binary log or log_replica_updates off), so it grows without bound. Only before MySQL "
        "8.0.23: later versions compress the table in a background thread.",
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
}
