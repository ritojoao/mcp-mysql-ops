# mcp-mysql-ops

Read-only [MCP](https://modelcontextprotocol.io) server for MySQL and MariaDB operations and monitoring,
built on [FastMCP](https://github.com/jlowin/fastmcp). It lets an assistant look at what a database server
is doing (sessions, locks, slow statements, replication, storage, configuration) without being able to change it.

Supported servers: MySQL 5.7, 8.0, 8.4 and MariaDB 10.6+ (tested in CI against
`mysql:5.7`, `mysql:8.0`, `mysql:8.4`, `mariadb:10.6`, `mariadb:11.4`, `mariadb:11.8`).

## Tools

| Tool | What it returns |
| --- | --- |
| `list_targets` | Configured database targets: `name`, `host` or `socket`, `port`, `user`, `database` and `tls` mode. `default` is the instance configured through `MYSQL_HOST` and friends; the others come from `MYSQL_TARGETS_FILE` (see Multiple instances). Never returns passwords or password-file contents. Every other tool takes an optional `target` (a name from this list); an unknown name fails with the valid names |
| `health_check` | **Start here.** One ranked report (`overall` ok/warning/critical): status counters, configuration, replication health, long transactions and history list length, row and metadata lock waits, risky accounts, InnoDB checkpoint age and dirty pages. Checks the account cannot run are listed in `skipped_checks` instead of failing the report. Sections run cheapest first (status, config, replication, transactions, locks, DDL, then accounts, error log, `query_review` and `client_activity`) under a time budget (`MYSQL_HEALTH_BUDGET_SECONDS`, default 20): once it is spent no further section starts, each is listed in `skipped_checks` with reason `time budget exhausted`, and `budget_exhausted` is `true`. `timings` gives `elapsed_ms` per section that ran. Also warns when a DDL has run over 1 hour and is critical when 5 or more sessions queue behind a DDL (`ddl_progress`). Optional `min_severity` (`info` default, `warning` or `critical`) drops lower findings from `findings` while `counts_by_severity` and `overall` still cover all of them. Optional `sections` (list of the `timings` keys: `status`, `variables`, `replication`, `innodb`, `long_transactions`, `lock_waits`, `ddl_progress`, `deadlock`, `cluster`, `users`, `access`, `user_data_size`, `error_log`, `query_review`, `schema_columns`, `clients`, `slow_log`) runs only those; the rest are not executed and appear in `skipped_checks` with reason `not requested` (`innodb` also needs `status` and `variables`). Unknown names fail with the list of valid ones. Section `schema_columns` adds the warning `fk_type_mismatch` for foreign keys whose child and parent column differ in type, signedness, length or collation Section `schema_objects` runs the stored-object definer audit (`definer_missing`, `definer_superuser_sql_security_definer`, `events_enabled_scheduler_off`). |
| `fleet_overview` | `health_check` summary across every configured target (`list_targets`), worst first. Optional `sections` (as in `health_check`), `min_severity` (default `warning`) and `max_findings_per_target` (default 5). Per target: `name`, `endpoint` (`host:port` or socket path; never the user or a password), `version`, `flavor`, `overall`, `counts_by_severity`, the top findings (`id`, `severity`, `area`, `title`), `findings_not_shown`, `skipped_checks` (count) and `elapsed_ms`. At most 4 targets run at once, each under the `health_check` section budget (`MYSQL_HEALTH_BUDGET_SECONDS`); the whole call stops waiting after that budget times the number of waves of 4 targets, plus the connect timeout. A target that cannot connect, fails authentication or does not finish becomes `status` `unreachable` with the same actionable `hint` as every other tool and never fails the call. Targets are ordered unreachable, critical, warning, ok (then by name); `totals` counts targets per outcome and `counts_by_severity` sums the findings. Takes no `target` argument |
| `config_drift` | Global variables whose values differ between targets (`targets`, default all; `pattern`, a `SHOW GLOBAL VARIABLES LIKE` pattern, default `%`), for a source against its replicas or between cluster members. Returns only the differing variables with the value per target in `differences`. Instance identity and volatile variables are ignored by a fixed list (`server_id`, `server_uuid`, `hostname`, `report_host`, `port`, `socket`, `pid_file`, paths under the datadir, `gtid_executed`/`gtid_purged`, `gtid_binlog_pos`/`gtid_slave_pos`/`gtid_current_pos`, `log_error`, general and slow log files, timestamp values); only variables present on every compared target are compared (`not_on_all_targets_count` counts the rest). `read_only` / `super_read_only` that differ because the read-only target is a replica are `kind` `expected`, everything else `drift`. Findings: warning for drift in `binlog_format`, `binlog_row_image`, `gtid_mode`, `enforce_gtid_consistency`, `sync_binlog`, `innodb_flush_log_at_trx_commit`, `sql_mode`, `character_set_server`, `collation_server`, `lower_case_table_names`, `transaction_isolation` or a replica `max_allowed_packet` below the source's; one info finding for the others. Values of secret-looking variables are shown as `<redacted>`. An unreachable target is listed in `skipped_checks`. Takes no `target` argument |
| `config_review` | Rule-based findings over global variables (durability, binlog retention, slow log, `performance_schema`, TLS, `sql_mode`, buffer pool and redo size...), aware of MySQL vs MariaDB and the version. Also role-aware replication/HA rules (replica = `SHOW REPLICA STATUS` returns rows, MariaDB `SHOW ALL REPLICAS STATUS`; source = `log_bin` ON and `SHOW REPLICAS` not empty): replica with `read_only`/`super_read_only` OFF (warning), `relay_log_recovery` OFF (warning), `binlog_format` not ROW on a replica or source (warning), MySQL `gtid_mode` not ON while replicating (info), `log_replica_updates`/`log_slave_updates` OFF on a replica (info), MySQL `replica_parallel_workers` > 1 with `replica_preserve_commit_order` OFF (warning), `binlog_row_image=FULL` on a source above 100 writes/s (info). Nothing fires on a standalone server; an unreadable role is listed in `skipped_checks`. Returns `role`, `findings`, `counts_by_severity`, `checked_rules`, `skipped_checks` Cache sizing and security rules: `table_open_cache_small`, `table_definition_cache_small`, `thread_cache_small` (status counters over uptime, skipped under 10 min of uptime), `open_files_limit_low`, `query_cache_enabled` (5.7 and MariaDB only), `local_infile_on`, `skip_name_resolve_off`, `secure_file_priv_empty`, `innodb_file_per_table_off` and `transaction_isolation_non_default` (info). A rule whose variable is missing on the server (for example the query cache on MySQL 8.0) is skipped, not reported as passed; no new SQL, only more names in the variable and status lists. |
| `server_info` | Flavor, version, uptime, data size, feature detection, and `platform` (managed service detected from variables: RDS, Aurora, Cloud SQL, Azure; see [Managed services](#managed-services)) |
| `server_status` | Key counters with derived ratios (buffer pool hit rate, connection usage) and findings; optional `pattern` filter |
| `processlist` | Sessions with state, time and truncated query; optional `user`, `db`, `command` equality filters, minimum time |
| `connection_summary` | Connections grouped by user/host/db/state, plus thread counters |
| `client_activity` | Connections and connect errors per account and host (`limit`, default 20): `performance_schema.accounts` (current/total connections, share of open connections), `performance_schema.host_cache` (connect, blocked and authentication errors, first/last error, distance to `max_connect_errors`), `status_by_account` (MySQL 5.7.6+ only) and the global `Aborted_connects` / `Connection_errors_*` counters. Each source that is missing, not permitted or disabled (`performance_schema` OFF) is listed in `skipped_checks`. Host names are sensitive, so the tool is in the `sensitive` group. `health_check` runs it last (section `clients`): critical when a host is blocked, warning within 20% of `max_connect_errors`, info when one account holds over 50% of at least 10 open connections |
| `long_transactions` | Open InnoDB transactions older than `min_seconds` |
| `lock_waits` | Row lock waits (blocking / waiting pid and query), metadata lock waits and a `blocking_tree`: root blockers (blocking pids that are not themselves waiting) with `user@host`, command, `idle_seconds`, `trx_age_seconds`, direct and transitive `waiter_count`, longest wait and tables; a root with no statement whose processlist command is `Sleep` is `idle_in_trx`. Wait cycles are reported defensively. `health_check` raises a critical `idle_transaction_blocking` finding naming the pid and waiter count, and a warning when one root blocks 5 or more sessions; the suggested action is text only (nothing is killed) |
| `session_detail` | One-thread drill-down for a `pid` (integer > 0, bind parameter only): processlist row, `performance_schema` thread, current statement and last 10 statements (rows examined, `no_index_used`, tmp tables, timer), current wait, open InnoDB transaction (age, rows locked/modified, isolation), locks held per table/index/mode (`data_locks` on MySQL 8+; `INNODB_LOCKS` on 5.7/MariaDB lists only locks involved in a wait), metadata locks granted and pending, top 5 memory events and client program from `session_connect_attrs`. Each section is `{"available": false, "reason": ...}` when its table is missing, its consumer is disabled or `performance_schema` is OFF; an unknown pid returns `{"found": false}`. Never runs `KILL` |
| `table_detail` | One table in depth for `schema` and `table` (bind parameters, checked against `information_schema.TABLES`; unknown table returns `{"found": false}`): engine, row format, collation, row estimate, data/index/free bytes, fragmentation %, create/update time; columns with AUTO_INCREMENT usage; indexes with cardinality, selectivity, size (`mysql.innodb_index_stats`) and reads/writes since start (`unused_candidate` follows `unused_indexes`: non-unique, never read, never PRIMARY); foreign keys outgoing and incoming; trigger count; partitions summary with findings; InnoDB statistics age; table I/O and lock wait summaries; the top 5 digests whose text mentions the backtick-quoted table name (matched in Python over the 5000 slowest); optimizer histograms (`histograms` section plus a `histogram` entry on each histogrammed column: type, buckets, last update, sampling rate; MySQL 8.0+ `information_schema.COLUMN_STATISTICS`, MariaDB `mysql.column_stats`, which has no build time; MySQL 5.7 issues no query and the reason lands in `skipped_checks`); table-scoped `schema_review` findings. Unreadable sections come back as `{"available": false, "reason": ...}` |
| `top_queries` | Statement digests from `performance_schema`, ordered by total/avg latency, exec count, rows examined... On MySQL 8.0+ each digest also has `p95_ms` / `p99_ms` (`QUANTILE_95` / `QUANTILE_99`); on MariaDB and 5.7 they are absent and `quantiles_note` says so. Cumulative since restart or truncate: use `workload_sample` for the last seconds |
| `query_review` | Ranked workload findings per statement digest (no index, rows examined per row sent, disk temp tables, sort merges, error rate, dominant statement); each finding carries a digest for `explain_digest`. Needs `performance_schema` |
| `error_log` | Recent entries from `performance_schema.error_log` (MySQL 8.0.22+) with counts by priority and top error codes; unavailable on MariaDB and 5.7 |
| `status_sample` | Two `SHOW GLOBAL STATUS` snapshots `interval_seconds` apart (1-30, default 10; the call blocks that long): per-second rates for the main counters, the interval buffer pool miss ratio and the `Threads_running` / `Threads_connected` gauges. Counter resets are reported in `counter_resets`, never as negative rates |
| `slow_log` | Recent statements from `mysql.slow_log`, newest first, plus the same rows grouped by statement text (literals replaced): `count`, `total_query_time_s`, `max_query_time_s`, `rows_examined`, `rows_sent`, `examined_per_sent`. Arguments: `limit` (default 50, max 500), `since_minutes` (default 60), `min_seconds` (filter on `query_time`). One fixed `SELECT` with bound parameters. It first reads `@@log_output`, `@@slow_query_log` and `@@long_query_time`; when the log goes to a FILE only or is OFF it returns `available: false` with `advice` naming the variables an administrator would change (`log_output = TABLE` or `FILE,TABLE`, `slow_query_log = ON`, `long_query_time`); the tool never runs `SET`. Without `SELECT` on `mysql.slow_log` it is fail-soft (`skipped_checks`). `sql_text` is redacted (`MYSQL_REDACT_SQL`) and truncated, and the result goes through `MCP_MAX_RESPONSE_KB`. `user_host` is sensitive, so the tool is in the `sensitive` group. `health_check` runs it only when named in `sections` (`slow_log`): `slow_log_disabled` (info: log OFF, or `long_query_time` of 10 s or more) and `slow_log_examined_ratio` (warning: a statement with at least 3 executions examining 1000 or more rows per row sent) |
| `workload_sample` | What is hurting right now: two reads of `events_statements_summary_by_digest` `interval_seconds` apart (1-60, default 10; the call blocks that long), ranked by the latency added in the window. Per digest (redacted text): calls/s, average latency in the window, rows examined/s, rows sent/s, `no_index_used` and `tmp_disk_tables` deltas. A digest that appears only in the second read counts from zero; one whose counters went down (table truncated in between) is listed in `reset_digests` and dropped. `p95_ms` / `p99_ms` (cumulative `QUANTILE_95` / `QUANTILE_99`) appear on MySQL 8.0+ only; on MariaDB and 5.7 a `quantiles_note` says they are absent. Needs `performance_schema` |
| `ddl_progress` | Running `ALTER TABLE`, `CREATE`/`DROP INDEX` and `OPTIMIZE TABLE`: pid, redacted statement, stage, `percent_done`, `elapsed_seconds` and a naive `eta_seconds`, plus `blocked_sessions` / `blocked_pids` (sessions waiting for the table's metadata lock, from the `lock_waits` metadata_locks query). MySQL 8.0+ reads `events_stages_current` (`stage/innodb/alter%`); if those instruments or the consumer are disabled they are listed in `skipped_checks` and nothing is changed. MariaDB uses `information_schema.PROCESSLIST` `STAGE` / `MAX_STAGE` / `PROGRESS`. 5.7 uses the stage instruments where enabled, else processlist state only. `health_check` warns when a DDL has run over 1 hour and raises a critical finding when 5 or more sessions queue behind one; advice is text only, nothing is killed |
| `cluster_status` | Group Replication / InnoDB Cluster members, roles, queues, or Galera state (`wsrep_*`). Returns `type` `group_replication`, `galera` or `none`; a non-clustered server is a normal result. Findings feed `health_check` under the `cluster` area |
| `access_check` | Parsed `SHOW GRANTS` for the connected account: privileges beyond monitoring (critical), recommended grants it lacks and the tools they degrade, `performance_schema` readiness and the session safety state. Roles granted to the monitoring account are expanded: on MySQL 8.0+ the default roles (or all roles with `activate_all_roles_on_login`) come from `mysql.role_edges`/`mysql.default_roles` (same code as `users`, cycle-safe) and one `SHOW GRANTS FOR CURRENT_USER() USING <roles>` built from validated, quoted identifiers feeds `access_excess_privileges` and the missing-grants check; on MariaDB `CURRENT_ROLE()` is used. Without `SELECT` on `mysql.role_edges` the plain grants are evaluated and `skipped_checks` says so (`roles_expanded` lists default, inactive and effective roles). Findings feed `health_check` |
| `memory_usage` | Allocated memory from `performance_schema` (total, top events, by thread, by user) plus an upper-bound estimate from global variables |
| `replication_status` | Replica channels (`SHOW REPLICA STATUS`, falls back to `SHOW SLAVE STATUS`; MariaDB uses `SHOW ALL REPLICAS STATUS` so every multi-source `Connection_name` channel is listed), binlog position, connected replicas, and a `binlog_files` section (`SHOW BINARY LOGS`: file count, total bytes, largest, oldest and current file; `log_bin` false when binary logging is off). The advisor warns on large binlog disk use, many files and retention that is short compared with replica lag. On MySQL 8.0+ an `appliers` block adds per-channel coordinator and per-worker state, errors, lag and queue from `performance_schema`. The advisor raises a critical finding for a worker error and a lag warning per channel. A `semi_sync` block (`enabled`, `status`, `clients`, `yes_tx`, `no_tx`, `timeout_ms`, `wait_point`) comes from the fixed `SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'` plus the timeout, wait point and replica-count variables (source/replica, legacy master/slave and MariaDB names); an absent plugin gives `enabled: false`. Findings: `semi_sync_fell_back_async` (critical), `semi_sync_no_replicas`, `semi_sync_no_tx_high` (above 1% of at least 1000 commits) (warning), `semi_sync_timeout_high` (above 10000 ms) and `semi_sync_wait_point_after_commit` (info). A `gtid` section compares the executed set with the replicas' and flags **errant GTIDs** (transactions executed on a replica that the source never had; MySQL 8.4 tagged GTIDs are parsed, MariaDB compares `gtid_binlog_pos` with `gtid_slave_pos`). The advisor raises the warning `errant_gtid`. With `MYSQL_HEARTBEAT_TABLE` set (a `schema.table` written by pt-heartbeat, `ts` in UTC) it also returns `heartbeat` `{table, rows:[{server_id, lag_seconds}], note}`: lag per source `server_id` as `MAX(ts)` against `UTC_TIMESTAMP(6)`, from one fixed `SELECT`. A missing or unreadable table is listed in `errors` and, in `health_check`, in `skipped_checks` as `replication.heartbeat`. `health_check` warns above `MYSQL_HEARTBEAT_WARN_SECONDS` (default 30), is critical above 10x that, and warns when the heartbeat lag and `Seconds_Behind_Source` differ by more than 60 s |
| `innodb_status` | `SHOW ENGINE INNODB STATUS` split into sections, history list length, deadlock section |
| `innodb_metrics` | Buffer pool hit ratio and dirty pages, redo log capacity and checkpoint age (parsed from `SHOW ENGINE INNODB STATUS`), purge and history list length, row lock counters, pending I/O, and the enabled `INNODB_METRICS` counters. Without `PROCESS` the redo section is `_unavailable` and `health_check` lists it in `skipped_checks` |
| `io_hotspots` | `performance_schema` I/O: table I/O by schema/table, file I/O by event and by file, top non-idle waits. Latencies in ms; optional `schema`, `limit` (1-200). Returns `_unavailable` when `performance_schema` is OFF |
| `table_sizes` | Largest tables (data, index, free bytes, rows); optional `fresh_stats` |
| `index_sizes` | Index sizes from `mysql.innodb_index_stats` |
| `unused_indexes` | Non-unique indexes never read since server start (`performance_schema` index I/O); UNIQUE indexes are never listed. Each candidate carries a text-only `safer_step`: on MySQL 8.0+ ``ALTER TABLE `s`.`t` ALTER INDEX `i` INVISIBLE; watch for a week; then DROP``, on MariaDB 10.6+ the same with `IGNORED`. MySQL 5.7 and MariaDB before 10.6 get a drop-only note. The statement is advice and is never executed (the same `safer_step` appears on redundant indexes in `schema_review` and on `unused_candidate` indexes in `table_detail`) |
| `schema_review` | From `information_schema`: tables without a primary key, non-InnoDB tables, duplicate/redundant indexes, non-utf8mb4 tables, AUTO_INCREMENT columns over 75% of their type, tablespace fragmentation, stale InnoDB statistics a `stale_histograms` section (info: optimizer histograms last built more than 30 days ago on MySQL 8.0+, rebuild is advice only; MariaDB keeps no build time, 5.7 has no histograms, both recorded in `skipped_checks` where they apply) and a `partitions` section (RANGE / RANGE COLUMNS whose last bound is not `MAXVALUE` is a warning, error 1526; LIST without a catch-all, info; more than 1024 partitions, warning; one partition over 80% of the rows, info; HASH/KEY only checked for count; fixes appear as comments, never executed) (thresholds below); optional `schema`, `limit`. Column-level sections (each `count`, `truncated`, `items`): `fk_type_mismatch` (warning: foreign key whose child and parent column differ in type, signedness, character length or collation), `column_collation_drift` (info: column collation differs from its table) and `utf8mb3_columns` (info: columns still on `utf8`/`utf8mb3`). Each runs one catalog query and is listed in `skipped_checks` when it cannot run `stored_objects`: definer audit of views, routines, triggers and events from four fixed `information_schema` SELECTs plus `mysql.user` (needs SELECT on it; without it the definer rules are skipped and `skipped_checks` says so): `definer_missing` (critical for triggers and enabled events, error 1449), `definer_superuser_sql_security_definer` (warning for routines, info for views) and `events_enabled_scheduler_off`. Definer hosts match exactly or against account wildcards; system accounts are skipped. |
| `explain_digest` | `EXPLAIN FORMAT=JSON` of the sample captured for a digest from `top_queries`, with access types, full scans, filesort/temporary flags |
| `index_advice` | Candidate indexes for full-scan digests (top N, default 10, max 25), built from the `EXPLAIN FORMAT=JSON` of captured samples through the same safety gate as `explain_digest` (captured, complete, single SELECT; never caller SQL, never `EXPLAIN ANALYZE`). Columns are ordered equality, then range, then `ORDER BY`; tables that already have an index starting with those columns are listed as `already_indexed`. Advisory only: output carries an illustrative `CREATE INDEX` comment, a rationale and a "verify with EXPLAIN after creating" caveat; nothing is executed. Each item carries `histogram_notes` from the optimizer histograms of the suggested columns (a singleton histogram means few distinct values, so a lone index is unlikely to be selective; a histogram elsewhere means the scan is not a missing-statistics problem); unreadable histograms are listed under `skipped_checks`. Rejected samples are listed under `skipped` with the reason. Needs `performance_schema` |
| `deadlock_analysis` | Parses the `LATEST DETECTED DEADLOCK` section of `SHOW ENGINE INNODB STATUS` (MySQL 5.7/8.x and MariaDB): timestamp, both transactions (trx id, thread, `user@host`, statement cut to 1 KB, tables), the locks each holds and waits for (table, index, mode, gap/next-key/insert-intention, record) and the victim. Also returns the deadlock counter and `innodb_print_all_deadlocks`. Unrecognised text gives `parse_error` plus the raw text. `health_check` warns when the latest deadlock is under 1 hour old by server `NOW()` and names the tables and index. Needs `PROCESS` |
| `variables` | Important global variables, or those matching `pattern` |
| `users` | Accounts with auth plugin, lock/expiry state and risk flags: `native_password`, `remote_superuser` (unlocked, non-local host, SUPER / GRANT OPTION / all privileges, own or through a role), `remote_without_tls` (only while `require_secure_transport` is OFF) and `password_never_expires` (`password_lifetime` NULL and `default_password_lifetime` 0). On MySQL 8.0+ roles are expanded transitively from `mysql.role_edges` and `mysql.default_roles` (cycle-safe) into `roles`, `default_roles` and `superuser_via_role`. Password hashes and other secret columns are never selected. The monitoring account's own write privileges are reported by `access_check` (`access_excess_privileges`). Findings feed `health_check` |
| `upgrade_check` | Read-only upgrade readiness for MySQL 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0. `target` defaults to the next version; an unknown or not-newer target is an error. Findings (severity, evidence, advice) cover removed and deprecated variables (`performance_schema.variables_info` on 8.0+, documented defaults otherwise), removed `sql_mode` flags, `mysql_native_password` accounts, `utf8mb3`, deprecated column types, newly reserved words used as identifiers and non-InnoDB partitions (5.7 path). Checks that cannot run are listed in `skipped_checks`. MariaDB returns `unsupported_target`. `target_version` selects the version (a version passed as `target` is still accepted); `target` otherwise names the instance |

Every tool is annotated `readOnlyHint`. Version differences are handled in `compat.py`, for example
`performance_schema.processlist` (MySQL 8.0.22+ with `performance_schema` ON, otherwise `information_schema.PROCESSLIST`; both need the `PROCESS` privilege to see other users' sessions), `SHOW REPLICA STATUS` vs `SHOW SLAVE STATUS`, `SHOW BINARY LOG STATUS` vs `SHOW MASTER STATUS`,
`performance_schema.data_locks` vs `information_schema.INNODB_LOCKS`, and `max_execution_time` vs
`max_statement_time`. When a view or privilege is missing, the affected section comes back as
`{"available": false, "reason": ...}` and the rest of the answer still works.

### Safety

- Each session runs `SET SESSION TRANSACTION READ ONLY` and a per-statement timeout (`MYSQL_QUERY_TIMEOUT`).
- The `Session` layer enforces a statement allow-list before anything reaches the cursor: only `SELECT`, `SHOW`, `EXPLAIN FORMAT=JSON` (never `EXPLAIN ANALYZE`) and `WITH`; no `;` outside quotes; no `INTO OUTFILE/DUMPFILE`, `FOR UPDATE`, `LOCK IN SHARE MODE` or `GET_LOCK`. Anything else raises `ReadOnlyViolation`. Setup statements use a separate path that accepts only `SET SESSION`.
- No tool accepts free-form SQL; inputs are validated and query text in results is truncated.
- `explain_digest` takes a digest (`^[0-9a-f]{32,64}$`), never SQL. It explains the statement text that
  `performance_schema` captured (`QUERY_SAMPLE_TEXT` on MySQL 8+, otherwise the latest row in
  `events_statements_history_long` / `events_statements_history`; enable one of those consumers (plus `events_statements_current` on MariaDB) on MySQL 5.7 and
  MariaDB). A sample is explained only if it is a single, complete `SELECT` (or `WITH ... SELECT`) with no `;`,
  `INTO`, `@variables`, `FOR UPDATE/SHARE`, `LOCK IN SHARE MODE` and no truncation. It runs plain `EXPLAIN FORMAT=JSON`
  (never `EXPLAIN ANALYZE`), sets the default schema with the protocol call (not SQL text), and returns the digest
  text instead of the sample, so literal values are not exposed. The account still needs `SELECT` on the tables.
- SQL text is redacted by default (`MYSQL_REDACT_SQL`, on): string and numeric literals, hex and bit values and IN-lists are replaced by `?` and comments are dropped in every field that returns raw SQL (processlist, sessions, lock waits, transactions, deadlocks, digests, plans). Digest hashes are unaffected. Set `MYSQL_REDACT_SQL=false` only on a trusted deployment.
- `MCP_ENABLED_TOOLS` / `MCP_DISABLED_TOOLS` (or `--enable-tools` / `--disable-tools`) trim the tool list; see Environment.
- Still, use a dedicated low-privilege account (below). Read-only mode does not stop a privileged account
  from, say, `KILL`; the server never issues such statements, the grants make sure nothing else can either.

#### `schema_review` storage thresholds

These are named constants in `advisor.py` and are echoed in the tool output.

| Constant | Value | Meaning |
|---|---|---|
| `FRAGMENTATION_MIN_FREE_BYTES` | 1 GiB | A table is reported only when `DATA_FREE` is at least this |
| `FRAGMENTATION_MIN_FREE_PCT` | 25 | and `DATA_FREE / (DATA_LENGTH + INDEX_LENGTH + DATA_FREE)` is at least this percentage |
| `STALE_STATS_AGE_DAYS` | 30 | `mysql.innodb_table_stats.last_update` must be older than this |
| `STALE_STATS_ROWS_DIFF_PCT` | 50 | and `n_rows` must differ from `TABLE_ROWS` by at least this percentage |
| `PARTITION_COUNT_WARNING` | 1024 | Partitions per table above this are a warning (hard limit 8192) |
| `PARTITION_SKEW_PCT` | 80 | One partition holding more than this share of the rows is reported (info) ... |
| `PARTITION_SKEW_MIN_PARTITIONS` / `PARTITION_SKEW_MIN_ROWS` | 4 / 1,000,000 | ... only for tables with at least this many partitions and rows |

Fragmentation is assessed only for file-per-table tablespaces (`INNODB_TABLESPACES` with
`SPACE_TYPE = 'Single'` on MySQL 8, `INNODB_SYS_TABLESPACES` on MariaDB and 5.7); `DATA_FREE` of a shared
tablespace belongs to the whole space. If that catalog cannot be read the report falls back to the
`innodb_file_per_table` variable and says so in `note`. Each item has `reclaimable_bytes`; `OPTIMIZE TABLE` or
`ALTER TABLE ... FORCE` is the operator's choice and is never run by this server. Stale statistics also lists
tables absent from `mysql.innodb_table_stats` while `innodb_stats_persistent` is ON. If the account cannot
read that table the section is `{"available": false, ...}` with a pointer to `access_check`.

## Managed services

`server_info` and `health_check` return `platform` `{name, managed, signals}`, detected from variables
already read (`basedir` under `/rdsdbbin`, `aurora_version`, `version_comment`, `hostname`,
`innodb_data_home_dir`, `aad_auth_only`): `rds`, `aurora`, `cloud_sql`, `azure`, or none. On a managed
platform the rules whose advice cannot be followed (`local_infile_on`, `secure_file_priv_empty`,
`replica_not_read_only`) are not raised; they appear under `skipped_checks` with the reason
`managed platform (<name>)`. Accounts owned by the provider (`rdsadmin`, `cloudsqladmin`,
`azure_superuser`, ...) are left out of the account findings. Binlog retention advice is rewritten as
text for the provider (for example the RDS `binlog retention hours` setting); this server never calls
the RDS procedures and runs no SQL beyond the existing read-only queries.

## Prompts

Four MCP prompts give a client a ready investigation workflow. They contain no SQL and only name the tools
above. Each one states that the server is read-only and that fixes (`KILL`, DDL, `SET GLOBAL`) are for the
human operator.

| Prompt | Arguments | Walks through |
|---|---|---|
| `triage_overview` | none | `health_check` (re-run with `min_severity` or `sections` on a noisy server), then the drill-down tool for each critical or warning finding |
| `slow_query_investigation` | `schema` (optional) | `query_review`, `top_queries`, `explain_digest`, `index_advice`, `schema_review` |
| `replication_lag` | `channel` (optional) | `replication_status`, `status_sample`, `innodb_metrics`, `long_transactions`, `lock_waits`, `error_log` |
| `lock_contention` | none | `lock_waits`, `processlist`, `long_transactions`, `deadlock_analysis`, `innodb_metrics` |

## Security model

Every claim names the code or test that enforces it.

- **Read-only sessions.** Each connection runs `SET SESSION TRANSACTION READ ONLY`, a per-statement timeout and
  `lock_wait_timeout` (`MYSQL_LOCK_WAIT_TIMEOUT`, default 5 s) so metadata reads never queue behind DDL
  (`open_session` in `db.py`; `test_lock_wait_timeout_setting` in `tests/test_readonly_guard.py`).
- **Statement allow-list.** `check_read_only` in `db.py` lets only `SELECT`, `SHOW`, `WITH` and
  `EXPLAIN FORMAT=JSON` through, rejects `;`, `INTO OUTFILE/DUMPFILE`, `FOR UPDATE`, `LOCK IN SHARE MODE` and
  `GET_LOCK`, and raises `ReadOnlyViolation` otherwise (`tests/test_readonly_guard.py`, which also audits every
  SQL string constant in `collectors/`, `tools.py` and `advisor.py`).
- **No tool accepts SQL.** Tool arguments are numbers, names, enums and digests (`explain_digest` takes a hex
  digest, never text). The only identifier ever placed in SQL is `MYSQL_HEARTBEAT_TABLE`, validated at startup
  (`Settings.from_env`, `tests/test_server.py` checks the tool list against this README).
- **Raw statement text.** `processlist`, `session_detail`, `lock_waits`, `long_transactions`,
  `deadlock_analysis`, `top_queries`, `query_review`, `explain_digest` and `slow_log` can return
  SQL text. With `MYSQL_REDACT_SQL` on (the default) `redact_sql` in `collectors/_common.py` replaces string and numeric
  literals, hex and bit values and IN-lists with `?` and drops comments (`tests/test_redaction.py`,
  `tests/test_slow_log.py`). The `sensitive` group (`TOOL_GROUPS` in `server.py`) covers `processlist`, `session_detail`,
  `explain_digest`, `slow_log` and the account and log readers; `MCP_DISABLED_TOOLS=sensitive` removes them.
- **Minimal grants.** The block below is what `access_check` expects; `tests/test_security_docs.py` fails if it
  drifts from `RECOMMENDED_GRANTS` and `assess_grants` in `rules/accounts.py`. `access_check` reports any privilege
  beyond monitoring as `access_excess_privileges`.
- **HTTP.** A non-loopback `--host` refuses to start without `MCP_AUTH_TOKEN` (bearer token) unless
  `--allow-unauthenticated` is passed (`main` in `server.py`; `tests/test_server.py`). stdio has no network
  surface.
- **TLS and password.** `MYSQL_SSL_MODE`, `MYSQL_SSL_CA`, `MYSQL_SSL_CERT`/`MYSQL_SSL_KEY` and
  `MYSQL_SSL_VERIFY_IDENTITY` configure the database connection; `VERIFY_CA` and `VERIFY_IDENTITY` need a CA.
  `MYSQL_PASSWORD_FILE` keeps the password out of the environment and cannot be combined with `MYSQL_PASSWORD`;
  error messages never contain it (`Settings.from_env`; `tests/test_db.py`).

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

```sql
-- required
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%';
GRANT SELECT ON performance_schema.* TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.user TO 'mcp_monitor'@'%';
-- MariaDB 10.5+ only
GRANT SLAVE MONITOR ON *.* TO 'mcp_monitor'@'%';
-- optional
GRANT SELECT ON sys.* TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.slow_log TO 'mcp_monitor'@'%';
```

## Monitoring account

```sql
CREATE USER 'mcp_monitor'@'%' IDENTIFIED BY '<strong password>';
GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%';
-- MariaDB 10.5+: SHOW SLAVE STATUS needs this as well
GRANT SLAVE MONITOR ON *.* TO 'mcp_monitor'@'%';
```

`SELECT ON *.*` is needed for `performance_schema`, `mysql.user` and `information_schema` sizes; narrow it to
`performance_schema.*`, `mysql.user`, `mysql.innodb_index_stats` and `sys.*` if you prefer and accept that
some sections will show as unavailable. Listing connected replicas (`SHOW REPLICAS`) needs
`REPLICATION SLAVE`; without it that section is reported unavailable, which is fine for most setups.

## Install and run

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

From PyPI (once a release is published):

```bash
uvx mcp-mysql-ops --version
pipx install mcp-mysql-ops        # or: pip install mcp-mysql-ops
```

From source:

```bash
git clone https://github.com/Riquinho/mcp-mysql-ops && cd mcp-mysql-ops
uv sync
MYSQL_HOST=127.0.0.1 MYSQL_USER=mcp_monitor MYSQL_PASSWORD=... uv run mcp-mysql-ops            # stdio
MYSQL_HOST=127.0.0.1 MYSQL_USER=mcp_monitor MYSQL_PASSWORD=... uv run mcp-mysql-ops --transport http --port 8000
```

The HTTP endpoint is `http://127.0.0.1:8000/mcp`.

#### HTTP authentication

Set `MCP_AUTH_TOKEN` (environment variable only, never a CLI argument) to require
`Authorization: Bearer <token>` on every request; missing or wrong tokens get `401`. The token is never logged.

```bash
MCP_AUTH_TOKEN=... MYSQL_USER=mcp_monitor uv run mcp-mysql-ops --transport http --host 0.0.0.0
```

Binding HTTP to a non-loopback host without a token exits with an error. To serve it unauthenticated anyway
(for example behind a proxy that authenticates), pass `--allow-unauthenticated`; a warning is logged.
Loopback hosts (`127.0.0.1`, `localhost`, `::1`) do not require a token. stdio is unaffected.

### Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `MYSQL_HOST` | `127.0.0.1` | Server host |
| `MYSQL_PORT` | `3306` | Server port |
| `MYSQL_USER` | `root` | Account (use the monitoring account) |
| `MYSQL_PASSWORD` | empty | Password |
| `MYSQL_PASSWORD_FILE` | none | File holding the password (one trailing newline is stripped). Setting it together with `MYSQL_PASSWORD` is an error |
| `MYSQL_DATABASE` | none | Default schema |
| `MYSQL_SOCKET` | none | Unix socket instead of TCP |
| `MYSQL_SSL_CA` | none | CA file; enables TLS and certificate verification |
| `MYSQL_SSL_CERT` / `MYSQL_SSL_KEY` | none | Client certificate and key (must be set together) |
| `MYSQL_SSL_VERIFY_IDENTITY` | `true` with a CA | Check the server hostname against its certificate |
| `MYSQL_SSL_MODE` | derived | `DISABLED`, `PREFERRED`, `REQUIRED` (encrypts, no verification, works without a CA), `VERIFY_CA` or `VERIFY_IDENTITY` (both need `MYSQL_SSL_CA`) |
| `MYSQL_CONNECT_TIMEOUT` | `10` | Seconds |
| `MYSQL_QUERY_TIMEOUT` | `30` | Per-statement limit in seconds |
| `MYSQL_HEALTH_BUDGET_SECONDS` | `20` | Time budget of one `health_check` call in seconds; remaining sections are skipped (`budget_exhausted`). `0` disables the budget |
| `MYSQL_LOCK_WAIT_TIMEOUT` | `5` | Session `lock_wait_timeout` in seconds, so information_schema/SHOW reads give up fast instead of queueing behind DDL metadata locks (`0` leaves the server default; ignored on servers without it) |
| `MYSQL_HEARTBEAT_TABLE` | unset | pt-heartbeat table as `schema.table` (`^[A-Za-z0-9_$]{1,64}\.[A-Za-z0-9_$]{1,64}$`, otherwise startup fails with a config error). It is backtick-quoted and is the only identifier this server ever puts into SQL. Enables `heartbeat` in `replication_status` and `health_check` |
| `MYSQL_HEARTBEAT_WARN_SECONDS` | `30` | Heartbeat lag that raises a warning in `health_check`; critical at 10 times this value |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8000` | HTTP bind address |
| `MCP_AUTH_TOKEN` | none | Bearer token for the HTTP transport |
| `MCP_LOG_LEVEL` | `WARNING` | Python log level |
| `MYSQL_REDACT_SQL` | `true` | Replace literals in returned SQL text with `?` and drop comments |
| `MCP_ENABLED_TOOLS` | none | Comma list: expose only these tools (flag `--enable-tools`) |
| `MCP_DISABLED_TOOLS` | none | Comma list: hide these tools (flag `--disable-tools`) |
| `MYSQL_TARGETS_FILE` | none | JSON file of named instances (see Multiple instances). A bad file stops startup with exit code 2 |
| `MYSQL_CONNECT_RETRIES` | `2` | Extra attempts when opening a connection fails with client error 2002, 2003, 2006 or 2013 or a socket error, waiting 0.5 s then 1 s. Connect and version handshake only; never 1045 or 1040, never after a tool's first query. `0` disables |
| `MCP_MAX_RESPONSE_KB` | `256` | Largest tool response in KiB of JSON; above it the longest lists are halved until it fits (see Response size budget). `0` disables |

Tool lists accept tool names and the group `sensitive` (`users`, `session_detail`, `processlist`, `error_log`, `explain_digest`, `client_activity`, `slow_log`). An unknown name exits with code 2 and prints the valid names; setting both lists is an error. Prompts are kept when a tool they mention is removed: each prompt then ends with a line naming the disabled tools, so the client knows why a step is unavailable.

A bad number or inconsistent TLS/password settings stop the server at startup with a one-line message on
stderr and exit code 2. Secrets are never logged or echoed.

### Multiple instances

Set `MYSQL_TARGETS_FILE` to a JSON file mapping a name to connection settings. The instance configured through
`MYSQL_HOST` and friends stays the implicit `default` target; every tool takes an optional `target` argument and
`list_targets` shows the names.

```json
{
  "replica": {
    "host": "db-replica.internal",
    "port": 3306,
    "user": "monitor",
    "password_file": "/run/secrets/replica_password",
    "database": "mysql"
  }
}
```

An inline `password` key is rejected so secrets stay in password files. Timeouts, retries and SQL redaction come from
the environment and apply to every target. The file is validated at startup (a bad file exits with code 2). An unknown
`target` fails with the list of valid names.

### Connection errors and retries

Opening a connection is retried `MYSQL_CONNECT_RETRIES` times (default 2, waiting 0.5 s then 1 s) for transient
failures only: client errors 2002, 2003, 2006, 2013 and socket errors. Authentication (1045) and too many connections
(1040) are never retried, and nothing is retried once a tool's first query has run. Errors come back as `ToolError`
text with a hint and never include a password: 1045, 1040/1203, 2002/2003 (unreachable after N attempts), 3024 and 1969
(statement timeout). Read-only guard violations pass through unchanged.

### Response size budget

A tool result above `MCP_MAX_RESPONSE_KB` (default 256) is trimmed: the longest list anywhere in the result is halved,
repeatedly, until it fits. Lists keep their head, so ranked `findings` keep the most severe entries. Each dict that
holds a trimmed list gets `"truncated": true` and the result gains a top-level `response_truncated`. `0` disables it.

### Client configuration

Claude Desktop / Claude Code (stdio):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uv",
      "args": ["--directory", "/path/to/mcp-mysql-ops", "run", "mcp-mysql-ops"],
      "env": {
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_USER": "mcp_monitor",
        "MYSQL_PASSWORD": "change-me"
      }
    }
  }
}
```

HTTP:

```bash
claude mcp add --transport http mysql-ops http://127.0.0.1:8000/mcp
```

## Development

```bash
uv sync
uv run pytest                                  # unit tests; integration tests skip without a server
uv run ruff check . && uv run ruff format --check . && uv run mypy src
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh
```

`scripts/test-docker.sh` starts throwaway `prova-mysql-ops-*` containers (with `--rm` and tmpfs data dirs),
optionally a GTID replica, runs the whole suite, and removes the containers and network on exit, failure included.
Set `DOCKER` to change the docker command (for example `DOCKER="wsl -d Ubuntu -e docker"`).

Footprint and safety, all checked before any container starts (exit code 3 on failure):

- Disk preflight: free space on `FREE_PATH` (default `/c`) must be at least `MIN_FREE_GB` (default 5; `0` disables).
- Image preflight: the image must already be cached (`docker image inspect`); the script never pulls unless
  `PULL_OK=1`. Only `mysql:8.4` and `mariadb:11.8` are supported images; any other tag (for example
  `mysql:5.7`) is refused while uncached.
- Every container runs with `--log-driver none`, `--tmpfs /var/lib/mysql` and `--tmpfs /tmp`.
- On exit, after the containers and network are removed, only the anonymous volumes recorded from
  `docker inspect` of the run's own containers are removed. There is never a global prune.

### Releasing

The version lives in one place, `src/mcp_mysql_ops/__init__.py` (hatch reads it; `mcp-mysql-ops --version`
prints it). To release: update `__version__` and `CHANGELOG.md`, merge, then push a tag `vX.Y.Z` that matches
the version. `.github/workflows/release.yml` builds with `uv build`, smoke-installs the wheel, fails if the tag
and `__version__` differ, and publishes to PyPI through trusted publishing (OIDC, `id-token: write`, the
`pypi` environment); no token is stored in the repository. One-time setup: add this repository and workflow
as a trusted publisher in the PyPI project settings and create the `pypi` environment on GitHub.

Tag procedure (this repository never tags or pushes for you):

1. Move the `[Unreleased]` entries of `CHANGELOG.md` under a new `## [X.Y.Z] - date` heading and update the
   compare links at the bottom; set `__version__` to `X.Y.Z`. `tests/test_release.py` fails if the top
   changelog version and `__version__` differ.
2. Run `uv run python -I -m pytest -q`, `uv run ruff check .`, `uv run mypy src` and `uv build`.
3. Optional dry run: start the Release workflow by hand (Actions, Run workflow, `dry_run`). It builds the wheel
   and sdist and smoke-installs the wheel but skips the publish job.
4. After merging: `git tag vX.Y.Z && git push origin vX.Y.Z`. Only the tag push publishes.

The idea comes from [MCP-PostgreSQL-Ops](https://github.com/call518/MCP-PostgreSQL-Ops); this is an independent
implementation for MySQL.

## License

MIT
