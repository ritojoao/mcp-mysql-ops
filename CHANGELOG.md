# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Round 15

- Semi-sync replication health: `replication_status` returns a `semi_sync` block (`enabled`,
  `status`, `clients`, `yes_tx`, `no_tx`, `timeout_ms`, `wait_point`) from the fixed
  `SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'` plus the timeout, wait point, wait-for-count and
  replica variables (source/replica, legacy master/slave and MariaDB names). Absent plugin:
  `enabled: false`, no findings. Findings `semi_sync_fell_back_async` (critical),
  `semi_sync_no_replicas`, `semi_sync_no_tx_high` (above 1% of at least 1000 commits) (warning),
  `semi_sync_timeout_high` (above 10000 ms) and `semi_sync_wait_point_after_commit` (info), fed
  into `health_check` and re-exported from `advisor`. Tests in `tests/test_semi_sync.py` and
  semi-sync version-matrix profiles.
- Managed-cloud awareness: `compat.detect_platform` (pure; RDS, Aurora, Cloud SQL, Azure) and
  `platform` in `server_info`, `config_review` and `health_check`. On a managed platform
  `local_infile_on`, `secure_file_priv_empty` and `replica_not_read_only` are reported in
  `skipped_checks` as `managed platform (<name>)`, provider accounts are left out of the account
  findings and binlog retention advice becomes provider text (never calls the RDS procedures). No
  new SQL. Profiles `rds-mysql-8.0` and `aurora-mysql-3` in the version matrix.
- `access_check` expands the roles of the monitoring account (shared `collectors/roles.py`, also
  used by `users`): default roles from `mysql.role_edges`/`mysql.default_roles` and one
  `SHOW GRANTS FOR CURRENT_USER() USING <quoted roles>` on MySQL 8.0+, `CURRENT_ROLE()` on MariaDB.
  Without SELECT on `mysql.role_edges` the plain grants are used and `skipped_checks` says so.
  The "not expanded" caveat is gone. Tests in `tests/test_access_roles.py`.
- `tests/integration/test_round14_integration.py`: definer view/procedure, root SQL SECURITY
  DEFINER routine and enabled event with the scheduler off, checked in `schema_review` and
  `health_check`; `config_review` defaults. Run (`WITH_REPLICA=1 scripts/test-docker.sh -q -m
  integration`): mysql:8.4 55 passed, 0 skipped; mariadb:11.8 54 passed, 1 skipped (round 7 errant
  GTID). Unit: 1033 passed, 55 skipped. No product bug exposed.

### Round 13

- `fleet_overview`: health_check summary for every configured target (worst first, at most 4
  at once, time budget, unreachable targets reported with a hint instead of failing).
- `config_drift`: global variables that differ between targets; identity/volatile variables are
  ignored, read-only differences on replicas are `expected`, findings `config_drift_*`.
- `advisor.py` split into the `rules/` subpackage (`status`, `config`, `replication`, `innodb`,
  `schema`, `accounts`, `upgrade`, `queries`); `advisor` re-exports every name, no behaviour change.
- Auto-increment exhaustion: skipped, already covered by `auto_increment_risks` (75% threshold).
- Integration tests `tests/integration/test_round12_integration.py` now run: see Round 14.

### Round 14

- Version-matrix contract tests (`tests/test_version_matrix.py`, 80 tests): `tests/fakes.py` gains
  `VersionProfile` / `profile_session` for MySQL 5.7.44, 8.0.21, 8.0.36 and MariaDB 10.6.18
  (also with `performance_schema` on). The fake answers like the old server (missing tables raise
  1146, missing columns 1054, new syntax 1064). Each of the 9 tools (`health_check`, `processlist`,
  `lock_waits`, `replication_status`, `error_log`, `top_queries`, `explain_digest`,
  `upgrade_check`, `access_check`) is checked on every profile for: no exception, unavailable
  areas carry a reason, `skipped_checks` entries are well formed, every SQL passes the read-only
  guard, and the version-dependent SQL is the one `compat.py` selects. Bugs found: none, no
  product code changed for this item.
- `schema_review` section `stored_objects` and `health_check` section `schema_objects`: definer
  audit of views, routines, triggers and events (four fixed `information_schema` SELECTs, `mysql.user`
  user/host/SUPER, `event_scheduler`). Findings `definer_missing` (critical for triggers and
  enabled events, warning otherwise), `definer_superuser_sql_security_definer` (warning for
  routines, info for views) and `events_enabled_scheduler_off`. Fail-soft: without SELECT on
  `mysql.user` the definer rules are skipped and listed in `skipped_checks`. Hosts match exactly or
  against account wildcards (the server itself requires an exact account, so this is lenient);
  MariaDB role definers are supported; mysql.sys, mysql.session, mysql.infoschema and mariadb.sys
  are skipped.
- `config_review` cache sizing and security rules: `table_open_cache_small`,
  `table_definition_cache_small`, `thread_cache_small`, `open_files_limit_low`,
  `query_cache_enabled`, `local_infile_on`, `skip_name_resolve_off`, `secure_file_priv_empty`,
  `innodb_file_per_table_off`, `transaction_isolation_non_default` (info). No new SQL: only more
  names in the variable and status lists. Rate rules need 10 minutes of uptime
  (`thread_cache_small`: 1 hour and 1000 connections) and a missing variable skips the rule.
  `tests/test_advisor.py` GOOD config extended with the new variables and a status sample (the
  rule-count assertion now expects every rule except `query_cache_enabled` on MySQL 8.4).
- `scripts/test-docker.sh`: `MIN_FREE_GB` defaults to 3 when `mysql:8.4` and `mariadb:11.8` are both
  cached, otherwise 5. Mid-run loss diagnosed: the database containers got SIGTERM
  ("Received SHUTDOWN from user <via user signal>", exit 0, no OOM, `dmesg` clean) while other
  sessions used the same WSL VM; twice the VM itself restarted (uptime 0 min). It was not memory
  (about 700 MiB per container of a 5.9 GiB VM). As a safeguard against a runaway datadir the
  datadir tmpfs is now `size=${TMPFS_SIZE:-1g}` (`/tmp` 256m) and each container has
  `--memory ${DB_MEMORY:-1536m}` (`DB_MEMORY=0` disables). Runs interrupted by the VM restart
  were repeated.
- Integration run (`WITH_REPLICA=1 scripts/test-docker.sh -q -m integration`): mysql:8.4 53 passed,
  0 skipped; mariadb:11.8 52 passed, 1 skipped (round 7 errant GTID, MariaDB uses domain-server-seq
  GTIDs). Two Round 13 integration test bugs fixed (the run exposed them): the
  `fixture_schema` fixture created no FOREIGN KEY (and MySQL/MariaDB reject INT vs BIGINT FKs, so
  the mismatch is now VARCHAR(20) child to VARCHAR(30) parent), and the test read `findings` from
  `schema_review`, which has none (it reads `health_check` findings now). No product failures.

### Round 12

- Named multi-instance targets: `MYSQL_TARGETS_FILE` (JSON name to connection settings; inline `password` rejected; bad file exits 2), `Settings.for_target`, an optional `target` argument on every tool (`upgrade_check` renames its version argument to `target_version`, still accepting a version in `target`) and the new `list_targets` tool. An unknown target raises a `ToolError` listing the valid names.
- Connection retry: `MYSQL_CONNECT_RETRIES` (default 2, 0.5 s then 1 s backoff) on client errors 2002, 2003, 2006, 2013 and socket errors, connect and handshake only; never 1045 or 1040, never after a tool's first query. `server.run` maps 1045, 1040/1203, 2002/2003, 3024 and 1969 to `ToolError` with a hint and no password.
- `schema_review` gains `fk_type_mismatch`, `column_collation_drift` and `utf8mb3_columns`; `health_check` gains section `schema_columns` and the `fk_type_mismatch` finding.
- `MCP_MAX_RESPONSE_KB` response budget (default 256, 0 disables) halves the longest lists of oversized results and sets `truncated` and `response_truncated`.
- `tools.py` split finished: `collectors/queries.py`, `collectors/activity.py` and `collectors/upgrade.py`; moved names are re-exported from `tools`.

### Round 11

- FastMCP server instructions are generated from the enabled tools (`TOOL_BLURBS`, filtered by `apply_tool_filter`), so they cannot drift from the tool list; drift tests in `tests/test_server.py`.
- Heartbeat-table replication lag (pt-heartbeat compatible): optional `MYSQL_HEARTBEAT_TABLE` (`schema.table`, validated, backtick-quoted, the only interpolated identifier) and `MYSQL_HEARTBEAT_WARN_SECONDS` (default 30, critical at 10x). `heartbeat` in `replication_status` and `health_check`; a missing table is fail-soft (`skipped_checks`); a finding when heartbeat lag and `Seconds_Behind_Source` differ by more than 60 s.
- `health_check` gains `min_severity` and `sections`: unselected sections are not run and are listed as skipped with reason `not requested`; findings below `min_severity` are dropped while `counts_by_severity` and `overall` keep every finding. Invalid names raise a `ToolError` listing the valid ones. `triage_overview` mentions both.
- `table_sizes`, `index_sizes`, `unused_indexes`, `schema_review`, `table_detail` and their partition, fragmentation, stale-statistics and detail helpers moved from `tools.py` to `collectors/schema.py` (re-exported from `tools`, no behavior or SQL change). `safer_step` itself lives in `advisor.py` and stays there. `tools.py` is about 620 lines shorter.
- `scripts/test-docker.sh`: fixed the line continuation in `start()`, optional `LOG_DRIVER` (default `none`) and `RUN_RM`, and the pytest exit code plus a container state and log tail are shown on failure.

- Round 11 integration tests (`tests/integration/test_round11_integration.py`: heartbeat table on the source created by the fixture only, missing table, `sections`, `min_severity`) run with `scripts/test-docker.sh -m integration` (`WITH_REPLICA=1`): mysql:8.4 46 passed, mariadb:11.8 45 passed and 1 skipped. Several earlier runs on a nearly full C: drive lost the host port-forward connection (WinError 10053/10061) in unrelated round 5-8 tests; the reruns after freeing space passed, so it is host flakiness, not a product failure.

### Round 10

- `unused_indexes`, `schema_review` (redundant indexes) and `table_detail` (`unused_candidate` indexes) carry a text-only `safer_step`: `ALTER INDEX ... INVISIBLE` on MySQL 8.0+, `IGNORED` on MariaDB 10.6+, a drop-only note on 5.7 and MariaDB 10.5. Executed on mysql:8.4 and mariadb:11.8 (see below).
- Optimizer histograms: `table_detail` (`histograms`, per-column `histogram`), `index_advice` (`histogram_notes`) and `schema_review` (`stale_histograms`, info, 30 days). Source is `information_schema.COLUMN_STATISTICS` (MySQL 8.0+) or `mysql.column_stats` (MariaDB); bind parameters only, fail-soft into `skipped_checks`; MySQL 5.7 issues no query. JSON fixtures in `tests/fixtures/histograms_*.json`.
- `client_activity` tool (sensitive group) and a `clients` section in `health_check`: connections per account and host, connect errors versus `max_connect_errors`, global `Aborted_connects` / `Connection_errors_*`.
- InnoDB, lock and deadlock collectors moved from `tools.py` to `collectors/innodb.py` (names re-exported from `tools`, no behavior change); the static SQL audit now globs `collectors/*.py`.
- `scripts/test-docker.sh`: disk preflight (aborts below the free-space threshold), tmpfs data directory, no container log driver, and cleanup of only the volumes the run created.
- Round 10 integration tests executed locally with `scripts/test-docker.sh` (`WITH_REPLICA=1`): histograms, `client_activity` (monitor account in per-account rows, connect-error fields) and `safer_step` (INVISIBLE on 8.4, IGNORED on 11.8) tests. mysql:8.4: 674 passed. mariadb:11.8: 673 passed, 1 skipped (errant GTID on the replica is skipped by design, covered by unit tests). Fixed a broken line continuation in `start()` of the script (container never started). New optional env `LOG_DRIVER`, `RUN_RM` for debugging; on failure the script prints the source container state and log tail. One early mariadb run lost the server connection mid-suite (host port forwarding); three later runs passed.

### Added

- Read-only enforcement in the `Session` layer: statement allow-list (`SELECT`, `SHOW`, `EXPLAIN FORMAT=JSON`, `WITH`; no `;` outside quotes, no executable comments, no `INTO OUTFILE/DUMPFILE`, `FOR UPDATE`, `LOCK IN SHARE MODE`, `GET_LOCK`) raising `ReadOnlyViolation` before the cursor; setup statements accept only `SET SESSION`. Session `lock_wait_timeout` from `MYSQL_LOCK_WAIT_TIMEOUT` (default 5). `tests/test_readonly_guard.py` includes a static audit of every SQL literal in `tools.py` and `advisor.py`, and `FakeSession` uses the same guard.
- `health_check` time budget `MYSQL_HEALTH_BUDGET_SECONDS` (default 20): sections run cheapest first, later ones are skipped with reason `time budget exhausted` and `budget_exhausted: true`; new `timings` map with `elapsed_ms` per section (injectable clock for tests).
- `workload_sample(interval_seconds, limit, schema)`: digest deltas over a window (calls/s, average latency, rows examined/s, rows sent/s, `no_index_used` and tmp disk table deltas), pure `compute_digest_deltas`, truncated digests flagged in `reset_digests`.
- `p95_ms` / `p99_ms` (`QUANTILE_95` / `QUANTILE_99`) in `top_queries` and `workload_sample` on MySQL 8.0+; absent with a `quantiles_note` on MariaDB and 5.7.
- `ddl_progress()`: running ALTER / CREATE INDEX / OPTIMIZE with stage, percent done, elapsed, naive ETA and the sessions queued behind its metadata lock (MySQL stage instruments, MariaDB `PROGRESS`, 5.7 processlist fallback; disabled instruments are listed in `skipped_checks`, never changed). `health_check` warns on DDL over 1 hour and is critical with 5 or more queued sessions. Mentioned in the `lock_contention` prompt.
- The integration tests for this round (`tests/integration/test_round8_integration.py`) were run on mysql:8.4 and mariadb:11.8 (`WITH_REPLICA=1`, `scripts/test-docker.sh`): 641 passed on 8.4.13, 640 passed and 1 skipped on 11.8.
- `MYSQL_REDACT_SQL` (default on): literals in every returned SQL text (processlist, sessions, lock waits, transactions, deadlocks, digests, plans) are replaced by `?` and comments dropped (`redact_sql`).
- Errant GTID detection in `replication_status` and `health_check` (`parse_gtid_set`, tagged GTIDs of 8.4, MariaDB `gtid_binlog_pos` vs `gtid_slave_pos`), new `gtid` section and advisor warning `errant_gtid`. Unit tests cover it and the integration test (`tests/integration/test_round7_integration.py`) ran on the replica of mysql:8.4 (passed); it is skipped on mariadb:11.8 by design (domain-server-seq GTIDs are covered by unit tests).
- `upgrade_check(target)`: read-only readiness for 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0 with rules as data in `advisor.py`, findings (severity, evidence, advice) and `skipped_checks`. MariaDB reports `unsupported_target`.
- Account review in `users` and the advisor: `native_password`, `remote_superuser`, `remote_without_tls`, `password_never_expires` flags and transitive role expansion on MySQL 8.0+ (cycle-safe, no secret columns selected).
- `MCP_ENABLED_TOOLS` / `MCP_DISABLED_TOOLS` and `--enable-tools` / `--disable-tools`, with the `sensitive` group. Unknown names exit 2, both lists together is an error. Prompts stay and name the disabled tools.
- `lock_waits`: `blocking_tree` with root blockers, direct and transitive waiter counts, longest
  wait and idle-in-transaction detection (`build_blocking_tree`, pure). `health_check` raises a
  critical `idle_transaction_blocking` finding and a warning when one root blocks 5 or more
  sessions. Suggested actions are text only.
- `session_detail(pid)`: one-thread drill-down (processlist, current and recent statements,
  wait, InnoDB transaction, locks held, metadata locks, memory, client program). Fixed SELECTs
  with `pid` as a bind parameter; unknown pid returns `found: false`. Mentioned in the
  `lock_contention` prompt.
- `table_detail(schema, table)`: one-table drill-down (size, columns, indexes with usage,
  foreign keys, triggers, partitions, statistics age, I/O, top digests, table-scoped findings).
  Names are bind parameters checked against `information_schema.TABLES`; unknown table returns
  `found: false`.
- `config_review`: replication/HA rules that depend on the server role (replica, source,
  standalone; detected with SHOW REPLICA STATUS and SHOW REPLICAS, MariaDB variants included):
  replica not read-only, `relay_log_recovery` OFF, `binlog_format` not ROW, `gtid_mode` not ON,
  `log_replica_updates` OFF on a replica, parallel workers without `replica_preserve_commit_order`
  (MySQL), `binlog_row_image=FULL` on a write-heavy source. Output gains `role` and
  `skipped_checks`; nothing fires on a standalone server. `health_check` reuses its replication
  section for the role.
- `schema_review`: `partitions` section (RANGE / RANGE COLUMNS without a `MAXVALUE` last bound,
  LIST without catch-all, more than 1024 partitions, skewed partitions). Thresholds in
  `storage_thresholds()`.

### Changed

- Replication, binlog, applier, GTID and cluster collectors moved from `tools.py` to `collectors/replication.py` (shared helpers in `collectors/_common.py`); `tools.py` imports the public names back. No behaviour change; `tests/test_readonly_guard.py` audits SQL in `collectors/` too.

### Fixed

- Integration tests of rounds 6 to 8 were finally exercised on mysql:8.4 and mariadb:11.8. Three test assertions were stale and were corrected, not weakened: `test_session_is_read_only` now expects the round 8 client-side `ReadOnlyViolation` and still proves the server-side refusal by bypassing the guard; `test_processlist_sees_running_query` matches `SLEEP(` because literals are redacted since round 2; `test_all_tools_through_mcp` passes the required arguments of `session_detail` and `table_detail`. No product code needed a fix.
- `scripts/test-docker.sh`: `--pull never`, image preflight (exit 3) and `MIN_FREE_GB` check (default 2, exit 4).

## [0.2.0] - 2026-11-12

Rounds 1 to 5 of the improvement work, grouped by tool. The server stays read-only: no tool
accepts free-form SQL and nothing here runs `KILL`, DDL or `SET GLOBAL`.

### Added

- `health_check`: one ranked report (critical, warning, info) across status, configuration,
  replication, transactions, locks and accounts; checks the account cannot run are listed in
  `skipped_checks`. Warns about a deadlock newer than one hour and names its tables and index.
- `config_review`: rule-based review of server variables, aware of MySQL versus MariaDB.
- `query_review`: ranked workload findings per statement digest.
- `explain_digest`: `EXPLAIN FORMAT=JSON` of a captured digest sample (never caller SQL, never
  `EXPLAIN ANALYZE`; only one complete `SELECT`).
- `index_advice`: candidate indexes for full-scan digests from `EXPLAIN` JSON, through the
  `explain_digest` safety gate. Advisory only.
- `deadlock_analysis`: parsed `LATEST DETECTED DEADLOCK` (MySQL 5.7/8.x and MariaDB) with the
  deadlock counter and `innodb_print_all_deadlocks`.
- `schema_review`: tables without a primary key, non-InnoDB tables, redundant indexes,
  non-utf8mb4 tables, AUTO_INCREMENT near its limit, tablespace fragmentation and stale InnoDB
  statistics (named thresholds documented in the README).
- `innodb_metrics`, `io_hotspots`, `error_log`, `memory_usage`, `status_sample`,
  `cluster_status` (Group Replication and Galera) and `access_check`.
- Four MCP prompts: `triage_overview`, `slow_query_investigation`, `replication_lag` and
  `lock_contention`. They contain no SQL and only reference existing tools.
- Bearer-token authentication for the HTTP transport (`MCP_AUTH_TOKEN`).
- Release workflow: tag `v*`, build, wheel smoke install, version-versus-tag check, publish to
  PyPI with OIDC trusted publishing.

### Changed

- Version is single-sourced from `src/mcp_mysql_ops/__init__.py` (hatch dynamic version);
  `--version` prints it.

## [0.1.0]

- First release: `server_info`, `server_status`, `processlist`, `connection_summary`,
  `long_transactions`, `lock_waits`, `top_queries`, `replication_status`, `innodb_status`,
  `table_sizes`, `index_sizes`, `unused_indexes`, `variables` and `users`.

[0.2.0]: https://github.com/Riquinho/mcp-mysql-ops/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Riquinho/mcp-mysql-ops/releases/tag/v0.1.0
