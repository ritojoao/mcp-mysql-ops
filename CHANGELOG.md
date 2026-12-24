# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.17.0] - 2026-12-24

### Verified

- The full suite with the replica block ran with no failure on `mysql:5.7` (5.7.44, 2676 passed, 12 skipped), `mysql:8.0` (8.0.46, 2683 passed, 5 skipped), `mysql:8.4` (8.4.13, 2683 passed, 5 skipped), `mariadb:10.6` (10.6.28, 2679 passed, 9 skipped), `mariadb:10.11` (10.11.20, 2680 passed, 8 skipped), `mariadb:11.4` (11.4.14, 2680 passed, 8 skipped) and `mariadb:11.8` (11.8.10, 2680 passed, 8 skipped).

### Security

- `innodb_status` no longer returns statement text or record data while `MYSQL_REDACT_SQL` is on. It also joined the `sensitive` tool group.
- Replication errors, `error_log` messages and the raw `Last_Error` columns lose row values and statement text while redaction is on. Error codes, GTID sets, and the names of objects and log files in the usual message forms stay.
- Binary log events that carry a statement, including MariaDB compressed query events, are redacted.
- `explain_digest` redacts literals in sort, grouping and partitioning expressions of the plan.

### Added

- `users` returns `schema_privileges` and the flags `write_on_mysql_schema` and `global_write_privileges`. It says when the list of schema grants was cut.
- `users` returns `require_secure_transport` and `default_password_lifetime`.
- `backup_readiness` returns `platform`, and `retention.note` when the retention cannot be judged or purge is held back.
- `connection_summary` takes `limit` (default 50, at most 1000).
- `variables` takes `limit` (default 200, at most 2000) and returns `truncated` and `total` when it cuts the matches of a pattern.
- `lock_waits` sets `truncated` when a list reaches `limit`.
- A runnable lock pile-up demo in `examples/lock-pileup/`.

### Changed

- On RDS and Aurora, `config_review`, `health_check` and `backup_readiness` no longer judge the binary log expiry variables. The rules are listed in `skipped_checks` with the place of the real setting. On Aurora `binlog_disabled` and `backup_no_pitr` are skipped too. Tested with mocked rows only.
- `MYSQL_FINDINGS_FILE` rejects `nan`, `inf` and warning thresholds above the matching critical threshold.
- A negative or out-of-range `MYSQL_QUERY_TIMEOUT` or `MYSQL_LOCK_WAIT_TIMEOUT` stops startup.
- Refusing unauthenticated HTTP exits with code 2, like other configuration errors.
- `upgrade_check`: `upgrade_deprecated_column_types` lists the affected columns (at most 50) and says when only the first 50 schemas are listed.
- The package depends on `pymysql[ed25519,rsa]`, so MariaDB accounts that use ed25519 can connect.
- `scripts/test-docker.sh` no longer runs `docker image prune` on the host. `PRUNE_DANGLING` is gone. The free disk check works on Linux and macOS without `FREE_PATH`.

### Fixed

Accounts:

- `access_check` and `--doctor` report a missing `SELECT` on application schemas, and the documented grants include it.
- Locked MariaDB accounts, including `mariadb.sys`, are no longer assessed as usable, and `risky_count` leaves out locked accounts and roles.
- MariaDB accounts can be flagged `remote_without_tls`, and the `mysql_native_password` advice there suggests ed25519.
- A `bind_address` list with only loopback addresses is no longer treated as network-facing.

Replication and failover:

- Errant GTIDs that cannot be proven local are reported as unverified. In `failover_readiness` they no longer block a promotion: the `errant` check is `skipped` and says how to settle it.
- MySQL tagged GTIDs are compared as separate sequences, and MariaDB local writes hidden by later replicated events are detected.
- Delayed replicas and left-over pt-heartbeat rows no longer raise false lag findings.
- `cluster_status` detects Group Replication on MySQL 5.7.
- `gtid_executed` bloat is no longer reported on MySQL 8.0.23 and later.
- `failover_readiness` measures the binary log gap only on the channel that follows this source, reports an Aurora reader or writer, lists replicas above the caps, and names the error code and endpoint of an unreachable target.

Backup and binary log:

- `backup_readiness` and `config_review` no longer assume automatic purge when `binlog_expire_logs_auto_purge` is OFF, or while MariaDB waits for `slave_connections_needed_for_purge` replicas.
- `backup_readiness` reports `read_only` as true when only `super_read_only` is OFF.
- `health_check` lists the checks that `backup_readiness` skipped.

Locks and InnoDB:

- `lock_waits` keeps pending metadata lock requests and their holders within `limit`, and returns `object_schema` and `object_name` separately on MariaDB and MySQL 5.7. `row_lock_waits` counts waiting sessions, not wait edges.
- The deadlock parser reads shared record locks and `AUTO-INC` table locks.
- Prepared XA branches of disconnected sessions are counted from `SHOW ENGINE INNODB STATUS`.
- With `performance_schema=OFF`, the transaction advice is a configuration change and restart instead of instrument updates.
- `innodb_status` reports section names that do not exist or that the server did not print.

Queries and indexes:

- `top_queries` keeps its regression baseline per schema filter.
- `digest_detail` percentiles include every histogram bucket when a digest runs in two or more schemas, and it no longer reports every digest as the dominant statement.
- `explain_digest` and `index_advice` use `performance_schema_max_sql_text_length` to detect a cut sample. Findings recommend `explain_digest` only for statements it accepts.
- `index_advice` no longer counts invisible or ignored indexes as usable, and recognises an index whose equality columns are in another order.
- Redundant-index advice compares key direction and visibility, and is not given from a capped or timed-out scan.
- `table_detail` no longer suggests dropping the only index of a foreign key, and reads current `AUTO_INCREMENT` and statistics on MySQL 8.0 and later.
- `schema_diff` no longer reports integer display widths, MariaDB quoted defaults or `utf8`/`utf8mb3` naming as differences. It reports index direction and visibility.
- Fragmentation in `schema_review` covers partitioned tables, and a capped partition scan no longer raises a false missing-MAXVALUE warning.
- `unused_indexes` returns `count` and `truncated`.

DDL and upgrades:

- `ddl_progress` counts sessions waiting behind a DDL when the metadata lock instrument is disabled, and recognises more MariaDB index statements.
- `ddl_advice` on MySQL reports `lock: DEFAULT` for INSTANT operations, because the server rejects `ALGORITHM=INSTANT, LOCK=NONE`. Replica lag of `add_index` and `add_fk` follows the table size.
- `upgrade_check` compares MySQL 5.7 variables with the 5.7 defaults, reports `MAXDB`, and corrects the reserved words `INTERSECT`, `ARRAY`, `MEMBER`, `MANUAL` and `PARALLEL`.

Configuration review:

- `encryption_keyring_missing` is no longer hidden by the built-in `daemon_keyring_proxy_plugin`.
- `insecure_transport_allowed` is evaluated on MariaDB servers that have `require_secure_transport`.
- `optimizer_flag_disabled` reports `hash_join=off` only on MySQL 8.0.18, and `block_nested_loop=off` from 8.0.20.
- `thread_cache_min_connections` also applies to `thread_cache_small`, and `plugin_deprecated` gives no account advice for the MariaDB query cache plugin.

Server:

- A connection lost during a tool call fails the call instead of returning a partial report, and `health_check` does not store such a run for `since_last`.
- `since_last` no longer merges findings whose names differ only by digits, and `fleet_overview` never changes its baselines.
- TLS handshake failures, unreadable certificate files, lock wait timeouts and errors 1049, 1130, 1820, 1862 and 3159 come with a hint.
- Trimming a response could loop forever. The hint now names only parameters the tool accepts.
- The audit log has a line for unexpected exceptions, `explain_finding`, `list_targets`, `fleet_overview`, `config_drift` and `schema_diff`. `--doctor` fails when the log cannot be written.
- `config_drift` honours finding suppression, and fails with fewer than two configured targets.
- `client_activity` lists hosts that only have authentication errors.

## [0.16.3] - 2026-12-23

### Verified

- The full suite with the replica block ran with no failure on `mysql:8.0` (8.0.46, 2319 passed, 5 skipped), `mysql:8.4` (8.4.13, 2319 passed, 5 skipped), `mariadb:10.6` (10.6.28, 2315 passed, 9 skipped), `mariadb:10.11` (10.11.20, 2316 passed, 8 skipped), `mariadb:11.4` (11.4.14, 2316 passed, 8 skipped) and `mariadb:11.8` (2316 passed, 8 skipped). `tests/integration/VERIFIED.json` records the four older flavors for every module (2026-12-11).

### Fixed

- `ddl_progress` no longer fails with a `TypeError` when a pending metadata lock has no connection id (`PROCESSLIST_ID` is NULL in `performance_schema.threads`). That lock request is left out of `blocked_sessions` and `blocked_pids`.
- `MYSQL_CONNECT_TIMEOUT` outside 1 to 31536000 and `MYSQL_PORT` outside 1 to 65535 are refused at startup with a `ConfigError` that names the variable; before, `0` or a negative timeout failed at the first connect with a bare PyMySQL `ValueError`.
- `schema_review` no longer reports a partitioned InnoDB table as `missing_from_innodb_table_stats`, and `table_detail` shows its persistent statistics instead of "table has no row in mysql.innodb_table_stats". InnoDB keeps one row per partition (`tbl#p#part` on MySQL 8, `tbl#P#part` on 5.7 and MariaDB, plus `#sp#` for subpartitions) and none named after the table. The partition rows are now merged: oldest `last_update`, summed `n_rows`. A table whose own name contains `#p#` or `#P#` keeps its own row.
- `ddl_advice` no longer promises INSTANT or LOCK=NONE for `add_column`, `add_column_not_null_default`, `drop_column` and `optimize` on an InnoDB table with a FULLTEXT index. The hidden `FTS_DOC_ID` column forces a rebuild that blocks writes: MySQL answers `ALGORITHM=COPY, LOCK=SHARED` (checked on 8.0 and 8.4), MariaDB `ALGORITHM=INPLACE, LOCK=SHARED` (checked on 10.6 and 11.4). The server refused the old advice: MySQL with error 1846 for INSTANT, MariaDB with error 1845 for INSTANT and error 1846 (`Fulltext index creation requires a lock`) for LOCK=NONE.
- `unused_indexes` no longer lists the only index that serves a foreign key. The engine refuses to drop it (error 1553), so the `safer_step` advice could not be followed. `foreign_key_indexes_skipped` counts the skipped indexes; the `limit` now applies after they are dropped. When a second index also serves the key, both stay listed.
- `upgrade_check` no longer sends `VARIABLE_NAME IN ()` to `performance_schema.variables_info` when the upgrade step has no variable rules (8.4 -> 9.0, the default on 8.4): MySQL rejected it with a syntax error, so every default 8.4 report listed a false `variables_info` entry in `skipped_checks`. The query is skipped when there is nothing to look up.
- `transaction_health` (and the tools that embed it) reads the read-write and read-only transaction split on every MySQL series: `READ_WRITE` is a reserved word, the unquoted `AS read_write` alias was a syntax error, so the split was reported as unavailable with a syntax-error reason (checked on 8.0, 8.4 and 9.x); the alias is quoted.
- The read-only guard refuses `MASTER_GTID_WAIT()` (MariaDB) and `WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS()` (MySQL 5.7), blocking functions of the same class as `MASTER_POS_WAIT()`, which it already refused.
- MySQL 9.x (checked on 9.7.4): `config_review` plugin inventory no longer fails with a syntax error
  (`library` is a reserved word there, the alias is quoted); `explain_digest` and `index_advice` ask for
  `explain_json_format_version = 1`, because 9.x defaults to a version 2 plan tree that the plan readers
  do not understand (no scan was found, so no advice came back); `upgrade_check` on a server already
  on the newest series it knows returns `unsupported_target: true` with a reason instead of raising; `server_info`
  and `config_review` report MySQL 9.7 as an LTS series (the 9.7 manual names it the LTS after 8.4), not innovation.
- Tests: two regexes in `tests/test_storage_review.py` are raw strings, so the suite no longer warns about an invalid escape sequence; `tests/test_source_hygiene.py` fails on any such warning in `src` or `tests`. No change to the package.
- `scripts/test-docker.sh` and `scripts/record-fixtures.sh` are committed with mode 100755, as the README and CONTRIBUTING invoke them directly; `tests/test_script_modes.py` keeps the bit set.
- `days_to_full` no longer reads the wrong disk when the datadir only shares a string prefix with a mount point (for example `/var2` and `/var`); the mount must match on a path boundary.
- Replication health is `broken`, not `connecting`, when the IO thread is `Connecting` and the SQL thread is stopped.
- `binlog_never_purged` no longer advises `binlog_expire_logs_seconds` on MySQL 5.7 and MariaDB below 10.6.1, where the variable does not exist; it advises `expire_logs_days`.
- Connect no longer retries TLS failures (certificate verify, missing or unreadable CA file); they fail on the first attempt. A TLS EOF or close during the handshake is still retried.
- `upgrade_check` titles no longer present the 200-row cap as the exact count of accounts or partitioned tables; they say `at least 200`.
- `plugin_review` no longer counts roles and locked accounts in `remote_superusers`. On MariaDB only roles are left out, because `mysql.user` has no `account_locked` column there.
- `connection_summary` keeps the full IPv6 address in `client_host` instead of collapsing it to its first group or an empty string.
- `session_detail` statement and wait rows report `timer_ms: null` when performance_schema returns a NULL timer, instead of `0.0`.
- `users` expands roles on MySQL 8, where `mysql.user` has no `is_role` column: it reads `mysql.role_edges`, adds `is_role_account`, and no longer counts a locked role account in `risky_count` for `empty_password`. An unlocked account that is granted as a role keeps all its flags.
- `deadlock_analysis` no longer reports `found: true` with a `parse_error` when the server has logged no deadlock; `latest` is `{"found": false}`.
- Tests: the read-only guard suite pins the refusal of executable comments that hold no forbidden clause. No change to the package.
- `unused_indexes` no longer joins `performance_schema.table_io_waits_summary_by_index_usage` to `information_schema.STATISTICS`. MariaDB cannot push the join keys into `STATISTICS` and opened every table definition once per join-buffer pass: 13 s (limit 50) and 17 s (limit 1000) median for 4000 tables on 10.11.20; with `MYSQL_QUERY_TIMEOUT=10` the call failed with error 1969 (`max_statement_time exceeded`) after 10 s. The tool now reads the candidate indexes from `performance_schema`, then checks `NON_UNIQUE` in `STATISTICS` for at most 100 tables of one schema per statement, with constants in the `WHERE` clause: 0.23 s and 0.25 s on the same server, same rows in the same order.
- A digest (`explain_digest`, `digest_detail`) or a targets-file name that ends in a newline is refused; `$` in the validating patterns accepted a trailing `\n`, so they now match the whole string.

## [0.16.2] - 2026-12-21

### Changed

- The repository is now `ritojoao/mysql-ops-mcp`, the same name as the PyPI package and the registry listing. URLs, docs, CLI messages, the HTTP auth client id, the `program_name` connection attribute and the container entrypoint use that name. The `mcp-mysql-ops` command stays as an alias and the Python module stays `mcp_mysql_ops`. No other change since 0.16.1.

### Verified

- `uv run pytest`: 1914 passed, 110 skipped (integration tests need a live MySQL); `ruff check` clean.

## [0.16.1] - 2026-12-08

### Changed

- Registry listing name is now `io.github.ritojoao/mysql-ops-mcp`; the repository moved to `ritojoao/mcp-mysql-ops`. No code change.

### Verified

- `uv run pytest`: 1914 passed, 110 skipped (integration tests need a live MySQL); `ruff check` clean; `mcp-publisher validate` accepts `server.json`.

## [0.16.0] - 2026-12-08

First release on PyPI, as `mysql-ops-mcp`. It holds the HTTP auth, container build and read-only guard fixes from PRs #12 and #13.

### Added

- `MCP_AUDIT_LOG` (`stderr` or a file path): one JSON line per tool call with time, public tool name, target, duration and outcome; never arguments or results.
- `Dockerfile` (HTTP transport, non-root) and `server.json` for the MCP registry.
- `py.typed` marker, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue and PR templates.

### Changed

- Renamed the PyPI package to `mysql-ops-mcp`, because `mcp-mysql-ops` on PyPI belongs to another project. The new console script `mysql-ops-mcp` is added (so `uvx mysql-ops-mcp` works); `mcp-mysql-ops` stays as an alias. The Python module stays `mcp_mysql_ops`.
- `Dockerfile` installs runtime dependencies from `uv.lock` (`--require-hashes`) and the wheel with `--no-deps`; uv comes from `ghcr.io/astral-sh/uv:0.13.12`.

### Fixed

- `MCP_AUTH_TOKEN` is compared in constant time (`hmac.compare_digest`) by a small verifier instead of fastmcp's `StaticTokenVerifier`; an empty token is refused.
- Read-only guard refuses `WITH ... DELETE` / `WITH ... UPDATE` (MySQL 8.0 runs them).
- Read-only guard reads quotes in every way the server can (default, `NO_BACKSLASH_ESCAPES`, `ANSI_QUOTES`), so a string such as `'\'` can no longer hide `INTO`, `FOR UPDATE`, `;` or DML after it.
- Read-only guard refuses quoted names of refused functions (`` `sleep`(1) ``, `` `get_lock`(...) ``).
- Read-only guard refuses MariaDB sequence writes: `NEXTVAL()`, `SETVAL()`, `NEXT VALUE FOR` and `seq.nextval` (sql_mode=ORACLE). `LASTVAL()`, `PREVIOUS VALUE FOR` and `seq.currval` stay allowed.
- `explain_digest` gate also runs the read-only guard, so it refuses the same samples.
- `MYSQL_REDACT_SQL`: statement text whose quotes pair differently under `NO_BACKSLASH_ESCAPES` or `ANSI_QUOTES` (a backslash before a quote) or that any of those readings leaves a quote open (truncated sample) is masked whole, so no literal can come out unredacted. Such text no longer shows its non-literal parts.

### Verified

- Unit suite: 1914 passed, 110 skipped, coverage 94.42%.
- `DB_IMAGE=mysql:8.0.39 WITH_REPLICA=1 bash scripts/test-docker.sh -q`: 2018 passed, 5 skipped. That run was before this Verified section existed, so `test_changelog_has_a_verified_section_for_the_version` also failed there; it passes now.
- `uv build` gives `mysql_ops_mcp-0.16.0-py3-none-any.whl` and `mysql_ops_mcp-0.16.0.tar.gz`; the wheel in a clean venv and the Docker image both print `0.16.0` for `--version`.
- Injection probe against the 46 tools that take a string argument (MySQL 8.0.39, MariaDB 11.4, MySQL with `NO_BACKSLASH_ESCAPES,ANSI_QUOTES`; a user with write grants on a scratch table): payloads with `';`, `` `;``, `OR 1=1` and `UNION` reached the server only as escaped literals, and no row changed.

## [0.15.1] - 2026-11-12

### Fixed

- `tests/test_failover_privilege_matrix.py`: unit evidence for the source-side failover_readiness path (errors 1227/1064/1146 across MySQL 5.7/8.0/8.4 and MariaDB 10.6/11.8 degrade to note plus finding).
- `test_round33_integration` errant-GTID assertion now compares the finding with the measured gap (the harness replica carries 5 bootstrap transactions on MySQL 8.4).
- Read-only guard now also rejects `SELECT ... INTO @var` (any `INTO`) and `FOR SHARE`; a seeded
  mutation corpus (`tests/test_readonly_guard_fuzz.py`) covers write, multi-statement and
  comment-smuggled variants.
- Read-only guard also rejects side-effect and DoS functions in SELECT (`SLEEP`, `BENCHMARK`, `LOAD_FILE`,
  `RELEASE_LOCK`, `RELEASE_ALL_LOCKS`, `MASTER_POS_WAIT`, `SOURCE_POS_WAIT`,
  `WAIT_FOR_EXECUTED_GTID_SET`) when called as `NAME(`; names inside strings, comments and backtick
  identifiers stay allowed.
- Session unit tests (`tests/test_session_timeouts.py`): `open_session` picks `max_execution_time` (MySQL 5.7.8+/8.x) or `max_statement_time` (MariaDB 10.1.1+) plus `lock_wait_timeout`, and errors 1193/1231 on that SET do not break connect. The limit itself was already applied via `MYSQL_QUERY_TIMEOUT` (seconds); no new setting.

### Changed

- `rules/config.py` (1832 lines) is split into `config_memory.py`, `config_optimizer.py`, `config_plugins.py` and `config_drift.py`; `rules/schema.py` (1601 lines) into `schema_indexes.py`, `schema_columns.py`, `schema_partitions.py` and `schema_objects.py`. The original modules re-export every name, so imports are unchanged. No logic changed; `findings_config` threshold overrides also reach the moved constants.

### Verified

- Unit suite: 1785 passed, 110 skipped (integration skipped without a server).
- `test_round33_integration` passed on `mysql:8.4` and `mariadb:11.8` (5 passed, 1 skipped each, 2026-11-12). No MariaDB-specific differences found; no collector change needed. The ledger has no pending modules.

## [0.15.0] - 2026-11-12

### Added

- Proxy awareness (ProxySQL, MaxScale, MySQL Router, HAProxy) in `client_activity` and
  `failover_readiness`: a `proxy_in_path` block built from `session_connect_attrs`
  (`program_name` / `_client_name`, when readable) and proxy-like account user or host names.
  Accounts behind a proxy carry `via_proxy`, host_cache rows for the proxy address carry a hint
  that the source IP is the proxy. New rule codes `client_proxy_in_path` and
  `failover_proxy_in_path` (promotion must also update the proxy). Read-only, one extra SELECT.
- Golden output-shape snapshots in `tests/golden/` for `health_check`, `replication_status`,
  `config_review`, `table_detail` and `failover_readiness`, and `tests/test_golden_shapes.py`,
  which fails when a key is removed or retyped without a `Changed` entry naming the tool. The
  policy is in docs/tools.md, "Output stability".
- `tests/integration/test_round33_integration.py` (failover_readiness on a live source and
  replica, round 32 prompts).
- `docs/output-shapes.md`, generated by `scripts/gen_output_shapes.py` from the unit-test fake
  sessions: top-level keys and types of every registered tool, kept current by
  `tests/test_output_shapes_doc.py`. No change to the MCP wire format or tool schemas.
- `failover_privilege_missing` finding and an `unavailable_probes` block in `failover_readiness`.
- `scripts/verification_status.py` exits 1 with a one-line `NOT VERIFIED:` message on stderr while
  an integration module is pending, so CI and release checks cannot claim verification.

### Changed

- `rules/catalog.py` (1913 lines) is split into `catalog_security.py`, `catalog_config.py`,
  `catalog_innodb.py`, `catalog_workload.py`, `catalog_replication.py` and `catalog_schema.py`;
  `rules/catalog.py` aggregates them and exports the same names. No code changed.
- `failover_readiness` degrades on a low-privilege source: `SHOW REPLICAS`, binary log status,
  semi-sync and the Binlog Dump probe each report `unavailable` with a reason (errors 1227, 1142,
  1045 class) instead of failing or hiding the replicas; `replication_status` also records a
  refused GTID housekeeping or clone probe instead of raising. The round 33 integration test now
  grants the monitor `REPLICATION SLAVE` explicitly. Output of `failover_readiness` only grew keys.

### Verified

- Unit suite: 1650 passed, 110 skipped (integration skipped without a server).
- `test_round33_integration` was not run on any flavor (`mysql:8.4`, `mariadb:11.8`): `/c` had
  2.5 GB free, below the 3 GB preflight, so Docker was not started. Pending: docs/VERIFICATION.md.

## [0.14.0] - 2026-11-12

### Added

- `failover_readiness` tool (read-only): ranks replicas as promotion candidates. On the source it
  discovers replicas (`SHOW REPLICAS`, Binlog Dump threads) and matches them to the configured
  targets; on a replica it assesses that server alone. Checks applier, receiver, lag and delay,
  GTID gap and errant transactions against the source (MySQL GTID sets, MariaDB domains, binlog
  position without GTIDs), relay log applied, `read_only`, `log_bin`, `log_replica_updates`,
  `binlog_format`, GTID use, semi-sync and filters. Rule codes `failover_replica_*` and
  `failover_no_eligible_candidate`.

- MCP prompts `failover_readiness` and `maintenance_window`.

### Changed

- `tools.py` shrank from 1467 to about 600 lines: server info and status, accounts and access
  check, and error log and memory usage moved to `collectors/server.py`, `accounts.py` and
  `diagnostics.py`. Every name stays importable from `mcp_mysql_ops.tools`.

### Verified

- `test_round31_integration` (TLS inputs, session defaults, GTID table, clone blocks) passed on
  `mysql:8.4` and `mariadb:11.8` (3 tests each, 2026-11-12); no source change was needed.

## [0.13.0] - 2026-11-12

### Added

- TLS server posture in `config_review` and `health_check`: `tls_cert_expired` (critical),
  `tls_cert_expiring` (warning, threshold `tls_cert_expiry_warn_days`, default 30),
  `tls_legacy_protocols` and `tls_not_configured`. The certificate date comes from the
  `Ssl_server_not_after` status counter already fetched (no new SQL); a server that does not
  report it (managed services) skips the rules. New module `collectors/tls.py`.
- GTID and clone housekeeping in `replication_status` (MySQL only, fail-soft): `gtid_housekeeping`
  and `clone` blocks, findings `gtid_executed_table_bloat` and `clone_failed`, threshold
  `gtid_executed_rows_warn`. `replica_writable` is already covered by `replica_not_read_only`.
- Session defaults review in `config_review`: `session_defaults` block (one bounded `COUNT(*)`
  on `mysql.time_zone_name`, fail-soft), findings `tz_tables_not_loaded`, `sql_mode_weak` and
  `charset_server_non_default` (compared per flavor). `config_drift` highlights a `sql_mode`
  that differs between source and replica and raises `sql_mode_divergent`.

### Changed

- `server.py` is now the `server/` package: `core` (FastMCP instance, settings, `run`, error
  mapping), `diagnostics`, `replication`, `schema`, `queries`, `fleet`, `resources`, `prompts` and
  `cli` (tool filter, auth, doctor, `main`); no file is over 400 lines. Tool names, schemas,
  descriptions, prompts and resources are unchanged (sorted registry dump identical before and
  after). `mcp_mysql_ops.server.<name>` still resolves, and assigning `open_session`,
  `get_settings` or `_settings` on the package reaches the module that reads it, so existing
  monkeypatches work. The entry point stays `mcp_mysql_ops.server:main`.

### Documentation

- `docs/tools.md` and `docs/configuration.md` describe the new rules, the `gtid_executed_rows_warn`
  and `tls_cert_expiry_warn_days` thresholds, and the `server/` layout.

### Verified

- Unit suite (`uv run python -I -m pytest -q`): 1583 passed, 101 skipped, the same count before and
  after the package split; `ruff check`, `ruff format --check` and `mypy src` clean;
  `tests/test_protocol_e2e.py` 7 passed; the wheel built with `uv build` installs in a clean venv
  and `mcp-mysql-ops --version` prints 0.13.0.
- Not run: `tests/integration/test_round31_integration.py` on `mysql:8.4` and `mariadb:11.8`. The
  disk preflight failed (3.8 GB free on `/c`, 5 GB needed), so the module is listed as pending in
  `docs/VERIFICATION.md` and reported by `scripts/verification_status.py`.

## [0.12.0] - 2026-11-12

### Added

- `MYSQL_FINDINGS_FILE`: read-only TOML or JSON file (path only, no secrets) with
  `suppress = [{code, target?, reason}]` and `thresholds = {rule_key: number}`. Suppressed
  findings move from `findings` to a `suppressed` list with `suppressed_reason` (totals and
  `overall` recomputed) in every tool result with a `findings` list, applied in one place
  (`apply_suppressions` in `rules/_core.py`, called from `run` and `health_check`). Codes are
  validated against the finding catalog (`catalog.known_code`); unknown codes, unknown threshold
  keys and wrong types stop startup with a `MYSQL_FINDINGS_FILE:` config error. 28 numeric rule
  thresholds can be overridden (connection saturation, auto-increment, relay log space and
  others, listed in `docs/configuration.md`). New module `findings_config.py`; without the
  file nothing changes.

### Changed

- `auto_increment_risks` reads `AUTO_INCREMENT_THRESHOLD_PCT` at call time (its `threshold_pct`
  default is now `None`), so the override applies.

### Documentation

- `docs/configuration.md` and `docs/tools.md` describe `MYSQL_FINDINGS_FILE`; README mentions it.
- Not done this round: splitting `server.py` into a `server/` package. The tests read
  `server.__file__` as source (`test_param_validation`), assert `server.py` in the sdist
  (`test_packaging`) and monkeypatch module globals (`open_session`, `_settings`, `_REMOVED`),
  so the split needs test edits beyond import paths.

### Verified

- Unit suite (`uv run python -I -m pytest -q`): 1537 passed, 101 skipped; `ruff check`, `ruff format --check`
  and `mypy src` clean; `tests/test_findings_config.py` adds 21 tests. Python-only change, no
  integration run needed.

## [0.11.0] - 2026-11-12

### Added

- gh-ost and pt-online-schema-change leftovers: `schema_review` returns `osc_leftovers` (shadow
  tables `_<t>_gho`, `_ghc`, `_del`, `_new`, `_old` and `pt_osc_*` triggers, from two bounded
  `information_schema` queries) with findings `osc_orphan_shadow_table` (warning) and
  `osc_orphan_triggers` (critical); also in `health_check(sections=['engine_review'])`. The fix
  hint is text only (check `ddl_progress` and the processlist, mind the metadata lock).
- Encryption-at-rest and keyring posture in `config_review`: `encryption_default_off_with_keyring`,
  `encryption_logs_unencrypted`, `encryption_keyring_missing` and `encryption_key_in_file`
  (info or warning, version gated, skipped when a variable is absent), plus an
  `encryption_at_rest` encrypted table count in `config_review` and `schema_review` (fail-soft).
- Digest regression detection: `query_review` and `top_queries` return a `regression` block
  against the previous call of the same target (in process memory only; reset on any counter
  decrease; `new_digests`) and the warning `query_latency_regressed` (average latency per
  execution at least 2x with at least 20 executions).
- `slow` pytest marker: `uv run python -I -m pytest -q -m "not slow"` runs the unit suite in
  about 15 seconds; CI still runs everything.
- `tests/integration/test_round28_integration.py` (pending on both flavors, see
  `docs/VERIFICATION.md`).

### Verified

- Unit suite (`uv run python -I -m pytest -q`): 1515 passed, 101 skipped; `ruff check`, `ruff format
  --check` and `mypy src` clean. The new integration module `test_round28_integration` was not
  run: the drive had under 3 GB free, below the `scripts/test-docker.sh` preflight. It is listed
  as pending in `docs/VERIFICATION.md`.

## [0.10.0] - 2026-11-12

### Added

- Replication and binlog filter review: `replication_status` returns a `filters` section
  (`replicate_do_db`, `replicate_ignore_db`, `replicate_*_table`, `replicate_wild_*`,
  `replicate_rewrite_db` from the replica status columns and MariaDB variables, `binlog_do_db`
  and `binlog_ignore_db` from the binary log status, and bounded
  `performance_schema.replication_applier_filters` rows on MySQL 8.0.1+). Findings
  `replication_filter_statement_based` (database filters with statement or mixed logging) and
  `binlog_filter_pitr_gap` (binlog filter leaves databases out of point-in-time recovery), also
  in `config_review` and `health_check`. `config_drift` compares the filters between source and
  replica.
- Temporary tablespace review: `innodb_metrics` returns `temp_tablespace` (ibtmp1 and session
  temporary pool sizes, fail-soft; unavailable with a reason on MariaDB). Findings
  `ibtmp1_unbounded_autoextend`, `tmp_table_size_exceeds_heap` (`config_review`) and
  `innodb_temp_tablespace_large` (`innodb_metrics`, `health_check`).
- `fleet_overview(format="markdown")` renders the fleet as a Markdown report
  (`render_fleet_markdown`).
- `perf_schema_readiness` tool (collector in `collectors/activity.py`, rules in
  `rules/status.py`): `performance_schema` ON/OFF, disabled consumers and key instrument groups
  (statement, wait I/O, metadata locks, memory, transaction, InnoDB alter stages) each with the
  tools that lose data because of it, digest table overflow (NULL-digest share), digest text
  truncation against `performance_schema_max_digest_length` and the `Performance_schema_*_lost`
  counters. Findings `perf_schema_consumers_disabled`, `perf_schema_instruments_disabled`,
  `perf_schema_digest_overflow`, `perf_schema_digest_truncated` and `perf_schema_lost_counters`
  (catalog and `explain_finding`), run by `health_check` as section `perf_schema_readiness`.
  Advice is text only; no statement that changes settings is produced or run. Per-check
  fail-soft on a missing privilege.
- `table_detail` returns `stats_freshness`: persisted `n_rows` against `TABLE_ROWS`
  (`rows_drift_pct`), the index with the most `n_diff_pfx01` drift and the age of its
  `mysql.innodb_index_stats` row, the effective `innodb_stats_auto_recalc` and the per-table
  `STATS_PERSISTENT` / `STATS_AUTO_RECALC` / `STATS_SAMPLE_PAGES` from `CREATE_OPTIONS`. New
  finding `table_stats_drift` when drift is large and the table is hot
  (`table_io_waits_summary_by_table`). `ANALYZE TABLE` is described as a metadata-only write and
  is never run. MariaDB uses `mysql.innodb_table_stats` where present and reports
  `available: false` with a reason otherwise.
- `tests/test_env_docs.py`: every `MYSQL_*` / `MCP_*` variable named in `src/` must appear in
  `docs/configuration.md`, and no documented variable may be unused.

### Fixed

- `docs/tools.md`: removed a duplicated `account_workload` row from the output limits table.
- Integration tests that call every tool (`test_integration.py`, `test_low_privilege.py`) now pass
  the required `operation` argument to `ddl_advice`.

### Verified

Run against live servers (`scripts/test-docker.sh`, `WITH_REPLICA=1`; the ledger is
`tests/integration/VERIFIED.json`, listed in `docs/VERIFICATION.md`):

- `mysql:8.4` and `mariadb:11.8`: every integration module recorded in `VERIFIED.json` passed on
  both flavors, including `test_round22_integration` and `test_binlog_events_integration` on
  `mariadb:11.8`, `test_round25_integration` (`account_workload`, `digest_detail`,
  `health_check(format="markdown")`, `ddl_advice`), `test_round26_integration` (replication and
  binlog filters, temporary tablespace) and `test_round27_integration` (`perf_schema_readiness`,
  `table_detail.stats_freshness`).

NOT verified against a live server:

- The `table_stats_drift` finding and the `perf_schema_readiness` findings that need a degraded
  server (disabled consumers, full digest table, lost counters): exercised through fake sessions
  only; the live runs check shape and the healthy case.
- MySQL 5.7 and MariaDB versions other than 11.8 (fakes only).

Unit suite at the cut: 1469 passed, 98 skipped; ruff and mypy clean.

## [0.9.0] - 2026-11-12

### Added

- `account_workload(limit=20)` tool (collector `collectors/clients.py`, rules in
  `rules/queries.py`): statement load per `user@host` from
  `events_statements_summary_by_account_by_event_name` (MySQL 5.7+, MariaDB 10.5+), aggregated in
  Python over a bounded fetch: executions, total and average latency, latency share, rows
  examined against rows sent, errors, warnings, `no_index_used`, on-disk temporary tables and
  the top statement type. Findings `account_latency_dominant`, `account_error_rate_high` and
  `account_no_index_high` (catalog and `explain_finding` entries), fed into `health_check` as
  section `account_workload`. Empty table, instrumentation off or missing privilege degrade to a
  structured note. In the `sensitive` tool group.
- `digest_detail(digest, target=None)` tool: one-statement drill-down (all counters and one row
  per schema from `events_statements_summary_by_digest`, first and last seen, p50/p95/p99
  estimates from `events_statements_histogram_by_digest` on MySQL 8.0+, a redacted sample and the
  `query_review` rules applied to the digest). The digest is validated before any SQL, nothing
  is explained or executed (it points at `explain_digest`).
- `health_check(format="markdown")`: adds a `markdown` key with a ticket-ready report (new
  `report.py`, pure, no SQL): severity-ordered findings table, trimmed evidence, fix hints,
  `changes`, skipped checks, section timings and truncation notes, with pipes and newlines
  escaped and a size cap of 40% of `MCP_MAX_RESPONSE_KB`. `format="json"` is unchanged.
  `fleet_overview` keeps JSON only in this release.
- MCP resources `mysqlops://finding/{code}` (same payload as `explain_finding`; an unknown code
  is an error listing close matches) and `mysqlops://tools` (enabled tools with a one-line
  summary, honouring `MCP_ENABLED_TOOLS` / `MCP_DISABLED_TOOLS`).
- `docs/VERIFICATION.md`, `scripts/verification_status.py` and `tests/integration/VERIFIED.json`:
  a ledger of integration tests written but not yet run on mysql:8.4 and mariadb:11.8, with the
  command for each, and a unit test that fails when a new `tests/integration/test_*.py` is in
  neither the ledger nor the pending list.

### Verified

Run against live servers (`scripts/test-docker.sh`, one flavor at a time; the ledger is
`tests/integration/VERIFIED.json`, listed in `docs/VERIFICATION.md`):

- `mysql:8.4` and `mariadb:11.8`: every integration module recorded in `VERIFIED.json` passed on
  both flavors, except `test_round22_integration` and `test_binlog_events_integration`, which
  passed on `mysql:8.4` only.

NOT verified against a live server:

- The SQL of `account_workload` and `digest_detail`, `health_check(format="markdown")` and
  `ddl_advice` on `mysql:8.4` and `mariadb:11.8`. They were exercised through fake sessions
  (MySQL 5.7, 8.4, MariaDB 11.8) only. `tests/integration/test_round25_integration.py` is
  written but has not run: the disk preflight (3 GB free on `C:`) failed, so Docker was not
  started. It is listed as pending in `docs/VERIFICATION.md`; no pass is claimed.
- `test_round22_integration` (`--doctor`, `table_sizes(capacity=true)`, `partition_list`) and
  `test_binlog_events_integration` (`binlog_events`) on `mariadb:11.8`.
- MySQL 5.7 and MariaDB versions other than 11.8 (fakes only).

Unit suite at the cut: 1412 passed, 85 skipped; ruff and mypy clean.

## [0.8.0] - 2026-11-12

### Added

- `health_check(since_last=true)`: a `changes` block (`new`, `resolved`, `worsened`,
  `previous_run_at`) against the previous run of the same target, from an in-memory store of
  finding sets (code plus subject, at most 8 targets, nothing on disk, no SQL). A first run
  returns the block empty with a `note`.
- `binlog_events` tool: bounded `SHOW BINLOG EVENTS` (file checked against `SHOW BINARY LOGS`,
  position, limit capped at 200), counts by event type, redacted `Query` text, large-transaction
  flags and the info finding `binlog_large_transaction`. Degrades to a structured note without
  `REPLICATION SLAVE` or with `log_bin` off. MariaDB event names handled.
- `query_review`: per-digest finding `query_full_joins` from `SUM_SELECT_FULL_JOIN`, the sort
  merge finding now points at `sort_buffer_size` in `config_review`, and a `workload_mix`
  (executions, share and latency by statement type, read/write ratio), repeated in
  `health_check`.
- Integration tests for round 22 (doctor, capacity, range partitions) and `binlog_events`.
- `ddl_advice(schema, table, operation)` tool (collector `collectors/ddl_advice.py`, rules in
  `rules/ddl.py`): best ALGORITHM and LOCK (INSTANT, INPLACE, COPY) per operation for MySQL 5.7,
  8.0 (8.0.12, 8.0.28 and 8.0.29 differences), 8.4 and MariaDB 10.6+ and 11.8, table-rebuild
  risk, replica-lag risk (table size and `binlog_format`) and metadata-lock queue risk (count of
  long transactions). Reads only what `table_detail` reads plus `binlog_format` and
  `long_transactions`; it never emits or runs DDL, and the advice says to check with
  `ALGORITHM=INSTANT, LOCK=NONE` on a replica first.
- Engine and row-format review: findings `schema_non_innodb_user_tables`,
  `schema_old_row_format` and `schema_myisam_with_replication` in `schema_review` and in an
  opt-in `health_check` section `engine_review`. `tables_without_primary_key` gains `by_engine`.
  No new statement kinds; the tables query also selects `ROW_FORMAT`.
- Connection saturation: findings `conn_headroom_low`, `conn_max_used_ratio_high`,
  `thread_cache_miss_high` and `conn_errors_max_connections` in `health_check` and
  `server_status` (new `connection_saturation` block with thread cache hit %, aborted
  connects %, `Threads_running` against `innodb_thread_concurrency`). Flavor-safe hints, catalog
  and `explain_finding` entries.
- `scripts/record-fixtures.sh` and `scripts/record_fixtures.py`: record real-server traffic
  (mysql:8.4, then mariadb:11.8, one throwaway container at a time, `--rm`, tmpfs datadir, trap
  cleanup, preflight on disk and cached images) through a recording `Session` and scrub secrets,
  hostnames, IPs and SQL literals. `tests/real_fixtures.py` holds `RecordingSession`, `scrub` and
  `ReplaySession`; `tests/test_real_fixtures.py` replays `health_check`, `schema_review`,
  `binlog_events`, `table_detail` and `innodb_metrics` from `tests/fixtures/real/<flavor>/`.
  No fixtures are committed yet: C: had 2.8 GB free (preflight needs 3 GB), so the fixture
  tests skip when the directory is empty and the recorder, scrubber and replay are tested with
  a scripted session. Run `scripts/record-fixtures.sh` once disk allows and commit the JSON.

### Verified

- Unit suite `pytest -q`: 1380 passed, 85 skipped (fixture replay tests skip, no fixtures).
  `ruff check`, `ruff format --check` and `mypy src` clean; wheel builds as 0.8.0 and holds
  `ddl_advice`; release, doc-links and packaging tests pass. No Docker used.
- NOT run on MariaDB 11.8: the round 22 and round 23 integration tests (doctor, `table_sizes`
  capacity, `partition_list`, `binlog_events`). C: had 2.8 GB free, below the 3 GB preflight of
  `scripts/test-docker.sh`, so no container was started. Only mysql:8.4 ran them (round 22:
  75 passed, 6 skipped, 1 failed that is fixed in the tests).
- Real-server fixtures were not recorded for the same reason (see Added).

## [0.7.0] - 2026-11-12

### Added

- `mcp-mysql-ops --doctor`: pre-flight check of every target (connect, version, grants, TLS) that
  prints a report and exits non-zero on failure. `--version` already existed.
- `table_sizes(capacity=true)` and an opt-in `capacity` section in `health_check`: share of data,
  reclaimable free bytes, auto-increment headroom, stats age, InnoDB tablespace free extents and
  `days_to_full` only when the datadir free space is readable (MariaDB DISKS). Findings
  `capacity_top_table_dominates` and `capacity_free_space_reclaimable`.
- `table_detail` partitions: `partition_list` (per partition rows and bytes),
  `next_range_boundary_gap` and the `range_window_exhausted` finding. `partitions` stays a count.
- `tests/test_tool_contract.py`: read-only annotations, parameter docs, row bound or stated reason,
  README and docs/tools.md names.

### Changed

- Tool schemas now describe `limit`, `schema`, `target` and other shared parameters.
- `scripts/test-docker.sh` always cleans up on exit (trap), prunes untagged images and skips fstrim
  when the binary is missing in the WSL distro.

### Verified

- Unit suite (`pytest -q`): 1327 passed, 82 skipped (integration tests need Docker).
- Integration matrix (mysql 5.7/8.0/8.4, mariadb 10.6/11.4) runs in CI on push.

## [0.6.0] - 2026-11-12

### Added

- Version lifecycle: `compat.support_status` (lts, innovation, eol) in `server_info` and the
  `config_review` findings `version_eol` and `version_innovation`.
- MCP prompts `security_audit` and `upgrade_readiness` (seven prompts in total).
- `replication_status` relay block (`relay_log_space`, space percent against
  `relay_log_space_limit`, SQL thread backlog, `relay_log_purge`) and findings
  `replica_relay_space_high` and `replica_relay_purge_off`.
- `docs/clients.md` (client setup), README link, sdist hygiene test.
- `tests/integration/test_round19_integration.py`: backup_readiness fields, status-counter pack via
  `health_check`, schema diff between two created schemas, transaction and optimizer rules in
  `config_review`, version lifecycle and relay block.
- `tests/test_fix_hints_flavors.py`: `health_check` and `config_review` run over fake MySQL 5.7,
  8.0, 8.4 and MariaDB 10.6, 11.8 (plus variants with bad settings so many rules fire); no finding
  or SQL may use syntax the flavor lacks (`SET PERSIST`, `INVISIBLE`, `performance_schema.error_log`,
  `CHANGE REPLICATION SOURCE`, `SHOW REPLICA STATUS`, ...). The forbidden table follows `compat`.
- `tests/test_param_validation.py`: every tool from `list_tools()` is called with hostile
  `limit`, `schema`, `table`, `target`, `digest` and `pid` values; each call must return a result
  or a structured tool error, and hostile text must never appear as raw SQL.

### Fixed

- `processlist` and `error_log` accepted a `target` argument but never forwarded it, so they
  always queried the default server. Both now pass it on; a test checks that every tool with a
  `target` parameter uses it.
- `memory_usage` raised `IndexError` when the global memory total query returned no rows.
- `replica_not_read_only` recommended `SET PERSIST` on MySQL 5.7 and MariaDB, which lack it; the
  `config_drift_*` hint names `SET PERSIST` only for MySQL 8.0+.
- `mypy src` is clean (five Optional/Any narrowing errors in `collectors/_common.py`,
  `rules/schema.py` and `rules/config.py`); no behavior change.

### Verified

- `mypy src`: 0 errors. `ruff check .` clean.
- Unit suite (`pytest -q --ignore=tests/integration`): 1268 passed.
- `scripts/test-docker.sh` with `WITH_REPLICA=1`, whole suite including the round 18 and 19
  integration tests and the relay block on the replica: mysql:8.4 1346 passed (no skips);
  mariadb:11.8 1345 passed, 1 skipped. Both ran after the last source change. No integration
  failure needed a source fix. The deliberately broken hint check for
  `test_fix_hints_flavors.py` was run once locally (9 failures) and reverted.
- Not run: MySQL 5.7, 8.0 and MariaDB 10.6 against a real server (fake sessions only).

## [0.5.0] - 2026-11-12

### Added

- `schema_diff` tool: compares two schemas (or two targets) and reports tables, columns and
  indexes that exist on one side only or differ.
- `config_review` plugin inventory (loaded plugins and their status) and a transaction-health
  section fed by `information_schema.innodb_metrics` (counters only, read-only).
- Optimizer rule pack over `optimizer_switch` (default-on flags that were turned off) and scale
  guards: `MYSQL_SCHEMA_SCAN_LIMIT` bounds the schema-wide scans on servers with very many tables.
- Status-counter rule pack: `status_innodb_log_waits`, `status_binlog_cache_spill` and
  `status_tmp_files_growth`, wired into `health_check` and listed in `explain_finding`. Table open
  churn is already `table_open_cache_small` and is not repeated.
- `backup_readiness` tool and a `backup` section in `health_check`: log_bin, binary log retention
  (`binlog_expire_logs_seconds` / `expire_logs_days`), binlog files, durability, `binlog_format`,
  GTID, backup lock mechanism (`LOCK INSTANCE FOR BACKUP`, `BACKUP STAGE`, Percona backup locks)
  and whether the server is a replica. Findings: `backup_no_pitr`, `backup_retention_short`,
  `backup_binlog_format_not_row`, `backup_gtid_off`, `backup_lock_unavailable`. Only SHOW and
  SELECT run. Limit: `SHOW BINARY LOGS` has no timestamps, so the age of the oldest log is not
  reported (`span_days` is null with a note).
- `backup_and_capacity` MCP prompt (health_check, backup_readiness, table_sizes, schema_review,
  memory_usage, then a report); the server now has five prompts.
- `tests/test_output_bounds.py`: every tool with a `limit` has a documented cap, each tool fits
  `MCP_MAX_RESPONSE_KB` on a session full of wide rows, and a limit of 10**9 never reaches the
  database. `docs/tools.md` has an "Output limits" table.

### Changed

- `tests/test_release.py` lets Unreleased hold notes before a bump; the top dated section must
  still equal the package version and carry a `### Verified` section.

### Fixed

- `trim_to_budget` added its `response_truncated` marker after the final size check, so a
  trimmed response could exceed `MCP_MAX_RESPONSE_KB` by about 200 bytes (seen on `index_sizes`:
  16489 > 16384 bytes). The marker now counts toward the budget.

### Verified

- Unit suite: 1200 passed, 72 skipped (`pytest -q`, Python 3.13; skips are the integration tests).
- Integration, run through `scripts/test-docker.sh` with the full suite
  (`tests/integration/test_round18_integration.py` included):
  - `mysql:8.4` with a replica (`WITH_REPLICA=1`): 1267 passed, 0 skipped.
  - `mariadb:11.8`: 1262 passed, 5 skipped (the replica-only tests).
  - The only failures in both runs were the release-hygiene tests, which were red because this
    changelog section did not exist yet when those runs started.
- `backup_readiness` and the status-counter rules are covered by unit tests on 5.7, 8.4 and
  MariaDB fakes; they have no dedicated integration test yet.

## [0.4.0] - 2026-11-12

### Added

- `explain_finding(code)` tool and `mysqlops://findings` resource backed by `rules/catalog.py`
  (title, severity, category, meaning, how to verify, text-only remediation); unknown codes return
  the closest codes. `tests/test_finding_catalog.py` fails on drift in either direction.
- Integration tests: `test_low_privilege.py` (every tool degrades for USAGE-only and
  performance_schema-only accounts; error 1045 text carries no password) and
  `test_slow_log_integration.py` (grouped, redacted entries; `available=false` with advice when
  `log_output=FILE`). `scripts/test-docker.sh` starts the throwaway servers with
  `slow_query_log=ON`, `log_output=TABLE`, `long_query_time=0` as server flags.
- CI: Python 3.14 unit leg, coverage floor (`--cov-fail-under=89`, measured 93%) on the 3.13 leg
  with pytest-cov (dev only), `pip-audit` job on the locked runtime requirements, Dependabot
  (github-actions, pip, weekly).

### Changed

- README cut to quickstart, GRANT example and a one-line-per-tool table; per-tool details moved to
  `docs/tools.md`, environment and security reference to `docs/configuration.md`; link-check test.

### Verified

- Full integration (`scripts/test-docker.sh`, `WITH_REPLICA=1`, unit plus integration):
  mysql:8.4.13 1154 passed, 0 failed; mariadb:11.8 1153 passed, 1 skipped, 0 failed.
  An earlier mysql:8.4 run (35 failed, 7 errors, "connection refused") was not a product bug: the
  throwaway containers were SIGKILLed mid-run from outside (docker events showed kill/exit 137,
  no OOM) while another session was stopping its own containers; the only real defect was the
  integration all-tools loop calling `explain_finding` without its required `code` argument,
  fixed in the tests. Re-runs with a container event watcher showed no restarts or OOM.

## [0.3.0] - 2026-11-12

The server stays read-only: no tool accepts free-form SQL and nothing here runs `KILL`, DDL or
`SET GLOBAL`.

### Added

- `slow_log(limit, since_minutes, min_seconds)` tool (sensitive group): reads `mysql.slow_log` with one
  fixed SELECT (bound parameters, statement text redacted and truncated), returns entries plus
  statements grouped by redacted text with `examined_per_sent`. When `slow_query_log` is OFF or
  `log_output` lacks TABLE it returns `available: false` with advice text and never runs `SET`; an
  unreadable table (1044, 1142, 1143, 1146, 1227) is fail-soft. `health_check` gains the opt-in section
  `slow_log` (request it with `sections=["slow_log"]`) and the findings `slow_log_disabled` (info) and
  `slow_log_examined_ratio` (warning).
- `fleet_overview`: health_check summary for every configured target (worst first, at most 4 at once,
  time budget, unreachable targets reported with a hint instead of failing).
- `config_drift`: global variables that differ between targets; identity and volatile variables are
  ignored, read-only differences on replicas are `expected`, findings `config_drift_*`.
- Named multi-instance targets: `MYSQL_TARGETS_FILE` (JSON name to connection settings; inline `password`
  rejected; bad file exits 2), an optional `target` argument on every tool (`upgrade_check` renames its
  version argument to `target_version`, still accepting a version in `target`) and the `list_targets`
  tool. An unknown target raises a `ToolError` listing the valid names.
- Connection retry: `MYSQL_CONNECT_RETRIES` (default 2, 0.5 s then 1 s backoff) on client errors 2002,
  2003, 2006, 2013 and socket errors, connect and handshake only; never 1045 or 1040, never after a
  tool's first query. Errors 1045, 1040/1203, 2002/2003, 3024 and 1969 become a `ToolError` with a hint
  and no password.
- `MCP_MAX_RESPONSE_KB` response budget (default 256, 0 disables): the longest lists of an oversized result
  are halved and `truncated` and `response_truncated` are set.
- Semi-sync replication health: `replication_status` returns a `semi_sync` block (`enabled`, `status`,
  `clients`, `yes_tx`, `no_tx`, `timeout_ms`, `wait_point`) from the fixed
  `SHOW GLOBAL STATUS LIKE 'Rpl_semi_sync%'` plus the timeout, wait point, wait-for-count and replica
  variables (source/replica, legacy master/slave and MariaDB names). Absent plugin: `enabled: false`, no
  findings. Findings `semi_sync_fell_back_async` (critical), `semi_sync_no_replicas`,
  `semi_sync_no_tx_high` (above 1% of at least 1000 commits) (warning), `semi_sync_timeout_high` (above
  10000 ms) and `semi_sync_wait_point_after_commit` (info), fed into `health_check`.
- Managed-cloud awareness: `platform` (`name`, `managed`, `signals`) in `server_info`, `config_review` and
  `health_check` for RDS, Aurora, Cloud SQL and Azure. On a managed platform `local_infile_on`,
  `secure_file_priv_empty` and `replica_not_read_only` are reported in `skipped_checks` as
  `managed platform (<name>)`, provider accounts are left out of the account findings and binlog retention
  advice becomes provider text (the RDS procedures are never called). No new SQL.
- `access_check` expands the roles of the monitoring account (default roles from
  `mysql.role_edges`/`mysql.default_roles` and one `SHOW GRANTS FOR CURRENT_USER() USING <roles>` on MySQL
  8.0+, `CURRENT_ROLE()` on MariaDB). Without SELECT on `mysql.role_edges` the plain grants are used and
  `skipped_checks` says so. The "not expanded" caveat is gone. `users` shares the same role code.
- `schema_review` section `stored_objects` and `health_check` section `schema_objects`: definer audit of
  views, routines, triggers and events (four fixed `information_schema` SELECTs, `mysql.user`
  user/host/SUPER, `event_scheduler`). Findings `definer_missing` (critical for triggers and enabled
  events, warning otherwise), `definer_superuser_sql_security_definer` (warning for routines, info for
  views) and `events_enabled_scheduler_off`. Without SELECT on `mysql.user` the definer rules are skipped
  and listed in `skipped_checks`. Hosts match exactly or against account wildcards; MariaDB role definers
  are supported; mysql.sys, mysql.session, mysql.infoschema and mariadb.sys are skipped.
- `config_review` cache sizing and security rules: `table_open_cache_small`, `table_definition_cache_small`,
  `thread_cache_small`, `open_files_limit_low`, `query_cache_enabled`, `local_infile_on`,
  `skip_name_resolve_off`, `secure_file_priv_empty`, `innodb_file_per_table_off`,
  `transaction_isolation_non_default` (info). Rate rules need 10 minutes of uptime (`thread_cache_small`:
  1 hour and 1000 connections) and a missing variable skips the rule.
- `config_review` replication/HA rules that depend on the server role (replica, source, standalone;
  MariaDB variants included): replica not read-only, `relay_log_recovery` OFF, `binlog_format` not ROW,
  `gtid_mode` not ON, `log_replica_updates` OFF on a replica, parallel workers without
  `replica_preserve_commit_order` (MySQL), `binlog_row_image=FULL` on a write-heavy source. Output gains
  `role` and `skipped_checks`; nothing fires on a standalone server.
- `schema_review` gains `fk_type_mismatch`, `column_collation_drift`, `utf8mb3_columns`, `partitions`
  (RANGE / RANGE COLUMNS without a `MAXVALUE` last bound, LIST without catch-all, more than 1024
  partitions, skewed partitions) and `stale_histograms` (info, 30 days); `health_check` gains section
  `schema_columns` and the `fk_type_mismatch` finding.
- Optimizer histograms: `table_detail` (`histograms`, per-column `histogram`) and `index_advice`
  (`histogram_notes`) from `information_schema.COLUMN_STATISTICS` (MySQL 8.0+) or `mysql.column_stats`
  (MariaDB); bind parameters only, fail-soft into `skipped_checks`; MySQL 5.7 issues no query.
- `unused_indexes`, `schema_review` (redundant indexes) and `table_detail` (`unused_candidate` indexes)
  carry a text-only `safer_step`: `ALTER INDEX ... INVISIBLE` on MySQL 8.0+, `IGNORED` on MariaDB 10.6+, a
  drop-only note on 5.7 and MariaDB 10.5.
- `client_activity` tool (sensitive group) and a `clients` section in `health_check`: connections per
  account and host, connect errors versus `max_connect_errors`, global `Aborted_connects` /
  `Connection_errors_*`.
- Heartbeat-table replication lag (pt-heartbeat compatible): optional `MYSQL_HEARTBEAT_TABLE`
  (`schema.table`, validated, backtick-quoted, the only interpolated identifier) and
  `MYSQL_HEARTBEAT_WARN_SECONDS` (default 30, critical at 10x). `heartbeat` in `replication_status` and
  `health_check`; a missing table is fail-soft; a finding when heartbeat lag and `Seconds_Behind_Source`
  differ by more than 60 s.
- `health_check` gains `min_severity` and `sections`: unselected sections are not run and are listed as
  skipped with reason `not requested`; findings below `min_severity` are dropped while
  `counts_by_severity` and `overall` keep every finding. Invalid names raise a `ToolError` listing the
  valid ones. `health_check` also has a time budget `MYSQL_HEALTH_BUDGET_SECONDS` (default 20): sections
  run cheapest first, later ones are skipped with reason `time budget exhausted` and
  `budget_exhausted: true`, and a `timings` map gives `elapsed_ms` per section.
- Read-only enforcement in the `Session` layer: statement allow-list (`SELECT`, `SHOW`,
  `EXPLAIN FORMAT=JSON`, `WITH`; no `;` outside quotes, no executable comments, no `INTO OUTFILE/DUMPFILE`,
  `FOR UPDATE`, `LOCK IN SHARE MODE`, `GET_LOCK`) raising `ReadOnlyViolation` before the cursor; setup
  statements accept only `SET SESSION`. Session `lock_wait_timeout` from `MYSQL_LOCK_WAIT_TIMEOUT`
  (default 5).
- `workload_sample(interval_seconds, limit, schema)`: digest deltas over a window (calls/s, average
  latency, rows examined/s, rows sent/s, `no_index_used` and tmp disk table deltas), truncated digests
  flagged in `reset_digests`. `p95_ms` / `p99_ms` in `top_queries` and `workload_sample` on MySQL 8.0+;
  absent with a `quantiles_note` on MariaDB and 5.7.
- `ddl_progress()`: running ALTER / CREATE INDEX / OPTIMIZE with stage, percent done, elapsed, naive ETA
  and the sessions queued behind its metadata lock (MySQL stage instruments, MariaDB `PROGRESS`, 5.7
  processlist fallback; disabled instruments are listed in `skipped_checks`, never changed).
  `health_check` warns on DDL over 1 hour and is critical with 5 or more queued sessions.
- `MYSQL_REDACT_SQL` (default on): literals in every returned SQL text (processlist, sessions, lock waits,
  transactions, deadlocks, digests, plans) are replaced by `?` and comments dropped.
- Errant GTID detection in `replication_status` and `health_check` (tagged GTIDs of 8.4, MariaDB
  `gtid_binlog_pos` vs `gtid_slave_pos`), `gtid` section and warning `errant_gtid`.
- `upgrade_check(target)`: read-only readiness for 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0 with findings
  (severity, evidence, advice) and `skipped_checks`. MariaDB reports `unsupported_target`.
- Account review in `users`: `native_password`, `remote_superuser`, `remote_without_tls`,
  `password_never_expires` flags and transitive role expansion on MySQL 8.0+ (cycle-safe, no secret
  columns selected).
- `MCP_ENABLED_TOOLS` / `MCP_DISABLED_TOOLS` and `--enable-tools` / `--disable-tools`, with the `sensitive`
  group. Unknown names exit 2, both lists together is an error. Prompts stay and name the disabled tools.
  FastMCP server instructions are generated from the enabled tools.
- `lock_waits`: `blocking_tree` with root blockers, direct and transitive waiter counts, longest wait and
  idle-in-transaction detection. `health_check` raises a critical `idle_transaction_blocking` finding and
  a warning when one root blocks 5 or more sessions. Suggested actions are text only.
- `session_detail(pid)`: one-thread drill-down (processlist, current and recent statements, wait, InnoDB
  transaction, locks held, metadata locks, memory, client program); unknown pid returns `found: false`.
- `table_detail(schema, table)`: one-table drill-down (size, columns, indexes with usage, foreign keys,
  triggers, partitions, statistics age, I/O, top digests, table-scoped findings); unknown table returns
  `found: false`.
- `SECURITY.md` (private reporting through GitHub advisories, supported versions, scope) and a README
  "Security model" section whose grant list is checked against `access_check` by a test.
- Tests: stdio protocol end-to-end test (`tests/test_protocol_e2e.py`, subprocess with FakeSession data),
  version-matrix contract tests (`tests/test_version_matrix.py`) over MySQL 5.7.44, 8.0.21, 8.0.36,
  MariaDB 10.6.18, `rds-mysql-8.0` and `aurora-mysql-3` profiles, and a changelog-versus-package version
  test. The release workflow can be run by hand (`workflow_dispatch`) to build and smoke-test without
  publishing.

### Changed

- `scripts/test-docker.sh`: disk preflight (aborts below `MIN_FREE_GB`, default 3 when `mysql:8.4` and
  `mariadb:11.8` are both cached, otherwise 5), `--pull never` with image preflight (exit 3), tmpfs data
  directory (`size=${TMPFS_SIZE:-1g}`, `/tmp` 256m), `--memory ${DB_MEMORY:-1536m}` (`0` disables), no
  container log driver (`LOG_DRIVER`, `RUN_RM` for debugging), cleanup of only the volumes the run
  created, and the container state plus log tail shown on failure. A broken line continuation in
  `start()` was fixed.
- Internal layout only, no behaviour or SQL change: `tools.py` split into `collectors/` modules
  (`replication`, `innodb`, `schema`, `queries`, `activity`, `upgrade`, shared `_common`) with names
  re-exported from `tools`; `advisor.py` split into the `rules/` subpackage with every name re-exported;
  `safer_step` stays in `advisor.py`. The static SQL audit globs `collectors/*.py`.
- Test counts: unit 1068 passed, 62 skipped (the skips are integration tests without a server).
  Integration (`WITH_REPLICA=1 scripts/test-docker.sh -q -m integration`): mysql:8.4 62 passed, 0 skipped;
  mariadb:11.8 61 passed, 1 skipped (errant GTID: MariaDB uses domain-server-seq GTIDs, covered by unit
  tests). A first mysql:8.4 run lost the host port-forward connection in unrelated older tests (WSL host
  flakiness) and passed on rerun.

### Fixed

- Duplicate `_int_or_none` definition in `collectors/replication.py` (mypy `no-redef`).
- Stale integration test assertions were corrected, not weakened: `test_session_is_read_only` expects the
  client-side `ReadOnlyViolation` and still proves the server-side refusal by bypassing the guard;
  `test_processlist_sees_running_query` matches `SLEEP(` because literals are redacted;
  `test_all_tools_through_mcp` passes the required arguments of `session_detail` and `table_detail`; the
  `fixture_schema` foreign key now uses VARCHAR(20) to VARCHAR(30) (INT versus BIGINT keys are rejected by
  the servers).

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

[Unreleased]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.17.0...HEAD
[0.17.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.16.3...v0.17.0
[0.16.3]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.16.2...v0.16.3
[0.16.2]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.16.1...v0.16.2
[0.16.1]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.16.0...v0.16.1
[0.16.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.15.1...v0.16.0
[0.15.1]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.15.0...v0.15.1
[0.15.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ritojoao/mysql-ops-mcp/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ritojoao/mysql-ops-mcp/releases/tag/v0.1.0
