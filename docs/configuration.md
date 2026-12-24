# Configuration and security reference

Environment variables, multi-instance targets, connection behaviour and the security model.
For installation and client configuration see the [README](../README.md); for the tools see [tools.md](tools.md).

## Environment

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
| `MYSQL_QUERY_TIMEOUT` | `30` | Per-statement limit in seconds. `0` disables it; a negative or out-of-range value stops startup |
| `MYSQL_HEALTH_BUDGET_SECONDS` | `20` | Time budget of one `health_check` call in seconds; remaining sections are skipped (`budget_exhausted`). `0` disables the budget |
| `MYSQL_LOCK_WAIT_TIMEOUT` | `5` | Session `lock_wait_timeout` in seconds, so information_schema/SHOW reads give up fast instead of queueing behind DDL metadata locks (`0` leaves the server default; ignored on servers without it) |
| `MYSQL_HEARTBEAT_TABLE` | unset | pt-heartbeat table as `schema.table` (`^[A-Za-z0-9_$]{1,64}\.[A-Za-z0-9_$]{1,64}$`, otherwise startup fails with a config error). It is backtick-quoted and is the only identifier this server ever puts into SQL. Enables `heartbeat` in `replication_status` and `health_check` |
| `MYSQL_HEARTBEAT_WARN_SECONDS` | `30` | Heartbeat lag that raises a warning in `health_check`; critical at 10 times this value |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8000` | HTTP bind address |
| `MCP_AUTH_TOKEN` | none | Bearer token for the HTTP transport |
| `MCP_LOG_LEVEL` | `WARNING` | Python log level |
| `MCP_AUDIT_LOG` | unset | `stderr` or a file path: append one JSON line per tool call (time, tool, target, duration, outcome; never arguments or results) |
| `MYSQL_REDACT_SQL` | `true` | Replace literals in returned SQL text with `?` and drop comments. Also removes row values and statement text from `innodb_status`, replication errors and the error log |
| `MYSQL_SCHEMA_SCAN_LIMIT` | `20000` | Row cap for information_schema scans (1000 to 1000000). Scaled per scan: tables x1, columns and partitions x2.5, statistics x5. A capped result is flagged with the real count (queried only when a cap is hit); target files inherit it from the shared environment |
| `MCP_ENABLED_TOOLS` | none | Comma list: expose only these tools (flag `--enable-tools`) |
| `MCP_DISABLED_TOOLS` | none | Comma list: hide these tools (flag `--disable-tools`) |
| `MYSQL_TARGETS_FILE` | none | JSON file of named instances (see [Multiple instances](#multiple-instances)). A bad file stops startup with exit code 2 |
| `MYSQL_FINDINGS_FILE` | none | TOML (`.toml`, Python 3.11+) or JSON file that suppresses accepted findings and overrides numeric rule thresholds (see [Finding suppression and thresholds](#finding-suppression-and-thresholds)). Path only, never secrets; a bad file stops startup with exit code 2 |
| `MYSQL_CONNECT_RETRIES` | `2` | Extra attempts when opening a connection fails with client error 2002, 2003, 2006 or 2013 or a socket error, waiting 0.5 s then 1 s. Connect and version handshake only; never 1045 or 1040, never after a tool's first query. `0` disables |
| `MCP_MAX_RESPONSE_KB` | `256` | Largest tool response in KiB of JSON; above it the longest lists are halved until it fits (see Response size budget). `0` disables |

Tool lists accept tool names and the group `sensitive` (`users`, `session_detail`, `processlist`, `error_log`, `explain_digest`, `account_workload`, `client_activity`, `slow_log`, `innodb_status`). An unknown name exits with code 2 and prints the valid names; setting both lists is an error. Prompts are kept when a tool they mention is removed: each prompt then ends with a line naming the disabled tools, so the client knows why a step is unavailable.

A bad number or inconsistent TLS/password settings stop the server at startup with a one-line message on
stderr and exit code 2. Secrets are never logged or echoed.

## Finding suppression and thresholds

`MYSQL_FINDINGS_FILE` points to a read-only TOML or JSON file with two optional sections. It holds no
secrets and the server never writes it. A file that cannot be read, is not valid, names an unknown
finding code or threshold key, or has a value of the wrong type stops startup (exit code 2,
`--doctor` reports it) with a message that names the entry and never prints file contents.

```toml
suppress = [
  { code = "account_native_password", reason = "legacy ERP, tracked in OPS-12" },
  { code = "fk_type_mismatch", target = "shop.legacy_orders", reason = "scheduled for removal" },
]

[thresholds]
auto_increment_threshold_pct = 90
conn_headroom_warn_pct = 85
```

- `suppress`: each entry needs `code` (a code from `explain_finding`) and `reason`. The optional
  `target` limits the entry to findings whose title or detail contains that text (a table, schema,
  variable or account name). Matching findings leave `findings` and are listed in `suppressed`
  with their fields plus `suppressed_reason`; `counts_by_severity` and `overall` are recomputed
  without them. Nothing is dropped silently. It applies to every tool that returns a `findings`
  list, including `health_check`, `config_review`, `schema_review` and `query_review`; without
  the file results are unchanged and carry no `suppressed` key.
- `thresholds`: rule key (the constant name in lower case) to a number. Percent keys (`*_pct`) take
  0 to 100; counters and seconds take a whole number. `nan` and `inf` are rejected, and so is a warning
  value above its critical value. Keys: `conn_headroom_warn_pct`,
  `conn_headroom_crit_pct`, `conn_max_used_info_pct`, `conn_max_used_peak_pct`,
  `thread_cache_miss_warn_pct`, `thread_cache_min_connections`, `conn_errors_crit_count`,
  `conn_errors_crit_pct`, `binlog_cache_spill_pct`, `binlog_cache_spill_warn_pct`,
  `thread_cache_miss_pct`, `tls_cert_expiry_warn_days`, `auto_increment_threshold_pct`, `fragmentation_min_free_pct`,
  `stale_stats_age_days`, `stale_stats_rows_diff_pct`, `partition_count_warning`,
  `partition_skew_pct`, `capacity_dominance_pct`, `rollback_warn_pct`,
  `xa_prepared_warn_seconds`, `xa_prepared_critical_seconds`, `relay_space_warn_pct`, `gtid_executed_rows_warn`,
  `relay_space_critical_pct`, `client_errors_warning_pct`, `client_dominant_share_pct`,
  `account_dominant_share_pct`, `account_error_pct` and `account_no_index_pct`.

## Multiple instances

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

## Connection errors and retries

Opening a connection is retried `MYSQL_CONNECT_RETRIES` times (default 2, waiting 0.5 s then 1 s) for transient
failures only: client errors 2002, 2003, 2006, 2013 and socket errors. Authentication (1045) and too many connections
(1040) are never retried, and nothing is retried once a tool's first query has run. Errors come back as `ToolError`
text with a hint and never include a password: 1045, 1040/1203, 2002/2003 (unreachable after N attempts), 3024 and 1969
(statement timeout). Read-only guard violations pass through unchanged.

## Pre-flight check (doctor)

`mysql-ops-mcp --doctor` loads the settings (and `MYSQL_TARGETS_FILE`, checking every target), connects with the same
error mapping the tools use, and prints the server flavor, version and support status, the TLS mode, the number of
missing recommended grants, whether performance_schema is on, any critical or warning access finding, and the number
of enabled tools. It exits 0 when every target connected and 1 otherwise (2 for an invalid tool filter); a bad
configuration prints the error and exits 1. It also fails when `MCP_AUDIT_LOG` cannot be written. It is read-only, runs only the `access_check` queries, never prints the
password and does not start the server. `mysql-ops-mcp --version` prints the package version.

## Response size budget

A tool result above `MCP_MAX_RESPONSE_KB` (default 256) is trimmed: the longest list anywhere in the result is halved,
repeatedly, until it fits. Lists keep their head, so ranked `findings` keep the most severe entries. Each dict that
holds a trimmed list gets `"truncated": true` and the result gains a top-level `response_truncated`. `0` disables it.

The limit can still be exceeded. Trimming stops when no list is left to cut (every list has at most one item); the result is then returned over the limit, with the marker. Large strings and dicts are never cut.

## HTTP authentication

Set `MCP_AUTH_TOKEN` (environment variable only, never a CLI argument) to require
`Authorization: Bearer <token>` on every request; missing or wrong tokens get `401`. The token is never logged.
The comparison is constant time (`hmac.compare_digest`).

```bash
MCP_AUTH_TOKEN=... MYSQL_USER=mcp_monitor uv run mysql-ops-mcp --transport http --host 0.0.0.0
```

Binding HTTP to a non-loopback host without a token exits with code 2. To serve it unauthenticated anyway
(for example behind a proxy that authenticates), pass `--allow-unauthenticated`; a warning is logged.
Loopback hosts (`127.0.0.1`, `localhost`, `::1`) do not require a token. stdio is unaffected.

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
  (`Settings.from_env`, `tests/test_server.py` checks the tool list against the README and docs/tools.md).
- **Raw statement text.** `processlist`, `session_detail`, `lock_waits`, `long_transactions`,
  `deadlock_analysis`, `top_queries`, `query_review`, `explain_digest` and `slow_log` can return
  SQL text. With `MYSQL_REDACT_SQL` on (the default) `redact_sql` in `collectors/_common.py` replaces string and numeric
  literals, hex and bit values and IN-lists with `?` and drops comments. `innodb_status`, replication errors and
  `error_log` messages keep codes and object names and lose row values and statement text (`tests/test_redaction.py`,
  `tests/test_slow_log.py`). The `sensitive` group (`TOOL_GROUPS` in `server/`) covers `processlist`, `session_detail`,
  `explain_digest`, `slow_log`, `innodb_status` and the account and log readers; `MCP_DISABLED_TOOLS=sensitive` removes them.
- **Minimal grants.** The block below is what `access_check` expects; `tests/test_security_docs.py` fails if it
  drifts from `RECOMMENDED_GRANTS` and `assess_grants` in `rules/accounts.py`. `access_check` reports any privilege
  beyond monitoring as `access_excess_privileges`.
- **HTTP.** A non-loopback `--host` refuses to start without `MCP_AUTH_TOKEN` (bearer token) unless
  `--allow-unauthenticated` is passed (`main` in `server/`; `tests/test_server.py`). stdio has no network
  surface.
- **TLS and password.** `MYSQL_SSL_MODE`, `MYSQL_SSL_CA`, `MYSQL_SSL_CERT`/`MYSQL_SSL_KEY` and
  `MYSQL_SSL_VERIFY_IDENTITY` configure the database connection; `VERIFY_CA` and `VERIFY_IDENTITY` need a CA.
  `MYSQL_PASSWORD_FILE` keeps the password out of the environment and cannot be combined with `MYSQL_PASSWORD`;
  error messages never contain it (`Settings.from_env`; `tests/test_db.py`).

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

```sql
-- required
GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%';
GRANT SELECT ON performance_schema.* TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.user TO 'mcp_monitor'@'%';
-- required to see application tables (repeat per schema, or use *.*)
GRANT SELECT ON `your_schema`.* TO 'mcp_monitor'@'%';
-- MariaDB 10.5+ only
GRANT SLAVE MONITOR ON *.* TO 'mcp_monitor'@'%';
-- optional
GRANT SELECT ON sys.* TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.slow_log TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.db TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.innodb_index_stats TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.innodb_table_stats TO 'mcp_monitor'@'%';
-- optional, MySQL 8.0+ only
GRANT SELECT ON mysql.role_edges TO 'mcp_monitor'@'%';
GRANT SELECT ON mysql.default_roles TO 'mcp_monitor'@'%';
-- optional, MariaDB 10.4+ only
GRANT SELECT ON mysql.global_priv TO 'mcp_monitor'@'%';
```

## Monitoring account

```sql
CREATE USER 'mcp_monitor'@'%' IDENTIFIED BY '<strong password>';
GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%';
-- MariaDB 10.5+: SHOW SLAVE STATUS needs this as well
GRANT SLAVE MONITOR ON *.* TO 'mcp_monitor'@'%';
```

`SELECT ON *.*` is needed for `performance_schema`, `mysql.user` and `information_schema` sizes; narrow it to
`performance_schema.*`, `mysql.user`, your application schemas, and the optional `mysql` and `sys` tables
under [Security model](#security-model) if you prefer. Most sections you leave out show as unavailable or
under `skipped_checks`. Application tables are the exception: without `SELECT` on their schemas,
`table_sizes`, `index_sizes`, `unused_indexes`, `schema_review` and `table_detail` see no user tables, and
only `access_check` reports the missing grant. Listing connected replicas (`SHOW REPLICAS`) needs
`REPLICATION SLAVE`; without it that section is reported unavailable, which is fine for most setups.
