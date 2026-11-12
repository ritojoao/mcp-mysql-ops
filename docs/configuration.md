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
| `MYSQL_SCHEMA_SCAN_LIMIT` | `20000` | Row cap for information_schema scans (1000 to 1000000). Scaled per scan: tables x1, columns and partitions x2.5, statistics x5. A capped result is flagged with the real count (queried only when a cap is hit); target files inherit it from the shared environment |
| `MCP_ENABLED_TOOLS` | none | Comma list: expose only these tools (flag `--enable-tools`) |
| `MCP_DISABLED_TOOLS` | none | Comma list: hide these tools (flag `--disable-tools`) |
| `MYSQL_TARGETS_FILE` | none | JSON file of named instances (see [Multiple instances](#multiple-instances)). A bad file stops startup with exit code 2 |
| `MYSQL_CONNECT_RETRIES` | `2` | Extra attempts when opening a connection fails with client error 2002, 2003, 2006 or 2013 or a socket error, waiting 0.5 s then 1 s. Connect and version handshake only; never 1045 or 1040, never after a tool's first query. `0` disables |
| `MCP_MAX_RESPONSE_KB` | `256` | Largest tool response in KiB of JSON; above it the longest lists are halved until it fits (see Response size budget). `0` disables |

Tool lists accept tool names and the group `sensitive` (`users`, `session_detail`, `processlist`, `error_log`, `explain_digest`, `account_workload`, `client_activity`, `slow_log`). An unknown name exits with code 2 and prints the valid names; setting both lists is an error. Prompts are kept when a tool they mention is removed: each prompt then ends with a line naming the disabled tools, so the client knows why a step is unavailable.

A bad number or inconsistent TLS/password settings stop the server at startup with a one-line message on
stderr and exit code 2. Secrets are never logged or echoed.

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

`mcp-mysql-ops --doctor` loads the settings (and `MYSQL_TARGETS_FILE`, checking every target), connects with the same
error mapping the tools use, and prints the server flavor, version and support status, the TLS mode, the number of
missing recommended grants, whether performance_schema is on, any critical or warning access finding, and the number
of enabled tools. It exits 0 when every target connected and 1 otherwise (2 for an invalid tool filter); a bad
configuration prints the error and exits 1. It is read-only, runs only the `access_check` queries, never prints the
password and does not start the server. `mcp-mysql-ops --version` prints the package version.

## Response size budget

A tool result above `MCP_MAX_RESPONSE_KB` (default 256) is trimmed: the longest list anywhere in the result is halved,
repeatedly, until it fits. Lists keep their head, so ranked `findings` keep the most severe entries. Each dict that
holds a trimmed list gets `"truncated": true` and the result gains a top-level `response_truncated`. `0` disables it.

## HTTP authentication

Set `MCP_AUTH_TOKEN` (environment variable only, never a CLI argument) to require
`Authorization: Bearer <token>` on every request; missing or wrong tokens get `401`. The token is never logged.

```bash
MCP_AUTH_TOKEN=... MYSQL_USER=mcp_monitor uv run mcp-mysql-ops --transport http --host 0.0.0.0
```

Binding HTTP to a non-loopback host without a token exits with an error. To serve it unauthenticated anyway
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

Report vulnerabilities as described in [SECURITY.md](../SECURITY.md).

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
