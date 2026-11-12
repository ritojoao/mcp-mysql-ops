# mcp-mysql-ops

Read-only [MCP](https://modelcontextprotocol.io) server for MySQL and MariaDB operations and monitoring,
built on [FastMCP](https://github.com/jlowin/fastmcp). It lets an assistant look at what a database server
is doing (sessions, locks, slow statements, replication, storage, configuration) without being able to change it.

Supported servers: MySQL 5.7, 8.0, 8.4 and MariaDB 10.6+ (tested in CI against
`mysql:5.7`, `mysql:8.0`, `mysql:8.4`, `mariadb:10.6`, `mariadb:11.4`, `mariadb:11.8`).

## Tools

| Tool | What it returns |
| --- | --- |
| `health_check` | **Start here.** One ranked report (`overall` ok/warning/critical): status counters, configuration, replication health, long transactions and history list length, row and metadata lock waits, risky accounts, InnoDB checkpoint age and dirty pages. Checks the account cannot run are listed in `skipped_checks` instead of failing the report |
| `config_review` | Rule-based findings over global variables (durability, binlog retention, slow log, `performance_schema`, TLS, `sql_mode`, buffer pool and redo size...), aware of MySQL vs MariaDB and the version. Returns `findings`, `counts_by_severity`, `checked_rules` |
| `server_info` | Flavor, version, uptime, data size, feature detection |
| `server_status` | Key counters with derived ratios (buffer pool hit rate, connection usage) and findings; optional `pattern` filter |
| `processlist` | Sessions with state, time and truncated query; optional `user`, `db`, `command` equality filters, minimum time |
| `connection_summary` | Connections grouped by user/host/db/state, plus thread counters |
| `long_transactions` | Open InnoDB transactions older than `min_seconds` |
| `lock_waits` | Row lock waits (blocking / waiting pid and query) and metadata lock waits |
| `top_queries` | Statement digests from `performance_schema`, ordered by total/avg latency, exec count, rows examined... |
| `query_review` | Ranked workload findings per statement digest (no index, rows examined per row sent, disk temp tables, sort merges, error rate, dominant statement); each finding carries a digest for `explain_digest`. Needs `performance_schema` |
| `error_log` | Recent entries from `performance_schema.error_log` (MySQL 8.0.22+) with counts by priority and top error codes; unavailable on MariaDB and 5.7 |
| `memory_usage` | Allocated memory from `performance_schema` (total, top events, by thread, by user) plus an upper-bound estimate from global variables |
| `replication_status` | Replica channels (`SHOW REPLICA STATUS`, falls back to `SHOW SLAVE STATUS`; MariaDB uses `SHOW ALL REPLICAS STATUS` so every multi-source `Connection_name` channel is listed), binlog position, connected replicas. On MySQL 8.0+ an `appliers` block adds per-channel coordinator and per-worker state, errors, lag and queue from `performance_schema`. The advisor raises a critical finding for a worker error and a lag warning per channel |
| `innodb_status` | `SHOW ENGINE INNODB STATUS` split into sections, history list length, deadlock section |
| `innodb_metrics` | Buffer pool hit ratio and dirty pages, redo log capacity and checkpoint age (parsed from `SHOW ENGINE INNODB STATUS`), purge and history list length, row lock counters, pending I/O, and the enabled `INNODB_METRICS` counters. Without `PROCESS` the redo section is `_unavailable` and `health_check` lists it in `skipped_checks` |
| `io_hotspots` | `performance_schema` I/O: table I/O by schema/table, file I/O by event and by file, top non-idle waits. Latencies in ms; optional `schema`, `limit` (1-200). Returns `_unavailable` when `performance_schema` is OFF |
| `table_sizes` | Largest tables (data, index, free bytes, rows); optional `fresh_stats` |
| `index_sizes` | Index sizes from `mysql.innodb_index_stats` |
| `unused_indexes` | Non-unique indexes never read since server start (`performance_schema` index I/O); UNIQUE indexes are never listed |
| `schema_review` | From `information_schema`: tables without a primary key, non-InnoDB tables, duplicate/redundant indexes, non-utf8mb4 tables, AUTO_INCREMENT columns over 75% of their type; optional `schema`, `limit` |
| `explain_digest` | `EXPLAIN FORMAT=JSON` of the sample captured for a digest from `top_queries`, with access types, full scans, filesort/temporary flags |
| `variables` | Important global variables, or those matching `pattern` |
| `users` | Accounts with auth plugin, lock/expiry state and risk flags. Password hashes are never returned |

Every tool is annotated `readOnlyHint`. Version differences are handled in `compat.py`, for example
`performance_schema.processlist` (MySQL 8.0.22+ with `performance_schema` ON, otherwise `information_schema.PROCESSLIST`; both need the `PROCESS` privilege to see other users' sessions), `SHOW REPLICA STATUS` vs `SHOW SLAVE STATUS`, `SHOW BINARY LOG STATUS` vs `SHOW MASTER STATUS`,
`performance_schema.data_locks` vs `information_schema.INNODB_LOCKS`, and `max_execution_time` vs
`max_statement_time`. When a view or privilege is missing, the affected section comes back as
`{"available": false, "reason": ...}` and the rest of the answer still works.

### Safety

- Each session runs `SET SESSION TRANSACTION READ ONLY` and a per-statement timeout (`MYSQL_QUERY_TIMEOUT`).
- No tool accepts free-form SQL; inputs are validated and query text in results is truncated.
- `explain_digest` takes a digest (`^[0-9a-f]{32,64}$`), never SQL. It explains the statement text that
  `performance_schema` captured (`QUERY_SAMPLE_TEXT` on MySQL 8+, otherwise the latest row in
  `events_statements_history_long` / `events_statements_history`; enable one of those consumers (plus `events_statements_current` on MariaDB) on MySQL 5.7 and
  MariaDB). A sample is explained only if it is a single, complete `SELECT` (or `WITH ... SELECT`) with no `;`,
  `INTO`, `@variables`, `FOR UPDATE/SHARE`, `LOCK IN SHARE MODE` and no truncation. It runs plain `EXPLAIN FORMAT=JSON`
  (never `EXPLAIN ANALYZE`), sets the default schema with the protocol call (not SQL text), and returns the digest
  text instead of the sample, so literal values are not exposed. The account still needs `SELECT` on the tables.
- Still, use a dedicated low-privilege account (below). Read-only mode does not stop a privileged account
  from, say, `KILL`; the server never issues such statements, the grants make sure nothing else can either.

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
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8000` | HTTP bind address |
| `MCP_AUTH_TOKEN` | none | Bearer token for the HTTP transport |
| `MCP_LOG_LEVEL` | `WARNING` | Python log level |

A bad number or inconsistent TLS/password settings stop the server at startup with a one-line message on
stderr and exit code 2. Secrets are never logged or echoed.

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

The idea comes from [MCP-PostgreSQL-Ops](https://github.com/call518/MCP-PostgreSQL-Ops); this is an independent
implementation for MySQL.

## License

MIT
