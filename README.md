# mcp-mysql-ops

Read-only [MCP](https://modelcontextprotocol.io) server for MySQL and MariaDB operations and monitoring,
built on [FastMCP](https://github.com/jlowin/fastmcp). It lets an assistant look at what a database server
is doing (sessions, locks, slow statements, replication, storage, configuration) without being able to change it.

Supported servers: MySQL 5.7, 8.0, 8.4 and MariaDB 10.6+ (tested in CI against
`mysql:5.7`, `mysql:8.0`, `mysql:8.4`, `mariadb:10.6`, `mariadb:11.4`).

## Tools

| Tool | What it returns |
| --- | --- |
| `server_info` | Flavor, version, uptime, data size, feature detection |
| `server_status` | Key counters with derived ratios (buffer pool hit rate, connection usage) and findings; optional `pattern` filter |
| `processlist` | Sessions with state, time and truncated query; filter by user, db, command, minimum time |
| `connection_summary` | Connections grouped by user/host/db/state, plus thread counters |
| `long_transactions` | Open InnoDB transactions older than `min_seconds` |
| `lock_waits` | Row lock waits (blocking / waiting pid and query) and metadata lock waits |
| `top_queries` | Statement digests from `performance_schema`, ordered by total/avg latency, exec count, rows examined... |
| `replication_status` | Replica channels (`SHOW REPLICA STATUS`, falls back to `SHOW SLAVE STATUS`), binlog position, connected replicas |
| `innodb_status` | `SHOW ENGINE INNODB STATUS` split into sections, history list length, deadlock section |
| `table_sizes` | Largest tables (data, index, free bytes, rows); optional `fresh_stats` |
| `index_sizes` | Index sizes from `mysql.innodb_index_stats` |
| `unused_indexes` | Indexes never read since server start (`performance_schema` index I/O) |
| `variables` | Important global variables, or those matching `pattern` |
| `users` | Accounts with auth plugin, lock/expiry state and risk flags. Password hashes are never returned |

Every tool is annotated `readOnlyHint`. Version differences are handled in `compat.py`, for example
`SHOW REPLICA STATUS` vs `SHOW SLAVE STATUS`, `SHOW BINARY LOG STATUS` vs `SHOW MASTER STATUS`,
`performance_schema.data_locks` vs `information_schema.INNODB_LOCKS`, and `max_execution_time` vs
`max_statement_time`. When a view or privilege is missing, the affected section comes back as
`{"available": false, "reason": ...}` and the rest of the answer still works.

### Safety

- Each session runs `SET SESSION TRANSACTION READ ONLY` and a per-statement timeout (`MYSQL_QUERY_TIMEOUT`).
- No tool accepts free-form SQL; inputs are validated and query text in results is truncated.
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

The HTTP endpoint is `http://127.0.0.1:8000/mcp`. **It has no authentication.** Keep it on localhost or put it
behind something that authenticates; binding to another address logs a warning.

### Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `MYSQL_HOST` | `127.0.0.1` | Server host |
| `MYSQL_PORT` | `3306` | Server port |
| `MYSQL_USER` | `root` | Account (use the monitoring account) |
| `MYSQL_PASSWORD` | empty | Password |
| `MYSQL_DATABASE` | none | Default schema |
| `MYSQL_SOCKET` | none | Unix socket instead of TCP |
| `MYSQL_SSL_CA` | none | CA file; enables TLS |
| `MYSQL_CONNECT_TIMEOUT` | `10` | Seconds |
| `MYSQL_QUERY_TIMEOUT` | `30` | Per-statement limit in seconds |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8000` | HTTP bind address |
| `MCP_LOG_LEVEL` | `WARNING` | Python log level |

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
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
DB_IMAGE=mariadb:11.4 WITH_REPLICA=1 scripts/test-docker.sh
```

`scripts/test-docker.sh` starts throwaway `prova-mysql-ops-*` containers (with `--rm` and tmpfs data dirs),
optionally a GTID replica, runs the whole suite, and removes the containers and network on exit, failure included.
Set `DOCKER` to change the docker command (for example `DOCKER="wsl -d Ubuntu -e docker"`).

The idea comes from [MCP-PostgreSQL-Ops](https://github.com/call518/MCP-PostgreSQL-Ops); this is an independent
implementation for MySQL.

## License

MIT
