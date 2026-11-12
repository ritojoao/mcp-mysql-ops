# mcp-mysql-ops

Read-only [MCP](https://modelcontextprotocol.io) server for MySQL and MariaDB operations and monitoring,
built on [FastMCP](https://github.com/jlowin/fastmcp). It lets an assistant look at what a database server
is doing (sessions, locks, slow statements, replication, storage, configuration) without being able to change it.

Supported servers: MySQL 5.7, 8.0, 8.4 and MariaDB 10.6+ (tested in CI against
`mysql:5.7`, `mysql:8.0`, `mysql:8.4`, `mariadb:10.6`, `mariadb:11.4`, `mariadb:11.8`).

## Read-only guarantee

Every tool is annotated `readOnlyHint`. No tool accepts free-form SQL, every session runs
`SET SESSION TRANSACTION READ ONLY`, and a statement allow-list (`SELECT`, `SHOW`, `WITH`,
`EXPLAIN FORMAT=JSON`) is enforced before anything reaches the cursor. The server never issues `KILL`,
DDL or `SET GLOBAL`. Use a dedicated low-privilege account (below). Details:
[docs/configuration.md](docs/configuration.md#security-model).

## Install

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

```bash
uvx mcp-mysql-ops --version                  # run without installing
pipx install mcp-mysql-ops                   # or: pip install mcp-mysql-ops
```

From source:

```bash
git clone https://github.com/Riquinho/mcp-mysql-ops && cd mcp-mysql-ops
uv sync
uv run mcp-mysql-ops                                          # stdio
uv run mcp-mysql-ops --transport http --port 8000             # http://127.0.0.1:8000/mcp
uv run mcp-mysql-ops --doctor                                 # pre-flight: connect, grants, TLS; exit 0/1
```

## Quickstart: client configuration

Put the password in a file and point `MYSQL_PASSWORD_FILE` at it. All variables are in
[docs/configuration.md](docs/configuration.md#environment).

Integration tests written but not yet run on both flavors are listed in
[docs/VERIFICATION.md](docs/VERIFICATION.md).

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mcp-mysql-ops"],
      "env": {
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_PORT": "3306",
        "MYSQL_USER": "mcp_monitor",
        "MYSQL_PASSWORD_FILE": "/home/me/.secrets/mysql_monitor_password"
      }
    }
  }
}
```

Claude Code:

```bash
claude mcp add mysql-ops \
  -e MYSQL_HOST=127.0.0.1 -e MYSQL_USER=mcp_monitor \
  -e MYSQL_PASSWORD_FILE=/home/me/.secrets/mysql_monitor_password \
  -- uvx mcp-mysql-ops
```

Generic stdio client (any MCP client that starts a command):

```bash
MYSQL_HOST=127.0.0.1 MYSQL_USER=mcp_monitor MYSQL_PASSWORD_FILE=/run/secrets/mysql_pw \
  MYSQL_TARGETS_FILE=/etc/mcp-mysql-ops/targets.json \
  uvx mcp-mysql-ops
```

Cursor, Claude Desktop with several instances and Windows notes: [docs/clients.md](docs/clients.md).

`MYSQL_TARGETS_FILE` is optional and adds named instances (every tool then takes a `target`).
`MYSQL_FINDINGS_FILE` is optional too: a TOML or JSON file that suppresses accepted findings (listed under `suppressed` with their reason) and overrides numeric rule thresholds ([details](docs/configuration.md#finding-suppression-and-thresholds)).
For HTTP: `claude mcp add --transport http mysql-ops http://127.0.0.1:8000/mcp`; a non-loopback bind needs
`MCP_AUTH_TOKEN` (see [HTTP authentication](docs/configuration.md#http-authentication)).

## Minimum privileges

```sql
CREATE USER 'mcp_monitor'@'%' IDENTIFIED BY '<strong password>';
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

Missing privileges never break a call: the affected section comes back as
`{"available": false, "reason": ...}` or under `skipped_checks`. `access_check` reports what is missing
or excessive. More in [docs/configuration.md](docs/configuration.md#monitoring-account).

## Tools

| Tool | What it returns |
|---|---|
| `list_targets` | Configured database targets (name, host, port, user, TLS); no passwords. |
| `health_check` | Start here: ranked findings across config, workload, replication and storage, with `skipped_checks`. `format=markdown` adds a ticket-ready `markdown` report. `since_last=true` adds `changes` (new, resolved, worsened findings) against the previous run in the same server process (memory only). |
| `fleet_overview` | `health_check` summary for every configured target, worst first; `format=markdown` adds a one-row-per-target table. |
| `config_drift` | Global variables whose values differ between targets. |
| `schema_diff` | Table, column and index differences between two named targets. |
| `upgrade_check` | Read-only upgrade readiness for 5.7 to 8.0, 8.0 to 8.4 and 8.4 to 9.0. |
| `config_review` | Rule-based review of global variables (durability, binlog, logging, security, memory). |
| `server_info` | Version, flavor, support status (LTS, innovation, EOL), uptime, role flags, data size, managed platform. |
| `server_status` | Health summary from `SHOW GLOBAL STATUS`, optionally filtered by pattern. |
| `processlist` | Current sessions, longest running first, with filters. |
| `connection_summary` | Session counts by user, host, db and command against `max_connections`. |
| `client_activity` | Connections per account and connect errors per client host; reports `proxy_in_path` when ProxySQL, MaxScale, MySQL Router or HAProxy sits in front (the client host is then the proxy). |
| `account_workload` | Statement load, errors and full scans per account (`user@host`), with findings for a dominant, failing or index-less account. |
| `perf_schema_readiness` | Which `performance_schema` consumers and instruments are off, which tools lose data because of each, digest truncation and overflow, `*_lost` counters. Text advice only. |
| `slow_log` | Recent `mysql.slow_log` entries (log_output=TABLE), grouped by redacted statement. |
| `long_transactions` | Open InnoDB transactions older than a threshold, with history list length. |
| `lock_waits` | Who blocks whom, with the blocking statement. |
| `session_detail` | Drill-down on one thread: statements, locks, memory, DDL state. |
| `top_queries` | Heaviest statement digests from `performance_schema`. |
| `query_review` | Ranked workload findings per statement digest (disk temp tables, sort merges, full joins) and a workload mix by statement type with read/write ratio. |
| `index_advice` | Candidate indexes for full-scan digests. |
| `error_log` | Recent server error log entries with counts by priority. |
| `status_sample` | Per-second status rates between two snapshots. |
| `workload_sample` | What is hurting right now: statement and wait deltas over a short interval. |
| `ddl_progress` | Running ALTER TABLE / CREATE INDEX / OPTIMIZE with stage progress and blockers. |
| `cluster_status` | Group Replication / InnoDB Cluster or Galera state. |
| `binlog_events` | Bounded `SHOW BINLOG EVENTS` for one validated binary log file: type, position, server_id, end_log_pos, redacted Query text, counts by type and large-transaction flags (MySQL and MariaDB). |
| `failover_readiness` | Promotion checklist, read-only. On the source it finds the replicas (`SHOW REPLICAS`, Binlog Dump threads), matches them to configured targets and ranks them; on a replica it assesses that server alone. Per candidate: applier and receiver threads, lag and `SQL_Delay`, GTID gap against the source and errant transactions, relay log drained, `read_only`, `log_bin` / `log_replica_updates` / `binlog_format`, GTID use, semi-sync and filters. Returns ranked candidates with blockers, warnings and findings `failover_replica_*`; notes that promotion must also update a detected proxy (`proxy_in_path`). With an account that lacks `REPLICATION SLAVE` / `REPLICATION CLIENT` (error 1227, 1142, 1045-class) each source-side probe (`SHOW REPLICAS`, binary log status, semi-sync, Binlog Dump threads) is reported in `unavailable_probes` with its reason, finding `failover_privilege_missing` is added, and nothing raises. |
| `backup_readiness` | Read-only recoverability signals: binary log (point-in-time recovery), retention, durability, GTID, backup source and backup lock. |
| `explain_finding` | Explains one finding code: meaning, how to verify, text-only fix. Resource `mysqlops://findings` lists all; the template `mysqlops://finding/{code}` returns one entry and `mysqlops://tools` lists the enabled tools. |
| `access_check` | What the connected account can do, missing and excess privileges. |
| `memory_usage` | Memory allocated now by `performance_schema` instrumentation. |
| `replication_status` | Replica and source side: threads, lag, errors, GTID, semi-sync, appliers, relay log space and purge risk, replica and binlog filters. |
| `innodb_status` | `SHOW ENGINE INNODB STATUS` split into sections. |
| `deadlock_analysis` | Structured latest detected deadlock. |
| `innodb_metrics` | Structured InnoDB metrics with findings. |
| `io_hotspots` | Where the server spends I/O time. |
| `table_sizes` | Largest user tables; `capacity=true` adds share of data, reclaimable space, auto-increment headroom and `days_to_full` when the datadir free space is readable. |
| `index_sizes` | Largest InnoDB indexes. |
| `unused_indexes` | Secondary indexes with zero reads since start. |
| `schema_review` | Design review: keys, types, fragmentation, stale statistics, partitions. |
| `ddl_advice` | Before an ALTER: best ALGORITHM and LOCK for the server version, rebuild, replica-lag and metadata-lock risks. Advice only; no DDL is run. |
| `table_detail` | One table in depth: columns, indexes, size, usage, statistics freshness. |
| `digest_detail` | One digest: all counters, per-schema rows, p50/p95/p99 (MySQL 8.0+), redacted sample and review findings; no EXPLAIN. |
| `explain_digest` | `EXPLAIN FORMAT=JSON` for a captured digest sample (never caller SQL). |
| `variables` | Global variables, optionally filtered by pattern. |
| `users` | Accounts with auth plugin, lock/expiry state and risk flags. |

Long descriptions, safety notes, thresholds, managed-service behaviour and the nine investigation prompts
are in [docs/tools.md](docs/tools.md).

## Documentation

- [docs/clients.md](docs/clients.md): MCP client configuration snippets (Claude Desktop, Claude Code, Cursor).
- [docs/tools.md](docs/tools.md): per-tool reference, safety notes, prompts.
- [docs/output-shapes.md](docs/output-shapes.md): top-level result keys and types of every tool.
- [docs/configuration.md](docs/configuration.md): environment variables, multiple instances, retries,
  response budget, HTTP authentication, security model.
- [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).

## Development

```bash
uv sync
uv run python -I -m pytest -q -m "not slow"   # fast path, all unit tests except the slow sweeps (about 20 s)
uv run python -I -m pytest -q                  # everything, as CI does (about 2.5 min); integration tests skip without MYSQL_TEST_HOST
uv run ruff check . && uv run ruff format --check . && uv run mypy src
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh
```

`scripts/test-docker.sh` starts throwaway `prova-mysql-ops-*` containers (with `--rm` and tmpfs data dirs),
optionally a GTID replica, runs the whole suite, and removes the containers and network on exit, failure included.
Set `DOCKER` to change the docker command (for example `DOCKER="wsl -d Ubuntu -e docker"`).

Footprint and safety, all checked before any container starts (exit code 3 on failure):

- Disk preflight: free space on `FREE_PATH` (default `/c`) must be at least `MIN_FREE_GB` (default 3 when both mysql:8.4 and mariadb:11.8 are cached, else 5; `0` disables).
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
