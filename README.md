# mysql-ops-mcp

<!-- mcp-name: io.github.ritojoao/mysql-ops-mcp -->

**Ask your AI assistant what your MySQL or MariaDB server is doing, and let it look. It can't touch anything.**

[![CI](https://github.com/ritojoao/mysql-ops-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/ritojoao/mysql-ops-mcp/actions/workflows/ci.yml)
[![mysql-ops-mcp MCP server](https://glama.ai/mcp/servers/ritojoao/mysql-ops-mcp/badges/score.svg)](https://glama.ai/mcp/servers/ritojoao/mysql-ops-mcp)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![MySQL 5.7 | 8.0 | 8.4](https://img.shields.io/badge/MySQL-5.7%20%7C%208.0%20%7C%208.4-00758f)
![MariaDB 10.6 | 11.4 | 11.8](https://img.shields.io/badge/MariaDB-10.6%20%7C%2011.4%20%7C%2011.8-003545)

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server that turns Claude, Cursor or any
MCP client into a database reliability assistant. 47 tools and 9 investigation prompts cover sessions, locks,
slow statements, replication, failover, backup readiness, storage, configuration and upgrades, and every
answer comes back as structured, ranked findings instead of a wall of `SHOW` output.

An illustrative session (the shape is real, the numbers are made up):

```text
You:     Why is the orders database slow since this morning?

Claude:  [health_check] 2 critical, 3 warning.
         [lock_waits] One session holds a metadata lock on `orders.order_items` for 41 min,
                      blocking 18 sessions.
         [long_transactions] Same thread: open transaction, history list length 2.1M.
         [explain_finding] Verify with `session_detail`; the fix (a KILL or a commit
                      from the application) is for you to decide: this server cannot do it.
```

To see real output, run the [lock pile-up demo](examples/lock-pileup/README.md) on a throwaway Docker container,
or read [the output of one run](examples/lock-pileup/sample-output.md).

## Why this exists

Giving an LLM a SQL prompt on a production database is a risk most teams rightly refuse. Giving it nothing
means a person copies `SHOW ENGINE INNODB STATUS` into a chat at 3 a.m. This server sits in the middle:

- **It cannot change anything.** No free-form SQL, read-only sessions, a statement allow-list, no `KILL`,
  no DDL, no `SET GLOBAL`. See [the safety model](#safety-model).
- **It knows what a DBA looks at.** Tools are built around operational questions (who blocks whom, is the
  replica safe to promote, is this ALTER online) and return findings with a severity, a way to verify and a
  text-only fix.
- **It degrades instead of failing.** A missing privilege or a disabled `performance_schema` consumer marks
  that section unavailable with the reason; the rest of the report still arrives.
- **It runs where your data is.** Local process over stdio or an authenticated HTTP endpoint. Nothing leaves
  your network except what your MCP client sends to its model, and SQL literals are redacted by default.

## What it covers

| Area | Tools |
|---|---|
| **Triage** | `health_check` (ranked findings, ticket-ready Markdown, changes since last run), `fleet_overview`, `server_info`, `server_status`, `explain_finding` |
| **Workload** | `processlist`, `top_queries`, `query_review`, `digest_detail`, `explain_digest`, `index_advice`, `workload_sample`, `status_sample`, `slow_log`, `account_workload`, `client_activity` |
| **Locks and transactions** | `lock_waits`, `long_transactions`, `deadlock_analysis`, `session_detail`, `innodb_status`, `innodb_metrics`, `ddl_progress` |
| **Replication and HA** | `replication_status`, `failover_readiness`, `cluster_status` (Group Replication, InnoDB Cluster, Galera), `binlog_events`, `backup_readiness` |
| **Schema and capacity** | `table_sizes` (with days-to-full), `index_sizes`, `unused_indexes`, `schema_review`, `table_detail`, `ddl_advice`, `schema_diff`, `memory_usage`, `io_hotspots` |
| **Configuration and upgrades** | `config_review`, `config_drift`, `variables`, `upgrade_check` (5.7 to 8.0, 8.0 to 8.4, 8.4 to 9.0), `perf_schema_readiness` |
| **Security** | `access_check`, `users`, `list_targets` |

Full reference with thresholds and managed-service notes: [docs/tools.md](docs/tools.md).

### Investigation prompts

Nine ready-made workflows that walk the assistant through the right tools in the right order, with no SQL in
them: `triage_overview`, `slow_query_investigation`, `replication_lag`, `lock_contention`,
`backup_and_capacity`, `security_audit`, `upgrade_readiness`, `failover_readiness`, `maintenance_window`.

### Multi-server, managed services

- Name several instances in `MYSQL_TARGETS_FILE`; every tool then takes a `target`, and `fleet_overview`
  ranks the whole fleet, worst first. `config_drift` and `schema_diff` compare two targets.
- Detects Amazon RDS/Aurora, Google Cloud SQL, Azure and other managed platforms and adjusts the checks to
  what the platform allows.
- Detects ProxySQL, MaxScale, MySQL Router and HAProxy in front of the server so client-host data is not
  misread.
- Accepted findings can be suppressed with a reason, and rule thresholds tuned, from a TOML or JSON file
  ([details](docs/configuration.md#finding-suppression-and-thresholds)).

## Quickstart

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

**1. Create a monitoring account** (see [minimum privileges](#minimum-privileges)).

**2. Check it works** before wiring up a client:

```bash
MYSQL_HOST=127.0.0.1 MYSQL_USER=mcp_monitor MYSQL_PASSWORD_FILE=~/.secrets/mysql_pw \
  uvx mysql-ops-mcp --doctor        # connects, checks grants and TLS; exit 0 or 1
```

**3. Add it to your client.** Claude Code:

```bash
claude mcp add mysql-ops \
  -e MYSQL_HOST=127.0.0.1 -e MYSQL_USER=mcp_monitor \
  -e MYSQL_PASSWORD_FILE=/home/me/.secrets/mysql_monitor_password \
  -- uvx mysql-ops-mcp
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mysql-ops-mcp"],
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

**Container (HTTP).** Build the image, then publish port 8000 on the loopback interface of the host:

```bash
docker build -t mysql-ops-mcp .
export MCP_AUTH_TOKEN=$(openssl rand -hex 32)
docker run --rm -p 127.0.0.1:8000:8000 \
  -e MCP_AUTH_TOKEN -e MYSQL_HOST=<db-host> -e MYSQL_USER=mcp_monitor \
  -e MYSQL_PASSWORD_FILE=/run/secrets/mysql_pw \
  -v /path/to/mysql_pw:/run/secrets/mysql_pw:ro mysql-ops-mcp
```

The client URL is `http://127.0.0.1:8000/mcp`, with the token as a bearer header
([client snippets](docs/clients.md#http)). The server runs as uid 10001, so that user must be able to read the
password file. Inside the container, `127.0.0.1` is the container itself. For a database on the Docker host, set
`MYSQL_HOST=host.docker.internal`; on Linux also add `--add-host=host.docker.internal:host-gateway`.

**4. Ask.** "Run a health check." "Who is blocking whom?" "Is replica db2 safe to promote?" "Is it safe to
add an index to `orders` during business hours?" "What would break if we upgrade to 8.4?"

Cursor, several instances, Windows and HTTP: [docs/clients.md](docs/clients.md). A non-loopback HTTP bind
requires `MCP_AUTH_TOKEN` ([HTTP authentication](docs/configuration.md#http-authentication)). Every
environment variable: [docs/configuration.md](docs/configuration.md#environment).

> The PyPI package is `mysql-ops-mcp` (`uvx mysql-ops-mcp`, `pipx install mysql-ops-mcp` or
> `pip install mysql-ops-mcp`). The `mcp-mysql-ops` package on PyPI is a different project. From source:
> `git clone https://github.com/ritojoao/mysql-ops-mcp && cd mysql-ops-mcp && uv sync && uv run mysql-ops-mcp --doctor`

## Safety model

| Layer | What it does |
|---|---|
| Tool surface | No tool accepts free-form SQL. Every tool is annotated `readOnlyHint`. |
| Session | Every connection runs `SET SESSION TRANSACTION READ ONLY`. |
| Statement guard | An allow-list (`SELECT`, `SHOW`, `WITH`, `EXPLAIN FORMAT=JSON`) runs before anything reaches the cursor. Side-effect and DoS functions inside a `SELECT` (`SLEEP`, `BENCHMARK`, `LOAD_FILE`, `GET_LOCK`, and others) are rejected. |
| Account | A dedicated low-privilege user. `access_check` reports missing and excess privileges. |
| Audit | `MCP_AUDIT_LOG=stderr` (or a file path) writes one JSON line per tool call: time, tool, target, duration, outcome. Never arguments or results. |
| Output | SQL literals are redacted by default (`MYSQL_REDACT_SQL`); passwords never appear in logs or errors; output size is budgeted. |
| Transport | stdio by default; HTTP binds to loopback and needs a bearer token elsewhere. |

Fixes are always text for a human operator. Details: [docs/configuration.md](docs/configuration.md#security-model),
vulnerability reporting: [SECURITY.md](SECURITY.md).

### Minimum privileges

```sql
CREATE USER 'mcp_monitor'@'%' IDENTIFIED BY '<strong password>';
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

Without `SELECT` on your application schemas, `table_sizes`, `index_sizes`, `unused_indexes`,
`schema_review` and `table_detail` see no user tables, and no error says so; `access_check` reports
it as a missing grant.

Missing privileges never break a call: the affected section comes back as
`{"available": false, "reason": ...}` or under `skipped_checks`. More in
[docs/configuration.md](docs/configuration.md#monitoring-account).

## Quality and verification

- **Real databases in CI.** The integration suite runs on `mysql:5.7`, `mysql:8.0`, `mysql:8.4`,
  `mariadb:10.6`, `mariadb:11.4` and `mariadb:11.8`, with a GTID replica for the replication tools.
- **Strict static checks.** `ruff`, `ruff format` and `mypy --strict` gate every change; unit tests run on
  Python 3.10, 3.13 and 3.14; dependencies are audited and pinned in `uv.lock`; coverage has a floor.
- **Stable output.** Result shapes are documented per tool in [docs/output-shapes.md](docs/output-shapes.md)
  and covered by tests.
- **Honest gaps.** What is written but not yet run on both flavors is listed in
  [docs/VERIFICATION.md](docs/VERIFICATION.md). MySQL 5.7 and 8.0 are end of life; the server still supports
  them and says so in `server_info`.
- **Documented history.** Every change is in [CHANGELOG.md](CHANGELOG.md).

## Tools

Every tool, one line each. Long descriptions, safety notes, thresholds and managed-service behaviour are in [docs/tools.md](docs/tools.md).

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

- [docs/clients.md](docs/clients.md): client snippets (Claude Desktop, Claude Code, Cursor, HTTP).
- [docs/tools.md](docs/tools.md): per-tool reference, safety notes, prompts.
- [docs/output-shapes.md](docs/output-shapes.md): result keys and types of every tool.
- [docs/configuration.md](docs/configuration.md): environment, multiple instances, retries, response budget,
  HTTP authentication, security model.
- [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md).

Related: [elasticache-ops-mcp](https://github.com/ritojoao/elasticache-ops-mcp) does the same read-only job for Amazon ElastiCache, [mysql_partman](https://github.com/ritojoao/mysql_partman) manages MySQL partitions in pure SQL, and [replaysql](https://github.com/ritojoao/replaysql) replays captured traffic to find what a MySQL upgrade changes.

## Contact

Questions and bug reports: [GitHub issues](https://github.com/ritojoao/mysql-ops-mcp/issues). For anything else, contact the maintainer through the [ritojoao](https://github.com/ritojoao) GitHub profile.

## Contributing

Bug reports, test results from other versions or platforms, and pull requests are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) for the dev loop and the read-only rules every change must keep.

<details>
<summary>Development quick reference</summary>

```bash
uv sync
uv run python -I -m pytest -q -m "not slow"   # fast path, about 10 s on an Apple-silicon laptop
uv run python -I -m pytest -q                  # everything, as CI does (about 80 s on the same laptop); integration tests skip without MYSQL_TEST_HOST
uv run ruff check . && uv run ruff format --check . && uv run mypy src
DB_IMAGE=mysql:8.4 WITH_REPLICA=1 scripts/test-docker.sh
DB_IMAGE=mariadb:11.8 WITH_REPLICA=1 scripts/test-docker.sh
```

`scripts/test-docker.sh` starts throwaway `prova-mysql-ops-*` containers (with `--rm` and tmpfs data dirs),
optionally a GTID replica, runs the whole suite, and removes the containers and network on exit, failure
included. Set `DOCKER` to change the docker command (for example `DOCKER="wsl -d Ubuntu -e docker"`).

Footprint and safety, all checked before any container starts (exit code 3 on failure):

- Disk preflight: free space on `FREE_PATH` (default: the first of `/c`, `/mnt/c` and `/` that exists) must be at least `MIN_FREE_GB` (default 3 when
  both mysql:8.4 and mariadb:11.8 are cached, else 5; `0` disables). If `df` cannot read `FREE_PATH`, the script
  says so and skips this check.
- Image preflight: the image must already be cached (`docker image inspect`); the script never pulls unless
  `PULL_OK=1`.
- Every container runs with `--log-driver none`, `--tmpfs /var/lib/mysql` and `--tmpfs /tmp`.
- On exit only the anonymous volumes recorded from `docker inspect` of the run's own containers are removed.
  There is never a global prune, of volumes or of images.

</details>

<details>
<summary>Releasing</summary>

The version lives in one place, `src/mcp_mysql_ops/__init__.py` (hatch reads it; `mysql-ops-mcp --version`
prints it). `.github/workflows/release.yml` builds with `uv build`, smoke-installs the wheel, fails if the
tag and `__version__` differ, and publishes to PyPI through trusted publishing (OIDC, the `pypi` environment);
no token is stored in the repository. One-time setup: register this repository and workflow as a trusted
publisher in the PyPI project settings and create the `pypi` environment on GitHub.

1. Move the `[Unreleased]` entries of `CHANGELOG.md` under `## [X.Y.Z] - date`, update the compare links and
   set `__version__`. `tests/test_release.py` fails if they differ.
2. Run pytest, `ruff check .`, `mypy src` and `uv build`.
3. Optional dry run: start the Release workflow by hand (`dry_run`); it skips the publish job.
4. After merging: `git tag vX.Y.Z && git push origin vX.Y.Z`. Only the tag push publishes.

</details>

## Acknowledgements

The idea comes from [MCP-PostgreSQL-Ops](https://github.com/call518/MCP-PostgreSQL-Ops); this is an
independent implementation for MySQL and MariaDB.

## License

[MIT](LICENSE)
