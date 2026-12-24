"""Finding catalog entries: accounts, access and privilege findings. Pure data; no I/O.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
    # accounts and access
    "access_excess_privileges": (
        "critical",
        "security",
        "Monitoring account has privileges beyond monitoring",
        "The account this server connects with can do more than read monitoring data (write, "
        "DDL, SUPER or GRANT OPTION), so a leaked session could change the database.",
        "Run access_check and read the excess privileges list; SHOW GRANTS FOR CURRENT_USER().",
        "Connect with an account that only has PROCESS, REPLICATION CLIENT and SELECT on the "
        "monitoring schemas; REVOKE the rest as the operator.",
    ),
    "access_missing_grants": (
        "warning",
        "security",
        "Monitoring account lacks recommended grants",
        "Some tools return unavailable sections because the account misses a privilege.",
        "Run access_check; the missing list names each grant and the tools it affects.",
        "GRANT the listed privileges to the monitoring account (see the README grant block).",
    ),
    "account_anonymous": (
        "critical",
        "security",
        "Anonymous account exists",
        "An account with an empty user name matches any user connecting from its host.",
        "Run users and look for accounts flagged anonymous.",
        "DROP the anonymous account after checking that nothing depends on it.",
    ),
    "account_empty_password": (
        "critical",
        "security",
        "Account has no password",
        "Anyone who can reach the server from the account host can log in without credentials.",
        "Run users; the account is flagged empty_password.",
        "Set a strong password, or lock or drop the account.",
    ),
    "account_native_password": (
        "info",
        "security",
        "Accounts use mysql_native_password",
        "The weaker SHA-1 based plugin is deprecated in MySQL 8.4 and removed in 9.0 "
        "(warning level on MySQL 8.4 or newer). MariaDB has no such deprecation.",
        "Run users and filter by auth plugin; upgrade_check lists the same accounts.",
        "Move accounts to caching_sha2_password (MariaDB: ed25519) after checking client "
        "library support.",
    ),
    "account_password_never_expires": (
        "info",
        "security",
        "Accounts have passwords that never expire",
        "No rotation is enforced for these accounts.",
        "Run users; SHOW VARIABLES LIKE 'default_password_lifetime'.",
        "Set default_password_lifetime or PASSWORD EXPIRE INTERVAL if policy requires rotation; "
        "service accounts are often exempt.",
    ),
    "account_remote_superuser": (
        "warning",
        "security",
        "Remote account holds SUPER-level privileges",
        "An account that can connect from a non-local host has administrative privileges.",
        "Run users; the account is flagged remote and SUPER. Check its host pattern.",
        "Restrict the host to the administration network, require TLS and use a role with only "
        "the needed privileges.",
    ),
    "account_remote_without_tls": (
        "info",
        "security",
        "Remote accounts do not require TLS",
        "Credentials and data from these accounts can cross the network unencrypted.",
        "Run users and check the ssl_type column for remote accounts.",
        "Set require_secure_transport = ON or ALTER USER ... REQUIRE SSL once clients use TLS.",
    ),
    "session_not_read_only": (
        "warning",
        "security",
        "Session is not in read-only transaction mode",
        "The monitoring session could not be put in READ ONLY mode; the server relies on its "
        "statement allow-list and the account grants instead.",
        "Run access_check; SELECT @@session.transaction_read_only.",
        "Use an account with only monitoring privileges.",
    ),
    "instrumentation_disabled": (
        "info",
        "observability",
        "Some performance_schema instrumentation is disabled",
        "Consumers or instruments that statement, lock or memory tools read are OFF, so those "
        "tools see little or nothing.",
        "SELECT * FROM performance_schema.setup_consumers; access_check lists them.",
        "Enable the consumers or instruments in the server configuration or with UPDATE on the "
        "setup tables, as the operator.",
    ),
    "instrumentation_perf_schema_off": (
        "warning",
        "observability",
        "performance_schema is OFF",
        "Statement, lock, memory and I/O tools depend on performance_schema and report "
        "unavailable.",
        "SELECT @@performance_schema.",
        "Set performance_schema = ON in the server configuration and restart.",
    ),
    "perf_schema_off": (
        "warning",
        "observability",
        "performance_schema is OFF",
        "Most workload tools need performance_schema; on MariaDB it is OFF by default, so the "
        "level drops to info there.",
        "SELECT @@performance_schema.",
        "Set performance_schema = ON in the server configuration and restart.",
    ),
    "client_host_blocked": (
        "critical",
        "connections",
        "Client hosts blocked by max_connect_errors",
        "The server refuses new connections from these hosts after too many interrupted "
        "connection attempts (error 1129).",
        "Run client_activity; SHOW GLOBAL STATUS LIKE 'Connection_errors%'.",
        "Find why connections fail (network checks, credentials, load balancer probes); the "
        "operator can FLUSH HOSTS once fixed.",
    ),
    "client_host_near_block": (
        "warning",
        "connections",
        "Client hosts near the max_connect_errors limit",
        "These hosts have used most of their error allowance and will be blocked soon.",
        "Run client_activity and compare errors with max_connect_errors.",
        "Find the failing connection attempts before the host is blocked.",
    ),
    "client_account_dominant": (
        "info",
        "connections",
        "One account holds most of the connections",
        "A single account uses a large share of the connections and can starve other clients.",
        "Run connection_summary and client_activity.",
        "Check the application pool size and that other clients still fit in max_connections.",
    ),
    "client_proxy_in_path": (
        "info",
        "connections",
        "Client connections arrive through a proxy",
        "ProxySQL, MaxScale, MySQL Router or HAProxy is in front of this server, so the client "
        "host in accounts, host_cache and connect errors is the proxy address, not the real "
        "client. Blocking that address blocks every client behind it.",
        "Run client_activity and read proxy_in_path (evidence: session_connect_attrs "
        "program_name / _client_name, proxy-like account names).",
        "Take per-client attribution from the proxy's own statistics, and apply any failover or "
        "maintenance change to the proxy's server list as well.",
    ),
    "account_latency_dominant": (
        "info",
        "queries",
        "One account causes most of the statement latency",
        "A single account accounts for more than 70% of the total statement latency recorded "
        "in performance_schema, so its workload shapes the whole server.",
        "Run account_workload and compare latency_share_pct; then top_queries and query_review.",
        "Identify the application behind the account and its heaviest statements; consider a "
        "separate account per workload and per-account limits applied by the operator.",
    ),
    "account_error_rate_high": (
        "warning",
        "queries",
        "Account with a high share of failing statements",
        "More than 5% of an account's statements end in an error (duplicate keys, deadlocks, "
        "lock wait timeouts, missing objects).",
        "Run account_workload (errors, error_pct), then top_queries order_by=errors and error_log.",
        "Fix the failing statements in the application; retry storms multiply the load.",
    ),
    "account_no_index_high": (
        "warning",
        "queries",
        "Account whose statements mostly use no index",
        "More than half of an account's statements ran without a usable index (full scans).",
        "Run account_workload (no_index_pct), then query_review and index_advice.",
        "Add the missing indexes after checking them on a replica; this server never runs DDL.",
    ),
    "perf_schema_consumers_disabled": (
        "info",
        "observability",
        "performance_schema consumers are disabled",
        "One or more setup_consumers rows that tools read (statement history, waits, "
        "transactions, digests) are off, so the tools that depend on them return no data.",
        "Run perf_schema_readiness: consumers.disabled lists each consumer and degraded_tools "
        "the tools it affects.",
        "Enable the consumers in the server config (performance-schema-consumer-* = ON) or in "
        "setup_consumers as the operator; this server never changes settings.",
    ),
    "perf_schema_instruments_disabled": (
        "info",
        "observability",
        "performance_schema instrument groups are disabled",
        "Statement, wait/io, metadata lock, memory, transaction or stage/innodb/alter "
        "instruments are partly or fully off, so tools reading them show gaps.",
        "Run perf_schema_readiness: instruments.groups shows enabled against total per group.",
        "Enable only the groups the affected tools need (setup_instruments or "
        "performance-schema-instrument at startup); timing every wait adds overhead.",
    ),
    "perf_schema_digest_overflow": (
        "warning",
        "observability",
        "Statement digest table is full",
        "events_statements_summary_by_digest has no room for new digests, so further "
        "statements are counted under one NULL-digest row and top_queries cannot see them.",
        "Run perf_schema_readiness: digest.overflow_count, overflow_pct and digests_size.",
        "Raise performance_schema_digests_size in the server config and restart, and keep "
        "statement texts parameterised.",
    ),
    "perf_schema_digest_truncated": (
        "info",
        "observability",
        "Statement digests reach performance_schema_max_digest_length",
        "Digest text is cut at the maximum length, so long statements that differ only past "
        "it share one digest and the text shown is incomplete.",
        "Run perf_schema_readiness: digest.truncated_digests and max_digest_length.",
        "Raise performance_schema_max_digest_length (and max_sql_text_length on MySQL 8) in "
        "the server config and restart; both increase memory per row.",
    ),
    "perf_schema_lost_counters": (
        "warning",
        "observability",
        "performance_schema dropped instrumentation data",
        "A Performance_schema_*_lost status counter is above zero: a fixed-size table or buffer "
        "was full and the totals undercount.",
        "Run perf_schema_readiness: lost_counters, or SHOW GLOBAL STATUS LIKE "
        "'Performance_schema%lost'.",
        "Raise the matching performance_schema_*_size variable in the server config and "
        "restart; the counters reset only at restart.",
    ),
}
