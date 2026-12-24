"""Finding catalog entries: queries, status counters, samples and connection saturation.

Aggregated by ``rules/catalog.py``; see there for the entry layout and the drift test.
"""

from __future__ import annotations

# code -> (default severity, category, title, meaning, how to verify, remediation)
RAW: dict[str, tuple[str, str, str, str, str, str]] = {
    # queries
    "query_no_index_used": (
        "warning",
        "queries",
        "Statement runs without a usable index",
        "A digest executes mostly without an index (full scans).",
        "Run query_review, then explain_digest on the digest (SELECT only).",
        "Add or adjust an index (index_advice suggests candidates) as a planned change.",
    ),
    "query_latency_regressed": (
        "warning",
        "queries",
        "Statement got at least 2x slower since the previous call",
        "Average latency per execution over the interval between two query_review or "
        "top_queries calls is at least twice the baseline average, with at least 20 "
        "executions in both. The baseline is the previous call in this server process.",
        "Run query_review again later and read the regression block; explain_digest on the "
        "digest shows the current plan of a SELECT.",
        "Compare the plan with an earlier one, check for a dropped index, stale statistics, "
        "a plan flip after an upgrade or data growth, then fix as a planned change.",
    ),
    "query_rows_examined_per_sent": (
        "warning",
        "queries",
        "Statement examines far more rows than it returns",
        "The statement reads many more rows than it sends back, wasting I/O and CPU.",
        "Run query_review, then explain_digest on the digest (SELECT only).",
        "Add a selective index or rewrite the predicate.",
    ),
    "query_tmp_disk_tables": (
        "warning",
        "queries",
        "Statement spills temporary tables to disk",
        "Intermediate results exceed tmp_table_size or contain BLOB/TEXT columns.",
        "Run query_review; top_queries ordered by tmp_disk_tables.",
        "Reduce the intermediate result, or review tmp_table_size and max_heap_table_size.",
    ),
    "query_sort_merge_passes": (
        "info",
        "queries",
        "Statement sorts need merge passes",
        "Sorts spill to disk because sort_buffer_size is too small for the result.",
        "Run query_review for the digest.",
        "Support the ORDER BY with an index, or raise sort_buffer_size for the session.",
    ),
    "query_full_joins": (
        "warning",
        "queries",
        "Statement joins without an index on the joined table",
        "A joined table is read in full for every row of the previous table, so cost grows "
        "with the product of the table sizes.",
        "Run query_review, then explain_digest on the digest and look for access type ALL.",
        "Index the join column of the joined table; keep type and collation equal on both sides.",
    ),
    "query_errors": (
        "warning",
        "queries",
        "Statement fails often",
        "A digest returns errors on a notable share of its executions.",
        "Run query_review; error_log and the application logs show the messages.",
        "Fix the statement or the data it trips over.",
    ),
    "query_dominant_statement": (
        "info",
        "queries",
        "One statement dominates total latency",
        "A single digest accounts for most of the workload time.",
        "Run top_queries ordered by total_latency.",
        "Optimising this statement gives the largest gain; start with explain_digest (SELECT).",
    ),
    "slow_log_disabled": (
        "info",
        "queries",
        "Slow query log is OFF or records almost nothing",
        "slow_query_log is OFF, or long_query_time is so high that few statements qualify.",
        "Run slow_log; SELECT @@slow_query_log, @@long_query_time, @@log_output.",
        "Set slow_query_log = ON, log_output = TABLE (or FILE,TABLE) and a long_query_time such "
        "as 1 in the server configuration.",
    ),
    "slow_log_examined_ratio": (
        "warning",
        "queries",
        "Slow statement examines many rows per row sent",
        "A grouped slow-log statement reads far more rows than it returns.",
        "Run slow_log and explain_digest on the matching digest from top_queries.",
        "Look for a missing index (index_advice).",
    ),
    # status and samples
    "status_connections_peak": (
        "warning",
        "connections",
        "Connection peak close to max_connections",
        "Max_used_connections is near the limit (critical at 95%).",
        "Run connection_summary and server_status.",
        "Find leaking or oversized pools before raising max_connections.",
    ),
    "status_buffer_pool_hit_ratio": (
        "warning",
        "innodb",
        "Low InnoDB buffer pool hit ratio",
        "Many reads go to disk (the counter includes warm-up).",
        "Run server_status and innodb_metrics.",
        "Compare innodb_buffer_pool_size with the working set.",
    ),
    "status_tmp_disk_tables": (
        "warning",
        "queries",
        "Many implicit temp tables spill to disk",
        "A large share of temporary tables is created on disk.",
        "Run query_review or top_queries ordered by tmp_disk_tables.",
        "Fix the statements responsible; review tmp_table_size and max_heap_table_size.",
    ),
    "status_aborted_connects": (
        "warning",
        "connections",
        "High share of aborted connection attempts",
        "Many connection attempts fail before authentication completes.",
        "Run client_activity and error_log.",
        "Look for bad credentials, network problems or health checks that open and drop sockets.",
    ),
    "status_select_full_join": (
        "info",
        "queries",
        "Joins without a usable index",
        "Select_full_join counts joins that scan a table fully for each row of another.",
        "Run query_review or top_queries ordered by no_index_used.",
        "Add the missing join index.",
    ),
    "status_innodb_log_waits": (
        "warning",
        "innodb",
        "Transactions waited for space in the InnoDB log buffer",
        "Innodb_log_waits counts waits for the log buffer to flush before redo could be written.",
        "SHOW GLOBAL STATUS LIKE 'Innodb_log_waits'; SELECT @@innodb_log_buffer_size.",
        "Raise innodb_log_buffer_size and size the redo log (innodb_redo_log_capacity or "
        "innodb_log_file_size) for the write rate.",
    ),
    "status_binlog_cache_spill": (
        "warning",
        "replication",
        "Transactions spill the binary log cache to temporary files",
        "Binlog_cache_disk_use (or Binlog_stmt_cache_disk_use) is a large share of the cache "
        "uses: transactions outgrow binlog_cache_size.",
        "SHOW GLOBAL STATUS LIKE 'Binlog%cache%'; SELECT @@binlog_cache_size.",
        "Raise binlog_cache_size (allocated per session) or split very large transactions.",
    ),
    "status_tmp_files_growth": (
        "info",
        "queries",
        "Temporary files are created at a high rate",
        "Created_tmp_files grows steadily: sorts, merges or binlog cache spills write to disk.",
        "SHOW GLOBAL STATUS LIKE 'Created_tmp%'; query_review for the statements responsible.",
        "Tune the offending sorts, review sort_buffer_size and put tmpdir on fast storage.",
    ),
    "status_dirty_pages": (
        "warning",
        "innodb",
        "Buffer pool mostly dirty pages",
        "Flushing may be falling behind the write load.",
        "Run innodb_metrics and server_status.",
        "Check redo log size and innodb_io_capacity.",
    ),
    "sample_counter_reset": (
        "info",
        "status",
        "Status counters were reset during the sample",
        "A counter went down between the two snapshots, so some rates are not valid.",
        "Run status_sample again.",
        "No action; rerun to get a clean interval.",
    ),
    "sample_buffer_pool_misses": (
        "warning",
        "innodb",
        "Buffer pool miss ratio is high right now",
        "During the sample many page reads missed the buffer pool.",
        "Run status_sample, then query_review for scans.",
        "Check whether the working set fits innodb_buffer_pool_size.",
    ),
    "sample_tmp_disk_tables": (
        "warning",
        "queries",
        "On-disk temporary tables are being created",
        "During the sample statements created temporary tables on disk.",
        "Run status_sample and query_review.",
        "Fix the statements responsible; review tmp_table_size and max_heap_table_size.",
    ),
    "sample_threads_running": (
        "warning",
        "connections",
        "Many threads are running at once",
        "Threads_running was high during the sample, usually a pile-up behind a lock or a slow "
        "query.",
        "Run processlist and lock_waits.",
        "Find and fix the blocker or the slow statement.",
    ),
    "sample_aborted_connects": (
        "warning",
        "connections",
        "Connection attempts are failing",
        "Aborted_connects grew during the sample.",
        "Run error_log and connection_summary.",
        "Check for wrong credentials, a port scanner, SSL errors or connect_timeout problems.",
    ),
    # connection saturation and thread cache (health_check, server_status)
    "conn_headroom_low": (
        "warning",
        "connections",
        "Few free connection slots left",
        "Threads_connected is at least 80% of max_connections (critical from 95%), so a burst "
        "of new clients is refused with 'Too many connections'.",
        "SHOW GLOBAL STATUS LIKE 'Threads_connected'; SELECT @@max_connections; server_status "
        "reports the ratio under connection_saturation.",
        "Find idle or leaking clients with connection_summary, shorten wait_timeout or pool "
        "sizes, then raise max_connections only with memory headroom. A server-side thread pool "
        "is thread_handling = pool-of-threads on MariaDB; on MySQL 8 it exists only in "
        "Enterprise Edition and Percona Server.",
    ),
    "conn_max_used_ratio_high": (
        "info",
        "connections",
        "Connection peak has used most of max_connections",
        "Max_used_connections reached 70% to 85% of max_connections since the last restart "
        "(from 85% status_connections_peak reports it). MySQL 8.0+ also records when in "
        "Max_used_connections_time.",
        "SHOW GLOBAL STATUS LIKE 'Max_used_connections%'; SELECT @@max_connections.",
        "Check whether the peak is a recurring burst (pool warm-up, deploys) and size "
        "max_connections for the real peak plus headroom.",
    ),
    "thread_cache_miss_high": (
        "warning",
        "connections",
        "Most new connections need a freshly created thread",
        "Threads_created is at least 10% of Connections over 1000 or more connections, so the "
        "thread cache hit ratio is under 90% (config_review thread_cache_small warns from 1%). "
        "Not raised with MariaDB thread_handling = pool-of-threads.",
        "SHOW GLOBAL STATUS LIKE 'Threads_created'; SHOW GLOBAL STATUS LIKE 'Connections'; "
        "SELECT @@thread_cache_size.",
        "Raise thread_cache_size toward the usual concurrent client count (up to about 100) or "
        "reuse connections with a pool.",
    ),
    "conn_errors_max_connections": (
        "warning",
        "connections",
        "Connections were refused because max_connections was reached",
        "Connection_errors_max_connections is above 0: clients received 'Too many "
        "connections'. Critical from 100 refusals or 1% of attempts.",
        "SHOW GLOBAL STATUS LIKE 'Connection_errors%'.",
        "Find the heaviest clients with client_activity, cap pool sizes, then raise "
        "max_connections only with memory headroom.",
    ),
}
