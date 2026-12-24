# Sample output

Output of one run of [demo.sh](demo.sh) against `mysql:8.4` (8.4.13). Values are as printed. Trimmed: only the
critical finding of `health_check` is kept, and only 2 of the 7 entries of `long_transactions` (the blocker and
one writer). Thread ids, times and the rest of the findings differ between runs.

## health_check

```json
{
  "overall": "critical",
  "counts_by_severity": {
    "critical": 1,
    "warning": 7,
    "info": 10
  },
  "findings": [
    {
      "severity": "critical",
      "id": "idle_transaction_blocking",
      "title": "Idle transaction (pid 9) is blocking 6 session(s)"
    }
  ]
}
```

## lock_waits

```json
{
  "blocking_tree": {
    "roots": [
      {
        "pid": 9,
        "user": "root",
        "host": "172.17.0.1:47682",
        "user_host": "root@172.17.0.1:47682",
        "command": "Sleep",
        "idle_in_trx": true,
        "idle_seconds": 20,
        "trx_started": "2026-12-24T00:22:08",
        "trx_age_seconds": 20,
        "direct_waiters": 6,
        "waiter_count": 6,
        "max_wait_seconds": 19,
        "tables": [
          "shop.orders"
        ],
        "blocking_query": null,
        "suggested_action": "Investigate pid 9: idle in an open transaction holding locks for 6 session(s); ask the owner to commit or roll back, or end it with KILL 9 after checking (nothing is executed by this server)."
      }
    ],
    "waiting_sessions": 6,
    "cycles": []
  }
}
```

## long_transactions(min_seconds=10)

```json
{
  "count": 7,
  "history_list_length": 7,
  "transactions": [
    {
      "trx_id": 1822,
      "pid": 9,
      "state": "RUNNING",
      "started": "2026-12-24T00:22:08",
      "age_seconds": 20,
      "rows_locked": 1,
      "rows_modified": 1,
      "tables_locked": 1,
      "isolation_level": "REPEATABLE READ",
      "user": "root",
      "host": "172.17.0.1:47682",
      "db": null,
      "command": "Sleep",
      "query": null
    },
    {
      "trx_id": 1828,
      "pid": 15,
      "state": "LOCK WAIT",
      "started": "2026-12-24T00:22:09",
      "age_seconds": 19,
      "rows_locked": 1,
      "rows_modified": 0,
      "tables_locked": 1,
      "isolation_level": "REPEATABLE READ",
      "user": "root",
      "host": "172.17.0.1:47724",
      "db": null,
      "command": "Query",
      "query": "UPDATE shop.orders SET status = ? WHERE id = ?"
    }
  ]
}
```
