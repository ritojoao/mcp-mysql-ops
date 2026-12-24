"""Build a lock pile-up on the demo server, then ask the MCP server about it over stdio.

The blocker and writer sessions belong to this script. The MCP server connects as the
monitoring account and only reads. Run it through demo.sh, which provides the server.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
import time
from typing import Any

import pymysql
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

WRITERS = 6
MIN_AGE_SECONDS = 10
MONITOR_PASSWORD = "demo-only-monitor"
PORT = int(os.environ["DEMO_PORT"])

# The minimum privileges from the README.
SETUP = [
    "CREATE DATABASE shop",
    "CREATE TABLE shop.orders (id INT PRIMARY KEY, status VARCHAR(20) NOT NULL)",
    "INSERT INTO shop.orders VALUES (1, 'new'), (2, 'new')",
    f"CREATE USER 'mcp_monitor'@'%' IDENTIFIED BY '{MONITOR_PASSWORD}'",
    "GRANT PROCESS, REPLICATION CLIENT ON *.* TO 'mcp_monitor'@'%'",
    "GRANT SELECT ON performance_schema.* TO 'mcp_monitor'@'%'",
    "GRANT SELECT ON mysql.user TO 'mcp_monitor'@'%'",
    "GRANT SELECT ON sys.* TO 'mcp_monitor'@'%'",
    "GRANT SELECT ON mysql.slow_log TO 'mcp_monitor'@'%'",
]


def connect() -> pymysql.connections.Connection:
    return pymysql.connect(
        host="127.0.0.1",
        port=PORT,
        user="root",
        password=os.environ["DEMO_ROOT_PASSWORD"],
        autocommit=True,
    )


def wait_for_server() -> pymysql.connections.Connection:
    deadline = time.monotonic() + 300
    while True:
        try:
            return connect()
        except pymysql.err.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


def writer() -> None:
    with connect() as conn, conn.cursor() as cur:
        cur.execute("SET SESSION innodb_lock_wait_timeout = 600")
        cur.execute("UPDATE shop.orders SET status = 'paid' WHERE id = 1")


async def ask() -> None:
    env = {
        "MYSQL_HOST": "127.0.0.1",
        "MYSQL_PORT": str(PORT),
        "MYSQL_USER": "mcp_monitor",
        "MYSQL_PASSWORD": MONITOR_PASSWORD,
    }
    server = StdioTransport(sys.executable, ["-m", "mcp_mysql_ops"], env=env)
    async with Client(server) as client:

        async def call(tool: str, **args: Any) -> dict[str, Any]:
            result: dict[str, Any] = (await client.call_tool(tool, args)).structured_content
            return result

        health = await call("health_check")
        show(
            "health_check",
            {
                "overall": health["overall"],
                "counts_by_severity": health["counts_by_severity"],
                "findings": [
                    {k: f.get(k) for k in ("severity", "id", "title")} for f in health["findings"]
                ],
            },
        )
        locks = await call("lock_waits")
        show("lock_waits", {"blocking_tree": locks["blocking_tree"]})
        show(
            f"long_transactions(min_seconds={MIN_AGE_SECONDS})",
            await call("long_transactions", min_seconds=MIN_AGE_SECONDS),
        )


def show(title: str, data: dict[str, Any]) -> None:
    print(f"\n== {title}")
    print(json.dumps(data, indent=2, default=str))


def main() -> None:
    admin = wait_for_server()
    with admin.cursor() as cur:
        for statement in SETUP:
            cur.execute(statement)

    blocker = connect()
    blocker.autocommit(False)
    with blocker.cursor() as cur:
        cur.execute("UPDATE shop.orders SET status = 'checking' WHERE id = 1")
    threads = [threading.Thread(target=writer, daemon=True) for _ in range(WRITERS)]
    for thread in threads:
        thread.start()
    try:
        print(f"1 open transaction, {WRITERS} writers behind it; waiting for it to age...")
        time.sleep(MIN_AGE_SECONDS + 2)
        asyncio.run(ask())
    finally:
        blocker.rollback()
        for thread in threads:
            thread.join(timeout=30)
        blocker.close()
        admin.close()


if __name__ == "__main__":
    main()
