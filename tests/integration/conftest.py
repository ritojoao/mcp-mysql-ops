"""Integration fixtures. Skipped unless MYSQL_TEST_HOST is set (see scripts/test-docker.sh)."""

from __future__ import annotations

import os
import time

import pymysql
import pytest

from mcp_mysql_ops.db import Settings

HOST = os.environ.get("MYSQL_TEST_HOST")
PORT = int(os.environ.get("MYSQL_TEST_PORT", "3306"))
ROOT_PASSWORD = os.environ.get("MYSQL_TEST_ROOT_PASSWORD", "")
REPLICA_PORT = os.environ.get("MYSQL_TEST_REPLICA_PORT")

MONITOR_USER = "mcp_monitor"
MONITOR_PASSWORD = "monitor-test-only"

pytestmark = pytest.mark.integration


def pytest_collection_modifyitems(config, items):
    if HOST:
        return
    skip = pytest.mark.skip(reason="MYSQL_TEST_HOST not set")
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(skip)


def root_connect(port: int = PORT, **kw) -> pymysql.connections.Connection:
    kw.setdefault("autocommit", True)
    return pymysql.connect(
        host=HOST,
        port=port,
        user="root",
        password=ROOT_PASSWORD,
        cursorclass=pymysql.cursors.DictCursor,
        **kw,
    )


def _wait_ready(port: int, timeout: float = 90) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            root_connect(port).close()
            return
        except pymysql.err.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(1)


@pytest.fixture(scope="session")
def root():
    _wait_ready(PORT)
    conn = root_connect()
    with conn.cursor() as c:
        c.execute("CREATE DATABASE IF NOT EXISTS opsdb")
        c.execute("DROP TABLE IF EXISTS opsdb.orders")
        c.execute(
            """CREATE TABLE opsdb.orders (
                   id INT PRIMARY KEY AUTO_INCREMENT,
                   customer VARCHAR(40) NOT NULL,
                   amount DECIMAL(10,2) NOT NULL,
                   created DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                   KEY idx_customer (customer),
                   KEY idx_never_used (amount, created)
               ) ENGINE=InnoDB"""
        )
        c.executemany(
            "INSERT INTO opsdb.orders (customer, amount) VALUES (%s, %s)",
            [(f"c{i % 50}", i) for i in range(2000)],
        )
        c.execute("ANALYZE TABLE opsdb.orders")
        c.execute("DROP TABLE IF EXISTS opsdb.nopk")
        c.execute(
            """CREATE TABLE opsdb.nopk (
                   customer VARCHAR(40) NOT NULL,
                   email VARCHAR(80) NOT NULL,
                   KEY idx_customer_a (customer),
                   KEY idx_customer_b (customer),
                   UNIQUE KEY uq_email (email)
               ) ENGINE=InnoDB"""
        )
        c.execute("INSERT INTO opsdb.nopk VALUES ('a', 'a@x'), ('b', 'b@x')")
        c.execute(f"DROP USER IF EXISTS '{MONITOR_USER}'@'%'")
        c.execute(f"CREATE USER '{MONITOR_USER}'@'%' IDENTIFIED BY '{MONITOR_PASSWORD}'")
        c.execute(f"GRANT SELECT, PROCESS, REPLICATION CLIENT ON *.* TO '{MONITOR_USER}'@'%'")
        c.execute("SELECT VERSION() AS v")
        if "mariadb" in c.fetchone()["v"].lower():
            # MariaDB 10.5+ split REPLICATION CLIENT; SHOW SLAVE STATUS needs SLAVE MONITOR
            c.execute(f"GRANT SLAVE MONITOR ON *.* TO '{MONITOR_USER}'@'%'")
    yield conn
    conn.close()


@pytest.fixture(scope="session")
def monitor_settings(root) -> Settings:
    return Settings(host=HOST, port=PORT, user=MONITOR_USER, password=MONITOR_PASSWORD)


@pytest.fixture(scope="session")
def root_settings(root) -> Settings:
    return Settings(host=HOST, port=PORT, user="root", password=ROOT_PASSWORD)


@pytest.fixture(scope="session")
def replica_settings(root) -> Settings | None:
    if not REPLICA_PORT:
        return None
    _wait_ready(int(REPLICA_PORT))
    return Settings(host=HOST, port=int(REPLICA_PORT), user="root", password=ROOT_PASSWORD)
