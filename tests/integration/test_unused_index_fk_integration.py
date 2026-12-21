"""unused_indexes against a live server: the only index behind a foreign key is
not offered for removal, because the engine refuses to drop it (error 1553)."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


@pytest.fixture
def fk_tables(root):
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.fk_child")
        c.execute("DROP TABLE IF EXISTS opsdb.fk_parent")
        c.execute("CREATE TABLE opsdb.fk_parent (id INT PRIMARY KEY) ENGINE=InnoDB")
        c.execute(
            """CREATE TABLE opsdb.fk_child (
                   id INT PRIMARY KEY,
                   pid INT,
                   note VARCHAR(20),
                   KEY idx_note (note),
                   CONSTRAINT fk_child_pid FOREIGN KEY (pid) REFERENCES opsdb.fk_parent (id)
               ) ENGINE=InnoDB"""
        )
    yield
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.fk_child")
        c.execute("DROP TABLE IF EXISTS opsdb.fk_parent")


def test_unused_indexes_skips_the_foreign_key_index(root, monitor_settings, fk_tables):
    with root.cursor() as c:
        # the engine really refuses what the old advice said to do
        with pytest.raises(pymysql.err.MySQLError) as err:
            c.execute("ALTER TABLE opsdb.fk_child DROP INDEX fk_child_pid")
        assert err.value.args[0] == 1553
    with open_session(monitor_settings) as s:
        res = tools.unused_indexes(s, schema="opsdb")
        if not res.get("available"):
            pytest.skip(res.get("reason", "performance_schema unavailable"))
        names = {(i["table_name"], i["index_name"]) for i in res["indexes"]}
        assert ("fk_child", "idx_note") in names
        assert ("fk_child", "fk_child_pid") not in names
        assert res["foreign_key_indexes_skipped"] >= 1


def test_unused_indexes_lists_non_unique_indexes_across_100_table_batches(root, monitor_settings):
    schema = "unused_many"
    with root.cursor() as c:
        c.execute(f"DROP DATABASE IF EXISTS {schema}")
        c.execute(f"CREATE DATABASE {schema}")
        for n in range(130):
            c.execute(
                f"""CREATE TABLE {schema}.t{n:03d} (id INT PRIMARY KEY, a INT, b INT,
                        KEY ka (a), UNIQUE KEY ub (b)) ENGINE=InnoDB"""
            )
    try:
        with open_session(monitor_settings) as s:
            res = tools.unused_indexes(s, schema=schema, limit=1000)
            if not res.get("available"):
                pytest.skip(res.get("reason", "performance_schema unavailable"))
            got = [(i["table_name"], i["index_name"]) for i in res["indexes"]]
        assert got == [(f"t{n:03d}", "ka") for n in range(130)]  # ordered, no PRIMARY, no UNIQUE
    finally:
        with root.cursor() as c:
            c.execute(f"DROP DATABASE IF EXISTS {schema}")
