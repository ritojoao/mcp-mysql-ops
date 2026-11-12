"""Round 22 features against a live server: doctor, table_sizes capacity, partition detail."""

from __future__ import annotations

import os
import subprocess
import sys

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

from .conftest import HOST, MONITOR_PASSWORD, MONITOR_USER, PORT

pytestmark = pytest.mark.integration

CAP_TABLE = "r22_capacity"
PART_TABLE = "r22_ranged"


@pytest.fixture(autouse=True)
def _drop_tables_after(root):
    """Leave no table behind: other integration tests assert schema-wide review sections."""
    yield
    with root.cursor() as c:
        for t in (CAP_TABLE, PART_TABLE):
            c.execute(f"DROP TABLE IF EXISTS opsdb.{t}")


def _doctor(password: str) -> subprocess.CompletedProcess[str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("MYSQL_") or k.startswith("MYSQL_TEST_")
    }
    env.update(
        MYSQL_HOST=str(HOST),
        MYSQL_PORT=str(PORT),
        MYSQL_USER=MONITOR_USER,
        MYSQL_PASSWORD=password,
        MYSQL_CONNECT_TIMEOUT="5",
        MYSQL_CONNECT_RETRIES="0",
    )
    return subprocess.run(
        [sys.executable, "-I", "-m", "mcp_mysql_ops", "--doctor"],
        env=env,
        capture_output=True,
        text=True,
        timeout=90,
    )


def test_doctor_exit_codes(monitor_settings):
    ok = _doctor(MONITOR_PASSWORD)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "doctor: OK" in ok.stdout
    bad = _doctor("definitely-wrong-password")
    assert bad.returncode != 0, bad.stdout + bad.stderr
    assert "doctor: FAILED" in bad.stdout and "FAIL" in bad.stdout
    assert "definitely-wrong-password" not in bad.stdout + bad.stderr


def test_table_sizes_capacity_headroom_and_days_to_full(root, monitor_settings):
    with root.cursor() as c:
        c.execute(f"DROP TABLE IF EXISTS opsdb.{CAP_TABLE}")
        c.execute(
            f"""CREATE TABLE opsdb.{CAP_TABLE} (
                    id INT UNSIGNED PRIMARY KEY AUTO_INCREMENT, payload VARCHAR(200) NOT NULL
                ) ENGINE=InnoDB AUTO_INCREMENT=4000000000"""
        )
        c.executemany(
            f"INSERT INTO opsdb.{CAP_TABLE} (payload) VALUES (%s)",
            [("x" * 150,) for _ in range(500)],
        )
        c.execute(f"ANALYZE TABLE opsdb.{CAP_TABLE}")
    with open_session(monitor_settings) as s:
        rep = tools.table_sizes(s, schema="opsdb", limit=20, capacity=True)
        flavor_is_mariadb = s.info.is_mariadb
    cap = rep["capacity"]
    assert cap["available"] is True, cap
    row = next(t for t in cap["tables"] if t["table_name"] == CAP_TABLE)
    assert isinstance(row["free_bytes"], int) and row["free_bytes"] >= 0
    assert "data_bytes" in row and "share_of_data_pct" in row
    ai = row["auto_increment"]
    assert ai["column"] == "id" and ai["next_value"] >= 4000000000
    assert ai["headroom_pct"] is not None and 5 < ai["headroom_pct"] < 10
    assert "reclaimable_bytes" in cap
    assert isinstance(cap["days_to_full_note"], str) and cap["days_to_full_note"]
    if not flavor_is_mariadb:
        assert cap["days_to_full"] is None
        assert cap["datadir_free_bytes"] is None
        assert "MySQL exposes no SQL view" in cap["days_to_full_note"]


def test_table_detail_range_partition_window(root, monitor_settings):
    with root.cursor() as c:
        c.execute(f"DROP TABLE IF EXISTS opsdb.{PART_TABLE}")
        c.execute(
            f"""CREATE TABLE opsdb.{PART_TABLE} (
                    id INT NOT NULL, d DATE NOT NULL, PRIMARY KEY (id, d)
                ) ENGINE=InnoDB
                PARTITION BY RANGE COLUMNS (d) (
                    PARTITION p2019 VALUES LESS THAN ('2020-01-01'),
                    PARTITION p2020 VALUES LESS THAN ('2021-01-01')
                )"""
        )
        c.execute(f"INSERT INTO opsdb.{PART_TABLE} VALUES (1, '2019-05-05'), (2, '2020-05-05')")
    with open_session(monitor_settings) as s:
        rep = tools.table_detail(s, "opsdb", PART_TABLE)
    part = rep["partitions"]
    assert part["partition_list"], part
    names = [p["name"] for p in part["partition_list"]]
    assert names == ["p2019", "p2020"], names
    assert all(
        {"rows", "data_bytes", "index_bytes", "description"} <= set(p)
        for p in part["partition_list"]
    )
    gap = part["next_range_boundary_gap"]
    assert gap["exhausted"] is True and gap["days_until_boundary"] < 0, gap
    assert gap["highest_partition"] == "p2020"
    ids = {f["issue"] for f in part["findings"]}
    assert "range_window_exhausted" in ids, ids
