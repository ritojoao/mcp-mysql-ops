"""Round 25 features against a live server: account_workload, digest_detail, health_check
markdown and ddl_advice. Written in a round where Docker could not start (disk below the
preflight); see docs/VERIFICATION.md. The digest comes from statements this module runs itself."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session
from mcp_mysql_ops.rules import catalog

from .conftest import HOST, MONITOR_PASSWORD, MONITOR_USER, PORT

pytestmark = pytest.mark.integration

MARKER = "r25_digest_marker"


def _ps_on(root) -> bool:
    with root.cursor() as c:
        c.execute("SELECT @@performance_schema AS v")
        return bool(int(c.fetchone()["v"]))


def _run_workload_as_monitor() -> None:
    conn = pymysql.connect(
        host=HOST, port=PORT, user=MONITOR_USER, password=MONITOR_PASSWORD, autocommit=True
    )
    try:
        with conn.cursor() as c:
            for i in range(5):
                c.execute("SELECT COUNT(*) FROM opsdb.orders WHERE amount > %s", (i,))
                c.fetchall()
    finally:
        conn.close()


def _digest_for_marker(root) -> str | None:
    with root.cursor() as c:
        c.execute(
            "SELECT DIGEST AS d FROM performance_schema.events_statements_summary_by_digest "
            f"WHERE DIGEST_TEXT LIKE '%{MARKER}%' AND DIGEST_TEXT NOT LIKE '%performance_schema%' "
            "ORDER BY COUNT_STAR DESC LIMIT 1"
        )
        row = c.fetchone()
    return row["d"] if row and row["d"] else None


def test_account_workload_sees_the_monitor_account(root, monitor_settings):
    if not _ps_on(root):
        pytest.skip("performance_schema OFF")
    _run_workload_as_monitor()
    with open_session(monitor_settings) as s:
        out = tools.account_workload(s, 50)
    if not out.get("available", True) or not out.get("accounts"):
        # instrumentation consumers off: the tool must say why instead of failing
        assert out.get("note") or out.get("reason"), out
        return
    users = {a["user"] for a in out["accounts"]}
    assert MONITOR_USER in users, users
    mon = next(a for a in out["accounts"] if a["user"] == MONITOR_USER)
    assert mon["executions"] >= 5
    assert 0 <= mon["latency_share_pct"] <= 100
    for f in out.get("findings", []):
        assert f["id"] in catalog.CATALOG, f["id"]


def test_digest_detail_for_a_digest_created_here(root, monitor_settings):
    if not _ps_on(root):
        pytest.skip("performance_schema OFF")
    with root.cursor() as c:
        for i in range(7):
            c.execute(f"SELECT /* {MARKER} */ COUNT(*) FROM opsdb.orders WHERE id > {i}")
            c.fetchall()
    digest = _digest_for_marker(root)
    if digest is None:
        pytest.skip("statement digests not collected (consumer off)")
    with open_session(monitor_settings) as s:
        out = tools.digest_detail(s, digest)
    assert out["available"] is True and out["found"] is True, out
    assert out["digest"] == digest
    assert out["totals"]["exec_count"] >= 7
    assert out["per_schema"], out
    assert "explain_digest" in str(out["explain"])
    with open_session(monitor_settings) as s:
        gone = tools.digest_detail(s, "0" * 64)
    assert gone["found"] is False


def test_health_check_markdown_matches_json(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.health_check(s, budget_seconds=0, format="markdown")
    md = out["markdown"]
    assert md.startswith("# Database health report: ")
    assert "## Findings" in md
    for f in out["findings"][:3]:
        assert f["id"] in md
    with open_session(monitor_settings) as s:
        plain = tools.health_check(s, budget_seconds=0)
    assert "markdown" not in plain
    assert set(out) - {"markdown"} == set(plain)


@pytest.mark.parametrize("operation", ["add_column", "add_index", "change_column_type"])
def test_ddl_advice_on_a_real_table(monitor_settings, operation):
    with open_session(monitor_settings) as s:
        out = tools.ddl_advice(s, "opsdb", "orders", operation)
    assert out["found"] is True and out["ddl_emitted"] is False
    assert out["engine"] == "InnoDB"
    assert out["algorithm"] and out["lock"]
    assert out["table_size"]["tier"]
    assert out["advice"]
    with open_session(monitor_settings) as s:
        missing = tools.ddl_advice(s, "opsdb", "no_such_table_r25", operation)
    assert missing["found"] is False


@pytest.mark.parametrize("scheme", ["RANGE (id)", "HASH (id)"])
def test_partitioned_table_statistics_are_found_in_innodb_table_stats(
    root, monitor_settings, scheme
):
    """The persistent statistics of a partitioned table sit in one row per partition, none named
    after the table: schema_review must not call them missing, and table_detail must show them."""
    parts = (
        "(PARTITION p0 VALUES LESS THAN (100), PARTITION p1 VALUES LESS THAN MAXVALUE)"
        if scheme.startswith("RANGE")
        else "PARTITIONS 3"
    )
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.part_stats")
        c.execute(
            "CREATE TABLE opsdb.part_stats (id INT NOT NULL, v INT, PRIMARY KEY (id)) "
            f"PARTITION BY {scheme} {parts}"
        )
        c.execute("INSERT INTO opsdb.part_stats VALUES (1, 1), (150, 2), (151, 3)")
        c.execute("ANALYZE TABLE opsdb.part_stats")
    try:
        with open_session(monitor_settings) as s:
            review = tools.schema_review(s, schema="opsdb")
            detail = tools.table_detail(s, "opsdb", "part_stats")
        missing = [
            i["table_name"]
            for i in review["stale_statistics"]["items"]
            if i["reason"] == "missing_from_innodb_table_stats"
        ]
        assert "part_stats" not in missing
        stats = detail["innodb_stats"]
        assert stats["available"] is True and stats["present"] is True
        assert int(stats["n_rows"]) == 3
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.part_stats")


def test_table_names_that_contain_a_partition_marker_keep_their_own_statistics(
    root, monitor_settings
):
    """`a#p#b` and `x#P#y` are plain tables; `t#p#x` is partitioned and `t` is another table.
    No table may borrow another one's row or be reported as missing, and none may raise."""
    ddl = {
        "a": "CREATE TABLE opsdb.`a` (id INT PRIMARY KEY)",
        "a#p#b": "CREATE TABLE opsdb.`a#p#b` (id INT PRIMARY KEY)",
        "x#P#y": "CREATE TABLE opsdb.`x#P#y` (id INT PRIMARY KEY)",
        "t": "CREATE TABLE opsdb.`t` (id INT PRIMARY KEY)",
        "t2": "CREATE TABLE opsdb.`t2` (id INT PRIMARY KEY)",
        "t#p#x": "CREATE TABLE opsdb.`t#p#x` (id INT NOT NULL, PRIMARY KEY (id)) "
        "PARTITION BY HASH (id) PARTITIONS 2",
    }
    rows = {"a": 4, "a#p#b": 4, "x#P#y": 1, "t": 2, "t2": 3, "t#p#x": 5}
    try:
        with root.cursor() as c:
            for name, sql in ddl.items():
                c.execute(f"DROP TABLE IF EXISTS opsdb.`{name}`")
                c.execute(sql)
                values = ", ".join(f"({i})" for i in range(1, rows[name] + 1))
                c.execute(f"INSERT INTO opsdb.`{name}` VALUES {values}")
                c.execute(f"ANALYZE TABLE opsdb.`{name}`")
        with open_session(monitor_settings) as s:
            review = tools.schema_review(s, schema="opsdb")
            details = {n: tools.table_detail(s, "opsdb", n) for n in ddl}
        missing = {
            i["table_name"]
            for i in review["stale_statistics"]["items"]
            if i["reason"] == "missing_from_innodb_table_stats"
        }
        assert not missing & set(ddl)
        for name, detail in details.items():
            stats = detail["innodb_stats"]
            assert stats["available"] is True and stats["present"] is True, name
            assert int(stats["n_rows"]) == rows[name], name
    finally:
        with root.cursor() as c:
            for name in ddl:
                c.execute(f"DROP TABLE IF EXISTS opsdb.`{name}`")


@pytest.mark.parametrize(
    "operation,alter",
    [
        ("add_column", "ADD COLUMN extra INT NULL"),
        ("drop_column", "DROP COLUMN note"),
        ("optimize", "FORCE"),
    ],
)
def test_ddl_advice_on_a_table_with_a_fulltext_index_is_honored_by_the_server(
    root, monitor_settings, operation, alter
):
    """A FULLTEXT index forbids INSTANT and LOCK=NONE; the advised pair must be accepted and
    the pair the advice used to give for a plain table must be refused."""
    with root.cursor() as c:
        c.execute("DROP TABLE IF EXISTS opsdb.ft_ddl")
        c.execute(
            "CREATE TABLE opsdb.ft_ddl (id INT PRIMARY KEY, note VARCHAR(40), body VARCHAR(200),"
            " FULLTEXT KEY ft_body (body))"
        )
    try:
        with open_session(monitor_settings) as s:
            out = tools.ddl_advice(s, "opsdb", "ft_ddl", operation)
            maria = s.info.is_mariadb
        assert (out["algorithm"], out["lock"]) == ("INPLACE" if maria else "COPY", "SHARED")
        assert out["rebuild"] is True
        with root.cursor() as c:
            # The plain-table answer is refused on this table.
            plain = "ALGORITHM=INPLACE, LOCK=NONE"
            if operation == "add_column":
                plain = "ALGORITHM=INSTANT"
            with pytest.raises(pymysql.err.MySQLError):
                c.execute(f"ALTER TABLE opsdb.ft_ddl {alter}, {plain}")
            advised = f"ALGORITHM={out['algorithm']}, LOCK={out['lock']}"
            c.execute(f"ALTER TABLE opsdb.ft_ddl {alter}, {advised}")
    finally:
        with root.cursor() as c:
            c.execute("DROP TABLE IF EXISTS opsdb.ft_ddl")
