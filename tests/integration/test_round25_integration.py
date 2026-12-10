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
