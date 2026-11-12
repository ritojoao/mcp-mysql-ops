"""Round 18: transaction health (commit/rollback ratio, read-write mix, prepared XA)."""

from __future__ import annotations

import pymysql

from mcp_mysql_ops import advisor
from mcp_mysql_ops.collectors.innodb import transaction_health
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules.innodb import transaction_health_findings
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

SUMMARY = "events_transactions_summary_global_by_event_name"


def status(commit, rollback, **xa):
    out = {"Com_commit": str(commit), "Com_rollback": str(rollback)}
    out.update({f"Com_xa_{k}": str(v) for k, v in xa.items()})
    return out


def session(info=MYSQL84, summary=None, current=None):
    return FakeSession(
        info,
        [
            (SUMMARY, summary if summary is not None else []),
            ("events_transactions_current", current if current is not None else []),
        ],
    )


def findings(tx):
    skipped: list[dict[str, str]] = []
    return {f["id"]: f for f in transaction_health_findings(tx, skipped)}, skipped


def test_high_rollback_ratio_with_instrumentation():
    s = session(summary=[{"total": 1500, "read_write": 1200, "read_only": 300}])
    tx = transaction_health(s, status(1000, 500))
    assert tx["rollback_pct"] == 33.33 and tx["source"] == "performance_schema"
    assert tx["read_write"] == 1200 and tx["read_only"] == 300
    found, skipped = findings(tx)
    assert found["transaction_rollback_ratio_high"]["severity"] == "warning"
    assert skipped == []


def test_rollback_ratio_needs_minimum_sample_and_threshold():
    s = session(summary=[{"total": 10, "read_write": 5, "read_only": 5}])
    assert not findings(transaction_health(s, status(5, 5)))[0]  # 50% but only 10 transactions
    assert not findings(transaction_health(s, status(9000, 1000)))[0]  # 10% of plenty


def test_no_instrumentation_reports_the_setting_needed():
    tx = transaction_health(session(summary=[]), status(10, 0))
    assert tx["instrumentation"]["available"] is False
    assert "setup_instruments" in tx["instrumentation"]["setting_needed"]
    assert tx["total"] == 10 and "read_write" not in tx
    found, skipped = findings(tx)
    assert not found
    assert skipped[0]["check"] == "innodb.transactions"
    assert "setup_consumers" in skipped[0]["reason"]


def test_instrumentation_unreadable_fails_soft():
    err = pymysql.err.OperationalError(1142, "SELECT command denied")
    tx = transaction_health(session(summary=err), status(10, 0))
    assert tx["instrumentation"]["available"] is False
    assert tx["xa_prepared"]["available"] is False


def test_mariadb_uses_counters_only():
    s = FakeSession(MARIADB118, [])  # any performance_schema query would fail the test
    tx = transaction_health(s, status(2000, 800, prepare=2))
    assert tx["source"] == "status_counters" and tx["rollback_pct"] == 28.57
    assert tx["xa"]["prepare"] == 2
    assert tx["instrumentation"]["available"] is False
    assert findings(tx)[0]["transaction_rollback_ratio_high"]


def test_mysql_57_is_supported_and_older_is_not_queried():
    s = session(MYSQL57, summary=[{"total": 4, "read_write": 3, "read_only": 1}])
    assert transaction_health(s, status(1, 0))["read_write"] == 3
    old = FakeSession(ServerInfo("mysql", (5, 6, 51), "5.6.51"), [])
    assert transaction_health(old, status(1, 0))["instrumentation"]["available"] is False


def test_prepared_xa_branches():
    s = session(
        summary=[{"total": 50, "read_write": 50, "read_only": 0}],
        current=[{"thread_id": 7, "format_id": 1, "age_seconds": 4000}],
    )
    tx = transaction_health(s, status(50, 0))
    assert tx["xa_prepared"]["count"] == 1 and tx["xa_prepared"]["oldest_seconds"] == 4000
    found, _ = findings(tx)
    assert found["xa_prepared_long"]["severity"] == "critical"
    young = session(
        summary=[{"total": 50, "read_write": 50, "read_only": 0}],
        current=[{"thread_id": 7, "format_id": 1, "age_seconds": 20}],
    )
    assert not findings(transaction_health(young, status(50, 0)))[0]
    mid = session(
        summary=[{"total": 50, "read_write": 50, "read_only": 0}],
        current=[{"thread_id": 7, "format_id": 1, "age_seconds": 600}],
    )
    assert (
        findings(transaction_health(mid, status(50, 0)))[0]["xa_prepared_long"]["severity"]
        == "warning"
    )


def test_prepared_xa_from_engine_status_when_instrumentation_off():
    engine = "TRANSACTIONS\n---TRANSACTION 421, ACTIVE (PREPARED) 900 sec\n"
    tx = transaction_health(session(summary=[]), status(10, 0), engine)
    assert tx["xa_prepared"]["source"] == "SHOW ENGINE INNODB STATUS"
    assert tx["xa_prepared"]["count"] == 1 and tx["xa_prepared"]["oldest_seconds"] == 900
    assert "xa_prepared_long" in findings(tx)[0]


def test_wired_into_health_findings_and_catalog():
    tx = transaction_health(
        session(summary=[{"total": 1500, "read_write": 1, "read_only": 1}]), status(1000, 500)
    )
    out = advisor.evaluate_health({"innodb": {"transactions": tx}})
    ids = {f["id"] for f in out["findings"]}
    assert "transaction_rollback_ratio_high" in ids
    for code in ("transaction_rollback_ratio_high", "xa_prepared_long"):
        assert catalog.CATALOG[code]["verify"]


def test_innodb_metrics_includes_transactions_section():
    from mcp_mysql_ops import tools
    from tests.test_tools_fake import innodb_session, innodb_text

    res = tools.innodb_metrics(innodb_session(text=innodb_text(2000, 1900)))
    assert res["transactions"]["instrumentation"]["available"] is False
    assert res["transactions"]["commits"] == 0
