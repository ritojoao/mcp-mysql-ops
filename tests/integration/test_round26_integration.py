"""Round 26 features against a live server: replication/binlog filter review and the temporary
tablespace review. The source and the replica (WITH_REPLICA=1) both run with no filters, so the
checks assert the shape and the fail-soft behavior, not specific filter values."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session
from mcp_mysql_ops.rules import catalog

pytestmark = pytest.mark.integration

FILTER_IDS = {
    "replication_filter_statement_based",
    "binlog_filter_pitr_gap",
    "ibtmp1_unbounded_autoextend",
    "tmp_table_size_exceeds_heap",
    "innodb_temp_tablespace_large",
}


def _check_findings(out: dict) -> None:
    for f in out.get("findings", []):
        assert f["id"] in catalog.CATALOG, f["id"]


def test_replication_status_has_filters_section(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.replication_status(s)
    assert "filters" in out, sorted(out)
    flt = out["filters"]
    assert isinstance(flt, dict)
    _check_findings(out)


def test_replication_filters_on_replica(replica_settings):
    if replica_settings is None:
        pytest.skip("no replica (WITH_REPLICA=1 not set)")
    with open_session(replica_settings) as s:
        out = tools.replication_status(s)
    assert "filters" in out, sorted(out)
    _check_findings(out)
    # no filter is configured on the test replica, so the filter findings must not fire
    assert not {f["id"] for f in out.get("findings", [])} & {"replication_filter_statement_based"}


def test_innodb_metrics_temp_tablespace(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.innodb_metrics(s)
    assert "temp_tablespace" in out, sorted(out)
    tt = out["temp_tablespace"]
    assert isinstance(tt, dict)
    # MariaDB: unavailable with a reason; MySQL 8: sizes
    assert tt.get("available") is False and tt.get("reason") or tt.get("available", True), tt
    _check_findings(out)


def test_config_review_includes_round26_findings_in_catalog(monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.config_review(s)
    _check_findings(out)
    assert FILTER_IDS <= set(catalog.CATALOG)
