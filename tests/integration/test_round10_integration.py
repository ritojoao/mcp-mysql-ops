"""Round 10 integration: optimizer histograms on a real server (runs only in CI)."""

from __future__ import annotations

import re

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def test_histograms_end_to_end(root, monitor_settings):
    with root.cursor() as c:
        c.execute("SELECT VERSION() AS v")
        raw = str(c.fetchone()["v"])
        nums = tuple(int(x) for x in re.match(r"(\d+)\.(\d+)", raw).groups())
        if "mariadb" in raw.lower():
            if nums < (10, 7):
                pytest.skip("MariaDB JSON histograms need 10.7+")
        elif nums < (8, 0):
            pytest.skip("MySQL histograms need 8.0+")
        c.execute("DROP TABLE IF EXISTS opsdb.hist_t")
        c.execute("CREATE TABLE opsdb.hist_t (id INT PRIMARY KEY, kind INT) ENGINE=InnoDB")
        c.execute("INSERT INTO opsdb.hist_t VALUES (1, 1), (2, 1), (3, 2), (4, 3)")
        c.execute("SELECT VERSION() AS v")
        version = str(c.fetchone()["v"])
        if "mariadb" in version.lower():
            c.execute("SET SESSION histogram_type = 'JSON_HB'")
            c.execute("ANALYZE TABLE opsdb.hist_t PERSISTENT FOR ALL")
            c.execute("SET SESSION histogram_size = 16")
            c.execute("ANALYZE TABLE opsdb.hist_t PERSISTENT FOR COLUMNS (kind) INDEXES ()")
        else:
            c.execute("ANALYZE TABLE opsdb.hist_t UPDATE HISTOGRAM ON kind WITH 4 BUCKETS")
    with open_session(monitor_settings) as s:
        hist = tools.read_histograms(s, "opsdb", "hist_t")
        detail = tools.table_detail(s, "opsdb", "hist_t")
        review = tools.schema_review(s, schema="opsdb")
    assert hist["available"], hist
    assert [h["column_name"] for h in hist["histograms"]] == ["kind"], hist
    assert detail["histograms"]["count"] == 1
    kind = next(c for c in detail["columns"] if c["name"] == "kind")
    assert "histogram" in kind
    assert review["stale_histograms"]["available"] is True
    assert review["stale_histograms"]["count"] == 0  # just built


def test_client_activity_lists_monitor_account_and_connect_error_fields(root, monitor_settings):
    with open_session(monitor_settings) as s:
        out = tools.client_activity(s)
    assert out["available"] is True
    assert "global" in out and "aborted_connects" in out["global"], out
    assert "max_connect_errors" in out
    users = {a["user"] for a in out["accounts"]}
    if out["accounts"]:
        assert "mcp_monitor" in users, out["accounts"]
    else:  # performance_schema off or accounts table not readable: must be explained
        assert out["skipped_checks"], out
    for host in out["hosts"]:
        assert {"connect_errors", "host_blocked_errors", "pct_of_max_connect_errors"} <= set(host)


def test_safer_step_text_matches_server_flavor(root, monitor_settings):
    with open_session(monitor_settings) as s:
        review = tools.schema_review(s, schema="opsdb")
        is_maria = s.info.is_mariadb
        if not is_maria and not s.info.at_least(8, 0):
            pytest.skip("invisible indexes need MySQL 8.0+")
    items = review["redundant_indexes"]["items"]
    steps = [i["safer_step"] for i in items if "safer_step" in i]
    assert steps, items
    verb = "IGNORED" if is_maria else "INVISIBLE"
    assert all("ALTER INDEX" in t and t.count(verb) == 1 for t in steps), steps
    other = "INVISIBLE" if is_maria else "IGNORED"
    assert not any(other in t for t in steps), steps
