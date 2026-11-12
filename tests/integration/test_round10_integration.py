"""Round 10 integration: optimizer histograms on a real server (runs only in CI)."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def test_histograms_end_to_end(root, monitor_settings):
    with root.cursor() as c:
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
