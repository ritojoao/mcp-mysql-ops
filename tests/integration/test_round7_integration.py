"""Round 7 integration: errant GTID detection on a real replica (WITH_REPLICA=1).

Not run in the round 7 session: the Docker disk budget (>= 5 GiB free on C:) was not available.
"""

from __future__ import annotations

import pytest

from mcp_mysql_ops import tools
from mcp_mysql_ops.db import open_session

pytestmark = pytest.mark.integration


def test_errant_gtid_is_reported_on_a_replica_that_wrote_locally(replica_settings):
    if replica_settings is None:
        pytest.skip("WITH_REPLICA=1 not set")
    with open_session(replica_settings) as s:
        if s.info.is_mariadb:
            pytest.skip("MariaDB uses domain-server-seq GTIDs (covered by unit tests)")
        if str(s.variables(["gtid_mode"]).get("gtid_mode")).upper() != "ON":
            pytest.skip("gtid_mode is not ON on the replica")
    # A local write on the replica (super_read_only lifted) creates a GTID under its own uuid.
    import pymysql

    conn = pymysql.connect(
        host=replica_settings.host,
        port=replica_settings.port,
        user=replica_settings.user,
        password=replica_settings.password,
        autocommit=True,
    )
    try:
        with conn.cursor() as c:
            c.execute("SET GLOBAL super_read_only = OFF")
            c.execute("SET GLOBAL read_only = OFF")
            c.execute("CREATE DATABASE IF NOT EXISTS errant_probe")
    finally:
        conn.close()
    with open_session(replica_settings) as s:
        res = tools.replication_status(s)
    g = res["gtid"]
    assert g["applicable"] is True
    assert any(e["reason"] == "own_server_uuid" for e in g["errant"]), g
