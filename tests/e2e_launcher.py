"""Stdio server entry point for tests/test_protocol_e2e.py.

Starts the real ``mcp_mysql_ops.server.main`` but swaps the connection factory for a FakeSession,
so the whole MCP protocol path runs without a database. Not a test module.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pymysql  # noqa: E402

from mcp_mysql_ops import server  # noqa: E402
from tests.fakes import MYSQL84, FakeSession  # noqa: E402

STATUS = [
    {"Variable_name": "Uptime", "Value": "100"},
    {"Variable_name": "Max_used_connections", "Value": "490"},
    {"Variable_name": "Threads_connected", "Value": "5"},
]
VARIABLES = [
    {"Variable_name": "log_bin", "Value": "OFF"},
    {"Variable_name": "max_connections", "Value": "500"},
    {"Variable_name": "innodb_buffer_pool_size", "Value": "134217728"},
]


class _Ctx:
    def __enter__(self) -> FakeSession:
        return FakeSession(
            MYSQL84,
            [
                ("SHOW GLOBAL STATUS", STATUS),
                ("SHOW GLOBAL VARIABLES", VARIABLES),
                (".", pymysql.err.OperationalError(1227, "denied")),
            ],
        )

    def __exit__(self, *exc: object) -> bool:
        return False


server.open_session = lambda settings: _Ctx()  # type: ignore[assignment]

if __name__ == "__main__":
    server.main(sys.argv[1:])
