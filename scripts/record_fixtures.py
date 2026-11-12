"""Record real-server fixtures for tests/test_real_fixtures.py.

Run by scripts/record-fixtures.sh against a throwaway container (MYSQL_TEST_HOST, _PORT and
_ROOT_PASSWORD), never against a real server:

    python -I scripts/record_fixtures.py <label> <output-dir>

Every statement a tool sends goes through tests.real_fixtures.RecordingSession; the log is
scrubbed (secrets, hostnames, SQL literals) before it is written, then replayed once so the
stored expected finding ids describe exactly what the scrubbed file produces.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import pymysql  # noqa: E402
from tests import real_fixtures as rf  # noqa: E402

from mcp_mysql_ops import tools  # noqa: E402
from mcp_mysql_ops.compat import parse_version  # noqa: E402

SCHEMA = "opsdb"
TABLE = "orders"
TOOLS = {
    "health_check": lambda s: tools.health_check(s, budget_seconds=0),
    "schema_review": lambda s: tools.schema_review(s),
    "binlog_events": lambda s: tools.binlog_events(s),
    "table_detail": lambda s: tools.table_detail(s, SCHEMA, TABLE),
    "innodb_metrics": lambda s: tools.innodb_metrics(s),
}


def finding_ids(result: dict) -> list[str]:
    return sorted({f["id"] for f in result.get("findings", []) if isinstance(f, dict)})


def prepare(conn: pymysql.connections.Connection) -> None:
    """A small sample schema in the throwaway container (the only writes this script makes)."""
    with conn.cursor() as c:
        c.execute(f"CREATE DATABASE IF NOT EXISTS {SCHEMA}")
        c.execute(f"DROP TABLE IF EXISTS {SCHEMA}.{TABLE}")
        c.execute(
            f"""CREATE TABLE {SCHEMA}.{TABLE} (
                   id INT PRIMARY KEY AUTO_INCREMENT,
                   customer VARCHAR(40) NOT NULL,
                   amount DECIMAL(10,2) NOT NULL,
                   KEY idx_customer (customer),
                   KEY idx_never_used (amount, customer)
               ) ENGINE=InnoDB"""
        )
        c.executemany(
            f"INSERT INTO {SCHEMA}.{TABLE} (customer, amount) VALUES (%s, %s)",
            [(f"c{i % 50}", i) for i in range(500)],
        )
        c.execute(f"ANALYZE TABLE {SCHEMA}.{TABLE}")


def main(label: str, out_dir: Path) -> int:
    conn = pymysql.connect(
        host=os.environ["MYSQL_TEST_HOST"],
        port=int(os.environ.get("MYSQL_TEST_PORT", "3306")),
        user="root",
        password=os.environ.get("MYSQL_TEST_ROOT_PASSWORD", ""),
        cursorclass=pymysql.cursors.DictCursor,
        autocommit=True,
    )
    try:
        prepare(conn)
        with conn.cursor(pymysql.cursors.Cursor) as cur:
            cur.execute("SELECT VERSION(), @@version_comment")
            version, comment = cur.fetchone()
        info = parse_version(str(version), str(comment or ""))
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, call in TOOLS.items():
            rec = rf.RecordingSession(conn, info)
            rec.try_set("SET SESSION TRANSACTION READ ONLY")
            call(rec)
            log = rf.scrub(rec.log)
            replay = rf.ReplaySession(info, log)
            result = call(replay)
            rf.dump(
                out_dir / f"{name}.json",
                label,
                info,
                log,
                tool=name,
                expected_finding_ids=finding_ids(result),
                top_level_keys=sorted(result),
            )
            print(f"{label}/{name}.json: {len(log)} statements", file=sys.stderr)
    finally:
        conn.close()
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: record_fixtures.py <label> <output-dir>")
    sys.exit(main(sys.argv[1], Path(sys.argv[2])))
