"""check_read_only: MariaDB sequence functions that advance or set a sequence are refused.

NEXTVAL(), SETVAL() and NEXT VALUE FOR write the sequence table (MariaDB 10.3+). LASTVAL() and
PREVIOUS VALUE FOR only read the session's last value and stay allowed.
"""

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, check_read_only

REJECTED = [
    "SELECT NEXTVAL(s)",
    "SELECT nextval(db.s)",
    "SELECT NEXTVAL (s)",
    "SELECT SETVAL(s, 100)",
    "SELECT setval(s, 100, 0)",
    "SELECT NEXT VALUE FOR s",
    "SELECT next value for db.s",
    "SELECT NEXT\n  VALUE\tFOR s",
    "SELECT NEXT /* c */ VALUE FOR s",
    "SELECT `nextval`(s)",
    "SELECT `SETVAL`(s, 1)",
    "WITH x AS (SELECT NEXTVAL(s) AS n) SELECT n FROM x",
    "SELECT 1 FROM t WHERE id = NEXTVAL(s)",
    # sql_mode=ORACLE: seq.nextval advances the sequence (MariaDB 11.4, tested)
    "SELECT s.nextval",
    "SELECT db.s.NEXTVAL",
    "SELECT s . nextval FROM dual",
    "SELECT s.`nextval`",
]

ACCEPTED = [
    "SELECT LASTVAL(s)",
    "SELECT PREVIOUS VALUE FOR s",
    "SELECT 'nextval(s)' AS txt",
    "SELECT `next value for` FROM t",
    "SELECT nextval_count FROM t",
    "SELECT next_value, for_x FROM t",
    "SELECT s.currval",
    "SELECT t.nextval_at FROM t",
]


@pytest.mark.parametrize("sql", REJECTED)
def test_sequence_writes_rejected(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


@pytest.mark.parametrize("sql", ACCEPTED)
def test_sequence_reads_and_lookalikes_accepted(sql: str) -> None:
    check_read_only(sql)
