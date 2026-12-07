"""check_read_only: a WITH clause must lead into a SELECT, never into DML."""

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, check_read_only

REJECTED = [
    "WITH x AS (SELECT 1) DELETE FROM t",
    "WITH x AS (SELECT 1) DELETE FROM t WHERE id IN (SELECT * FROM x)",
    "WITH x AS (SELECT 1) UPDATE t SET a = 1",
    "with x as (select 1) update t set a = 1",
    "WITH x AS (SELECT 1)\nDELETE\tFROM t",
    "WITH x AS (SELECT 1) /* c */ DELETE FROM t",
    "WITH x AS (SELECT 1) -- c\nUPDATE t SET a = 1",
    "WITH RECURSIVE r (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
    "DELETE FROM t WHERE id IN (SELECT n FROM r)",
    "WITH RECURSIVE r (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) "
    "UPDATE t SET a = 'x' WHERE id IN (SELECT n FROM r)",
    "WITH a AS (SELECT 1), b AS (SELECT 2) DELETE t FROM t JOIN a",
    "WITH x AS (SELECT 1) REPLACE t SELECT * FROM x",
    "WITH x AS (SELECT 1) INSERT t SELECT * FROM x",
    "(WITH x AS (SELECT 1) DELETE FROM t)",
]

ACCEPTED = [
    "WITH x AS (SELECT 1 AS a) SELECT a FROM x",
    "WITH RECURSIVE r (n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r WHERE n < 3) SELECT * FROM r",
    "WITH x AS (SELECT REPLACE(name, 'a', 'b') AS n FROM t) SELECT n FROM x",
    "WITH x AS (SELECT INSERT(name, 1, 2, 'zz') AS n FROM t) SELECT n FROM x",
    "WITH x AS (SELECT 'delete from t' AS s) SELECT s FROM x",
    "WITH x AS (SELECT `update` FROM t) SELECT * FROM x",
    "WITH x AS (SELECT t.update FROM t) SELECT * FROM x",
    "WITH x AS (SELECT 1) SELECT * FROM x /* UPDATE t SET a = 1 */",
]


@pytest.mark.parametrize("sql", REJECTED)
def test_with_leading_into_dml_is_rejected(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


@pytest.mark.parametrize("sql", ACCEPTED)
def test_with_leading_into_select_is_accepted(sql: str) -> None:
    check_read_only(sql)


@pytest.mark.parametrize("sql", ["DELETE FROM t", "UPDATE t SET a = 1"])
def test_plain_dml_still_rejected(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)
