"""check_read_only: a quoted name does not hide a refused function call.

MySQL 8.4 runs `sleep`(2) and `get_lock`('a', 0) as the built-in functions,
so quoting the name must not get them past the guard.
"""

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, check_read_only

REJECTED = [
    "SELECT `sleep`(1)",
    "SELECT `SLEEP` (1)",
    "SELECT `sleep` /* c */ (1)",
    "SELECT `benchmark`(1000000, md5('a'))",
    "SELECT `get_lock`('a', 0)",
    "SELECT `release_lock`('a')",
    "SELECT `load_file`('/etc/hostname')",
    "SELECT `source_pos_wait`('f', 4)",
    'SELECT "sleep"(1)',
    "WITH x AS (SELECT `sleep`(1) AS s) SELECT s FROM x",
    "SELECT `sleep`#x\n(1)",
    "SELECT `sleep`-- x\n(1)",
    "SELECT `sleep`\n\t(1)",
    "SELECT `wait_for_executed_gtid_set`('uuid:1', 1)",
    "SELECT `release_all_locks`()",
    "SELECT `master_pos_wait`('f', 4)",
    "SELECT `master_gtid_wait`('0-1-1', 100)",
    "SELECT `wait_until_sql_thread_after_gtids`('a:1')",
]

ACCEPTED = [
    "SELECT `sleep` FROM t",
    "SELECT `count`(*) FROM t",
    "SELECT 'sleep(1)'",
    "SELECT `t`.`sleep` FROM t",
    "SELECT name FROM `sleep` WHERE id IN (1)",
    "SELECT `into`, `update` FROM t",
    "SELECT `sle``ep`(1)",
    "WITH `into` (a) AS (SELECT 1) SELECT a FROM `into`",
    "WITH x AS (SELECT `update` FROM t) SELECT `count`(*) FROM x",
    "SELECT * FROM (SELECT 1) AS `delete` (a)",
]


@pytest.mark.parametrize("sql", REJECTED)
def test_quoted_refused_function_is_rejected(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


@pytest.mark.parametrize("sql", ACCEPTED)
def test_quoted_name_without_refused_call_is_accepted(sql: str) -> None:
    check_read_only(sql)
