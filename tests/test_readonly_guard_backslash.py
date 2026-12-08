"""check_read_only must hold whether or not the server runs with NO_BACKSLASH_ESCAPES.

Under that sql_mode '\\' is a complete string, so a mask that always treats backslash as an
escape hides the rest of the statement. The guard checks both readings.
"""

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, check_read_only

REJECTED = [
    r"WITH x AS (SELECT '\') DELETE FROM t WHERE a='x'",
    r"WITH x AS (SELECT '\') UPDATE t SET a = 'y' WHERE a='x'",
    r"SELECT '\' , 1 FROM t WHERE a='x' INTO @v",
    r"SELECT '\' , id FROM t WHERE a='x' FOR UPDATE",
    r"SELECT '\' , id FROM t WHERE a='x' LOCK IN SHARE MODE",
    r"SELECT '\' , SLEEP(5), 'x'",
    r"SELECT '\' ; DELETE FROM t WHERE a='x'",
    r'SELECT "\" , 1 FROM t WHERE a="x" INTO @v',
]

ACCEPTED = [
    r"SELECT 'a\_b' AS s",
    r"SELECT * FROM t WHERE name LIKE 'tmp\_%'",
    r"SELECT '\\' AS backslash",
    r"SELECT 'C:\\path' AS p",
    r"SELECT 'it''s' AS s",
    r"WITH x AS (SELECT 'a\_b' AS s) SELECT s FROM x",
]


@pytest.mark.parametrize("sql", REJECTED)
def test_backslash_quote_cannot_hide_a_forbidden_tail(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


@pytest.mark.parametrize("sql", ACCEPTED)
def test_ordinary_backslashes_still_accepted(sql: str) -> None:
    check_read_only(sql)


# ANSI_QUOTES alone: '...' honours backslash, "..." is an identifier without escapes. Each of
# these hides its tail from both the default and the NO_BACKSLASH_ESCAPES reading.
ANSI_HYBRID = [
    "WITH c AS (SELECT '\\'' \"\\\") DELETE FROM t WHERE id=1 -- \"",
    "WITH c AS (SELECT '\\'' \"\\\") UPDATE t SET v=1 WHERE id=2 -- \"",
    "SELECT '\\'' \"\\\", id FROM t WHERE id=1 FOR UPDATE -- \"",
    "SELECT 1 FROM t WHERE a='\\'' AND \"\\\" INTO OUTFILE '/x' -- \"",
    "SELECT '\\'' \"\\\" ; DROP TABLE t; -- \"",
]


@pytest.mark.parametrize("sql", ANSI_HYBRID)
def test_ansi_quotes_reading_cannot_hide_a_forbidden_tail(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)


@pytest.mark.parametrize(
    "sql",
    [
        # Fail closed by design: a backslash before a quote is read every way the server could,
        # so a later literal holding a keyword or ';' is refused even in the default mode.
        "SELECT 'it\\'s' AS a, 'x for update' AS b",
        "SELECT 'a\\'b' AS a WHERE c='into;'",
    ],
)
def test_ambiguous_backslash_quote_fails_closed(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)
