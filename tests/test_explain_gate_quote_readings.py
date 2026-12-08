"""explain_digest gate: a sample must also pass the read-only guard, which reads the quotes in
every way the server can (default, NO_BACKSLASH_ESCAPES, ANSI_QUOTES).

The gate's own mask (collectors/_common._mask_sql) reads backslash as an escape only. Under
ANSI_QUOTES, '\\'' "\\" ... is a string and an identifier, so the tail after them is live SQL.
"""

import pytest

from mcp_mysql_ops.collectors._common import redact_sql
from mcp_mysql_ops.collectors.queries import is_explainable

REFUSED = [
    "SELECT '\\'' \"\\\" FOR UPDATE -- \"",
    "SELECT id FROM t WHERE a = '\\'' AND \"\\\" INTO @v -- \"",
    "SELECT id FROM t WHERE a = '\\'' AND \"\\\" LOCK IN SHARE MODE -- \"",
    "SELECT NEXTVAL(s)",
    "SELECT NEXT VALUE FOR s",
]

STILL_OK = [
    "SELECT 'it\\'s' AS a",
    "SELECT 'a\\_b' AS a FROM t WHERE b LIKE 'x\\%'",
    "SELECT id FROM t WHERE a = 1",
    "WITH c AS (SELECT 1 AS n) SELECT n FROM c",
]


@pytest.mark.parametrize("sql", REFUSED)
def test_gate_refuses_what_the_guard_refuses(sql: str) -> None:
    ok, reason = is_explainable(sql)
    assert not ok, reason


@pytest.mark.parametrize("sql", STILL_OK)
def test_gate_still_accepts_plain_selects(sql: str) -> None:
    assert is_explainable(sql) == (True, "ok")


@pytest.mark.parametrize(
    "sql",
    [
        # Valid under NO_BACKSLASH_ESCAPES or ANSI_QUOTES: the readings split the literals
        # differently, so redact_sql must fail closed to the unparseable marker.
        "SELECT * FROM t WHERE a='x\\' AND b='SECRET' AND c='\\'",
        "SELECT * FROM t WHERE pw='a\\' AND token='SECRET' AND q='b\\'",
        # even quote count: a trailing comment holding a quote closes the pairing
        "SELECT 'a\\' AS c, 'SECRET' -- '",
        "SELECT * FROM u WHERE pw = 'x\\' OR pw = 'SECRET' #'",
        'SELECT "a\\" AS c, "SECRET" -- "',
        # truncated sample: under NO_BACKSLASH_ESCAPES the last literal is left open and holds
        # what the default reading takes for a backtick identifier
        "SELECT * FROM t WHERE pw = 'x\\' ' `SECRET`",
        "SELECT * FROM t WHERE pw = 'x\\' \" `SECRET`",
    ],
)
def test_redaction_never_leaks_a_literal_read_without_escapes(sql: str) -> None:
    out = redact_sql(sql)
    assert out is not None and "SECRET" not in out
