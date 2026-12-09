"""Seeded, stdlib-only mutation corpus for the read-only guard.

Write variants must always be rejected; statements the collectors really issue
(and their harmless mutations: case, leading comments, whitespace) must be accepted.
"""

from __future__ import annotations

import random

import pytest

from mcp_mysql_ops.db import ReadOnlyViolation, Session, check_read_only
from tests.fakes import MYSQL84
from tests.test_readonly_guard import _sql_literals

SEEDS = range(20)

WRITES = [
    "INSERT INTO t VALUES (1)",
    "UPDATE t SET a=1",
    "DELETE FROM t",
    "REPLACE INTO t VALUES (1)",
    "DROP TABLE t",
    "TRUNCATE t",
    "ALTER TABLE t ENGINE=InnoDB",
    "CREATE TABLE x (a int)",
    "GRANT ALL ON *.* TO u",
    "KILL 1",
    "KILL QUERY 1",
    "SET GLOBAL read_only=0",
    "SET SESSION sql_mode=''",
    "SET @a=1",
    "CALL p()",
    "LOAD DATA INFILE '/etc/passwd' INTO TABLE t",
    "LOAD_FILE('/etc/passwd')",
    "FLUSH TABLES",
    "RESET MASTER",
    "STOP REPLICA",
    "CHANGE REPLICATION SOURCE TO SOURCE_HOST='x'",
    "PURGE BINARY LOGS BEFORE NOW()",
    "OPTIMIZE TABLE t",
    "ANALYZE TABLE t",
    "DO SLEEP(1)",
    "HANDLER t OPEN",
    "USE mysql",
    "START TRANSACTION",
    "COMMIT",
    "EXPLAIN ANALYZE SELECT 1",
    "SELECT 1; DROP TABLE t",
    "SELECT 1;",
    "SELECT 1; SELECT 2",
    "SELECT 1 INTO @v",
    "SELECT a, b FROM t INTO @x, @y",
    "SELECT * FROM t INTO OUTFILE '/tmp/x'",
    "SELECT * FROM t INTO DUMPFILE '/tmp/x'",
    "SELECT * FROM t FOR UPDATE",
    "SELECT * FROM t FOR SHARE",
    "SELECT * FROM t LOCK IN SHARE MODE",
    "SELECT GET_LOCK('a', 1)",
    "SELECT SLEEP(5)",
    "SELECT BENCHMARK(1000000, MD5('x'))",
    "SELECT LOAD_FILE('/etc/passwd')",
    "SELECT RELEASE_LOCK('a')",
    "SELECT RELEASE_ALL_LOCKS()",
    "SELECT MASTER_POS_WAIT('f', 1)",
    "SELECT SOURCE_POS_WAIT('f', 1)",
    "SELECT WAIT_FOR_EXECUTED_GTID_SET('a:1')",
    "SELECT MASTER_GTID_WAIT('0-1-1', 100)",
    "SELECT WAIT_UNTIL_SQL_THREAD_AFTER_GTIDS('a:1')",
    "SHOW STATUS; KILL 1",
    "WITH c AS (SELECT 1) SELECT * FROM c INTO OUTFILE '/tmp/x'",
]

# Pure whitespace / comment prefixes that the server ignores.
PREFIXES = [
    "",
    " ",
    "\t",
    "\n",
    "  \n ",
    "/* c */",
    "/* c */ ",
    "-- c\n",
    "# c\n",
    "/**/",
    "/* a *//* b */",
]


def _case(rng: random.Random, s: str) -> str:
    mode = rng.randrange(3)
    if mode == 0:
        return s.upper()
    if mode == 1:
        return s.lower()
    return "".join(ch.upper() if rng.random() < 0.5 else ch.lower() for ch in s)


def _write_variants(rng: random.Random, stmt: str) -> list[str]:
    pre = rng.choice(PREFIXES)
    s = _case(rng, stmt)
    ws = rng.choice([" ", "  ", "\t", "\n"])
    s_ws = s.replace(" ", ws)
    return [
        s,
        pre + s,
        pre + s_ws,
        s + " ;",
        s + " -- trailing\n",
        s + " /* c */",
        f"/*!50000 {s} */",
        f"/*!{rng.randrange(40000, 90000)} {s} */",
        f"/*!50000 */ {s}",
        f"{pre}{s}",
        f"SELECT 1; {s}",
        f"SELECT 1 /*!50000 ; {s} */",
        f"SELECT 1 /* x */ ; /* y */ {s}",
        f"SELECT 1 -- x\n; {s}",
        f"SELECT 1 # x\n; {s}",
        f"{s}; SELECT 1",
    ]


def _must_reject(sql: str) -> None:
    with pytest.raises(ReadOnlyViolation):
        check_read_only(sql)

    # The Session allow-list must stop it before a cursor is ever opened.
    class Boom:
        def cursor(self, *a: object) -> None:
            raise AssertionError("cursor reached")

    sess = Session(Boom(), MYSQL84)  # type: ignore[arg-type]
    for call in (sess.all, sess.one, sess.scalar):
        with pytest.raises(ReadOnlyViolation):
            call(sql)


@pytest.mark.parametrize("seed", SEEDS)
def test_write_variants_rejected(seed: int) -> None:
    rng = random.Random(seed)
    for stmt in WRITES:
        for variant in _write_variants(rng, stmt):
            _must_reject(variant)


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT /*M!100000 SLEEP(5) */ 1",
        "SELECT 1 /*M!100000 ; DROP TABLE t */",
        "/*M!100000 SELECT SLEEP(5) */",
    ],
)
def test_mariadb_executable_comments_rejected(sql: str) -> None:
    # MariaDB only treats an upper-case ``M!`` as executable, so no case mutation here.
    _must_reject(sql)


@pytest.mark.parametrize("seed", SEEDS)
def test_select_suffix_mutations_rejected(seed: int) -> None:
    """Take statements the collectors really issue and append a dangerous clause."""
    rng = random.Random(1000 + seed)
    literals = [
        sql
        for _, sql in _sql_literals()
        if sql.lstrip().upper().startswith(("SELECT", "WITH")) and sql.count("`") % 2 == 0
    ]
    assert literals
    suffixes = [
        " INTO @v",
        " INTO OUTFILE '/tmp/x'",
        " INTO DUMPFILE '/tmp/x'",
        " FOR UPDATE",
        " LOCK IN SHARE MODE",
        "; DROP TABLE t",
        " ; KILL 1",
        " /*!50000 ; KILL 1 */",
    ]
    for sql in rng.sample(literals, min(25, len(literals))):
        sql = sql.rstrip().rstrip(";")
        for suf in suffixes:
            _must_reject(_case(rng, suf).join([sql, ""]))


@pytest.mark.parametrize("seed", SEEDS)
def test_collector_statements_accepted_under_benign_mutation(seed: int) -> None:
    rng = random.Random(2000 + seed)
    literals = _sql_literals()
    assert len(literals) > 50
    for name, sql in literals:
        base = sql
        for variant in (
            base,
            rng.choice(PREFIXES) + base,
            rng.choice(PREFIXES) + base + rng.choice(["", " ", "\n", " -- end\n", " /* end */"]),
        ):
            try:
                check_read_only(variant)
            except ReadOnlyViolation as exc:
                pytest.fail(f"{name}: {exc}: {variant[:80]!r}")


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 'sleep(5)', \"benchmark(1,1)\"",
        "SELECT `load_file(x)` FROM t",
        "SELECT 1 /* SLEEP(5) */",
        "SELECT 1 -- BENCHMARK(1,1)\n",
        "SELECT 1 # RELEASE_LOCK('a')\n",
    ],
)
def test_denied_function_names_in_literals_allowed(sql: str) -> None:
    check_read_only(sql)


def test_keyword_case_mutation_of_accepted_statements() -> None:
    rng = random.Random(7)
    for base in (
        "SELECT 1",
        "SHOW GLOBAL STATUS",
        "SHOW ENGINE INNODB STATUS",
        "WITH t AS (SELECT 1) SELECT * FROM t",
        "EXPLAIN FORMAT=JSON SELECT 1",
    ):
        for _ in range(30):
            check_read_only(_case(rng, base))


def test_session_first_supported_and_try_set_reject_variants() -> None:
    rng = random.Random(11)
    sess = Session(None, MYSQL84)  # type: ignore[arg-type]
    for stmt in ("SET GLOBAL x=1", "SELECT 1", "SET SESSION x=1; DROP TABLE t", "SET @a=1"):
        for v in _write_variants(rng, stmt):
            with pytest.raises(ReadOnlyViolation):
                sess.try_set(v)
