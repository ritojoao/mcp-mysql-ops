"""ddl_advice: replica lag of index builds, and a clause the server accepts."""

from __future__ import annotations

import pytest

from mcp_mysql_ops.rules import ddl
from tests.test_ddl_advice import MARIA118, MY57, MY84, MY8021, advise


@pytest.mark.parametrize("op", ["add_index", "add_fk"])
@pytest.mark.parametrize("size, level", [(5 * ddl.GB, "high"), (10 * ddl.MB, "low")])
def test_index_build_lag_follows_table_size(op, size, level):
    r = advise(MY84, op, size=size)
    assert r["risks"]["replica_lag"]["level"] == level
    assert "Metadata-only" not in r["risks"]["replica_lag"]["note"]
    assert r["risks"]["rebuild"]["level"] == "none"
    assert any("Watch replication_lag" in line for line in r["advice"]) == (level == "high")


@pytest.mark.parametrize("op", ["drop_index", "rename_column", "add_column"])
def test_metadata_only_changes_keep_low_lag(op):
    assert advise(MY84, op, size=5 * ddl.GB)["risks"]["replica_lag"]["level"] == "low"


@pytest.mark.parametrize("info", [MY8021, MY84])
def test_mysql_instant_omits_lock(info):
    r = advise(info, "add_column")
    assert (r["algorithm"], r["lock"]) == ("INSTANT", "DEFAULT")
    text = " ".join(r["advice"])
    assert "Check with ALGORITHM=INSTANT (omit LOCK) on a replica" in text
    assert "LOCK=NONE" not in text


def test_mariadb_instant_keeps_lock_none():
    r = advise(MARIA118, "add_column")
    assert (r["algorithm"], r["lock"]) == ("INSTANT", "NONE")
    assert "Check with ALGORITHM=INSTANT, LOCK=NONE" in " ".join(r["advice"])


@pytest.mark.parametrize(
    "info, op, clause",
    [
        (MY57, "add_column", "ALGORITHM=INPLACE, LOCK=NONE"),
        (MY84, "add_index", "ALGORITHM=INPLACE, LOCK=NONE"),
        (MY84, "change_column_type", "ALGORITHM=COPY, LOCK=SHARED"),
    ],
)
def test_check_first_line_names_the_chosen_clause(info, op, clause):
    text = " ".join(advise(info, op)["advice"])
    assert f"Check with {clause} on a replica" in text
    assert "INSTANT" not in text
