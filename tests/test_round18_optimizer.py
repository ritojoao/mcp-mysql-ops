"""Round 18: optimizer_switch parsing and the optimizer / thread-handling rule pack."""

from __future__ import annotations

import pytest

from mcp_mysql_ops import advisor
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import catalog
from mcp_mysql_ops.rules.config import parse_optimizer_switch

MYSQL80 = ServerInfo("mysql", (8, 0, 36), "8.0.36")
MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MYSQL84 = ServerInfo("mysql", (8, 4, 0), "8.4.0")
MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")

MY_SWITCH = (
    "index_merge=on,index_merge_union=on,mrr=on,mrr_cost_based=on,hash_join=on,"
    "derived_merge=on,use_invisible_indexes=off"
)


def ids(variables, info=MYSQL84):
    return {f["id"]: f for f in advisor.review_config(variables, {}, info, 10**8)}


def test_parse_optimizer_switch():
    flags = parse_optimizer_switch("index_merge=on, mrr=OFF,default,x=default,hash_join=on")
    assert flags == {"index_merge": True, "mrr": False, "hash_join": True}
    assert parse_optimizer_switch(None) == {}
    assert parse_optimizer_switch("") == {}


def test_defaults_are_quiet():
    assert not {
        "optimizer_flag_disabled",
        "use_invisible_indexes_global",
        "derived_merge_off",
    } & set(ids({"optimizer_switch": MY_SWITCH}))


@pytest.mark.parametrize("flag", ["index_merge", "mrr", "hash_join"])
def test_mysql_default_on_flag_disabled(flag):
    value = MY_SWITCH.replace(f"{flag}=on", f"{flag}=off")
    found = ids({"optimizer_switch": value}, MYSQL84)
    assert f"{flag}=off" in found["optimizer_flag_disabled"]["detail"]


def test_hash_join_off_ignored_before_8_0_18():
    assert "optimizer_flag_disabled" not in ids({"optimizer_switch": "hash_join=off"}, MYSQL57)


def test_use_invisible_indexes_and_derived_merge():
    value = MY_SWITCH.replace("use_invisible_indexes=off", "use_invisible_indexes=on")
    assert "use_invisible_indexes_global" in ids({"optimizer_switch": value})
    value = MY_SWITCH.replace("derived_merge=on", "derived_merge=off")
    assert "derived_merge_off" in ids({"optimizer_switch": value}, MYSQL57)
    assert "derived_merge_off" in ids({"optimizer_switch": value}, MYSQL80)


def test_mariadb_flags():
    value = "index_merge=on,index_condition_pushdown=off,mrr=on,engine_condition_pushdown=on"
    found = ids({"optimizer_switch": value}, MARIADB106)
    assert "index_condition_pushdown=off" in found["optimizer_flag_disabled"]["detail"]
    detail = found["mariadb_optimizer_non_default"]["detail"]
    assert "mrr=on" in detail and "engine_condition_pushdown=on" in detail
    assert "mariadb_optimizer_non_default" not in ids({"optimizer_switch": value}, MYSQL84)


def test_mariadb_defaults_are_quiet():
    value = "index_merge=on,index_condition_pushdown=on,mrr=off,derived_merge=on"
    found = ids({"optimizer_switch": value}, MARIADB106)
    assert "mariadb_optimizer_non_default" not in found


def test_mariadb_pool_size_tiny():
    pool = {"thread_handling": "pool-of-threads", "thread_pool_size": "1"}
    assert "thread_pool_size_tiny" in ids(pool, MARIADB106)
    assert "thread_pool_size_tiny" not in ids({**pool, "thread_pool_size": "8"}, MARIADB106)
    one_per_conn = {"thread_handling": "one-thread-per-connection", "thread_pool_size": "1"}
    assert "thread_pool_size_tiny" not in ids(one_per_conn, MARIADB106)


def test_percona_pool_size_suspect():
    base = {"thread_handling": "pool-of-threads"}
    assert "thread_pool_size_suspect" in ids({**base, "thread_pool_size": "1"}, MYSQL80)
    assert "thread_pool_size_suspect" in ids({**base, "thread_pool_size": "128"}, MYSQL80)
    assert "thread_pool_size_suspect" not in ids({**base, "thread_pool_size": "16"}, MYSQL80)
    off = {"thread_handling": "one-thread-per-connection", "thread_pool_size": "1"}
    assert "thread_pool_size_suspect" not in ids(off, MYSQL80)


def test_max_connections_over_pool_threads():
    v = {
        "thread_handling": "pool-of-threads",
        "max_connections": "5000",
        "thread_pool_max_threads": "500",
    }
    assert "max_connections_over_pool_threads" in ids(v, MARIADB106)
    assert "max_connections_over_pool_threads" not in ids(
        {**v, "thread_pool_max_threads": "65536"}, MARIADB106
    )


def test_rules_have_catalog_entries_with_verification():
    for code in (
        "optimizer_flag_disabled",
        "mariadb_optimizer_non_default",
        "use_invisible_indexes_global",
        "derived_merge_off",
        "thread_pool_size_tiny",
        "thread_pool_size_suspect",
        "max_connections_over_pool_threads",
    ):
        entry = catalog.CATALOG[code]
        assert "SELECT" in entry["verify"]
