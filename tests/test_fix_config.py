"""Regression tests for the config rule fixes."""

from __future__ import annotations

import math

import pytest

from mcp_mysql_ops import advisor, findings_config
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.db import ConfigError
from mcp_mysql_ops.rules import config, config_memory, status

MYSQL57 = ServerInfo("mysql", (5, 7, 44), "5.7.44")
MARIADB = ServerInfo("mariadb", (11, 4, 14), "11.4.14-MariaDB")


def mysql(*version):
    return ServerInfo("mysql", version, ".".join(map(str, version)))


@pytest.fixture(autouse=True)
def _restore_thresholds():
    findings_config.set_config(None)
    yield
    findings_config.set_config(None)


def review(variables, info, plugins=None, encryption=None):
    findings, _checked = advisor.run_config_rules(
        variables, {}, info, None, None, None, None, plugins, encryption
    )
    return {f["id"]: f for f in findings}


def inventory(*names, components=()):
    return {
        "available": True,
        "plugins": [{"name": n, "status": "ACTIVE", "library": None} for n in names],
        "components": [{"urn": u} for u in components],
    }


# thread_cache_min_connections


def test_thread_cache_override_reaches_both_rules_and_restores():
    modules = (status, config, config_memory)
    cfg = findings_config.parse({"thresholds": {"thread_cache_min_connections": 100}})
    findings_config.set_config(cfg)
    assert [m.THREAD_CACHE_MIN_CONNECTIONS for m in modules] == [100, 100, 100]
    counters = {"Connections": "500", "Threads_created": "100", "Uptime": "7200"}
    found = advisor.review_config({}, counters, mysql(8, 4, 0), 10**8, None, None, None)
    assert "thread_cache_small" in {f["id"] for f in found}
    findings_config.set_config(None)
    assert [m.THREAD_CACHE_MIN_CONNECTIONS for m in modules] == [1000, 1000, 1000]


# threshold validation


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
@pytest.mark.parametrize("key", ["conn_headroom_warn_pct", "tls_cert_expiry_warn_days"])
def test_non_finite_threshold_is_rejected(key, value):
    with pytest.raises(ConfigError, match=f"'{key}' must be a finite number"):
        findings_config.parse({"thresholds": {key: value}})


@pytest.mark.parametrize(
    ("thresholds", "warn", "critical"),
    [
        ({"conn_headroom_warn_pct": 98}, "conn_headroom_warn_pct", "conn_headroom_crit_pct"),
        ({"relay_space_critical_pct": 50}, "relay_space_warn_pct", "relay_space_critical_pct"),
        (
            {"xa_prepared_warn_seconds": 60, "xa_prepared_critical_seconds": 30},
            "xa_prepared_warn_seconds",
            "xa_prepared_critical_seconds",
        ),
    ],
)
def test_inverted_warning_critical_pair_is_rejected(thresholds, warn, critical):
    with pytest.raises(ConfigError, match=f"'{warn}'.*must not be greater than '{critical}'"):
        findings_config.parse({"thresholds": thresholds})


def test_ordered_or_equal_pairs_are_accepted_over_an_active_override():
    first = findings_config.parse(
        {"thresholds": {"conn_headroom_warn_pct": 99, "conn_headroom_crit_pct": 99}}
    )
    findings_config.set_config(first)
    # the next file is compared with the defaults, not with the active override
    with pytest.raises(ConfigError, match="conn_headroom"):
        findings_config.parse({"thresholds": {"conn_headroom_warn_pct": 98}})


# require_secure_transport


def test_mariadb_secure_transport_off_is_reported():
    assert "insecure_transport_allowed" in review({"require_secure_transport": "OFF"}, MARIADB)
    assert "insecure_transport_allowed" not in review({"require_secure_transport": "ON"}, MARIADB)


# optimizer_switch


@pytest.mark.parametrize(
    ("version", "flag", "reported"),
    [
        ((8, 0, 18), "hash_join", True),
        ((8, 0, 19), "hash_join", False),
        ((8, 4, 3), "hash_join", False),
        ((8, 0, 19), "block_nested_loop", False),
        ((8, 0, 20), "block_nested_loop", True),
        ((9, 1, 0), "block_nested_loop", True),
    ],
)
def test_hash_join_flag_by_version(version, flag, reported):
    found = review({"optimizer_switch": f"{flag}=off"}, mysql(*version))
    assert ("optimizer_flag_disabled" in found) is reported


def test_block_nested_loop_off_is_quiet_on_57():
    found = review({"optimizer_switch": "block_nested_loop=off"}, MYSQL57)
    assert "optimizer_flag_disabled" not in found


# plugin_deprecated


def test_query_cache_plugin_advice_has_no_account_migration():
    fix = review({}, MARIADB, inventory("QUERY_CACHE_INFO"))["plugin_deprecated"]
    assert "QUERY_CACHE_INFO" in fix["recommendation"]
    assert "accounts" not in fix["recommendation"]


def test_old_password_plugin_advice_has_no_query_cache_text():
    fix = review({}, MARIADB, inventory("mysql_old_password"))["plugin_deprecated"]
    assert "Move accounts" in fix["recommendation"]
    assert "QUERY_CACHE_INFO" not in fix["recommendation"]


# keyring detection

ENCRYPTED = {"available": True, "count": 3}


@pytest.mark.parametrize("version", [(8, 0, 40), (8, 4, 3), (9, 1, 0)])
def test_keyring_proxy_plugin_is_not_a_keyring(version):
    plugins = inventory("daemon_keyring_proxy_plugin", "keyring_udf")
    found = review({"default_table_encryption": "OFF"}, mysql(*version), plugins, ENCRYPTED)
    assert "encryption_keyring_missing" in found
    assert "encryption_default_off_with_keyring" not in found


@pytest.mark.parametrize(
    "plugins",
    [
        inventory("daemon_keyring_proxy_plugin", "keyring_file"),
        inventory("daemon_keyring_proxy_plugin", components=["file://component_keyring_file"]),
    ],
)
def test_real_keyring_next_to_the_proxy_still_counts(plugins):
    found = review({"default_table_encryption": "OFF"}, mysql(8, 4, 3), plugins, ENCRYPTED)
    assert "encryption_default_off_with_keyring" in found
    assert "encryption_keyring_missing" not in found
