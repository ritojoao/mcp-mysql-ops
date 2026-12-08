"""MySQL 9.x: three things that broke on mysql:9 (9.7.4) and that a 8.4 fake cannot show.

- ``library`` is a reserved word in 9.x, so ``... AS library`` is a syntax error.
- ``EXPLAIN FORMAT=JSON`` defaults to ``explain_json_format_version = 2`` in 9.x, a different tree
  that the plan readers do not understand; they read version 1.
- ``upgrade_check`` has no later target than 9.0, which is not a caller error on a 9.x server.
"""

from __future__ import annotations

import re

from mcp_mysql_ops import tools
from mcp_mysql_ops.collectors.plugins import plugin_review
from mcp_mysql_ops.compat import ServerInfo

from .fakes import FakeSession
from .test_round5 import advice_session
from .test_upgrade import make

MYSQL97 = ServerInfo("mysql", (9, 7, 4), "9.7.4")

_UNQUOTED_RESERVED_ALIAS = re.compile(r"\bAS\s+library\b", re.I)


def test_plugin_inventory_does_not_alias_a_column_to_the_reserved_word_library():
    s = FakeSession(MYSQL97, [("information_schema.PLUGINS", []), ("FROM mysql.user", [])])
    plugin_review(s)
    sent = [q for q, _ in s.queries if "information_schema.PLUGINS" in q]
    assert sent, "plugin_review must read information_schema.PLUGINS"
    assert not any(_UNQUOTED_RESERVED_ALIAS.search(q) for q in sent), sent


def test_the_explain_the_tools_run_asks_for_json_format_version_1():
    s = advice_session()
    tools.index_advice(s)
    assert s.sql_seen(r"^\s*EXPLAIN FORMAT=JSON"), "the advice session must run an EXPLAIN"
    assert any(
        re.fullmatch(r"SET SESSION explain_json_format_version\s*=\s*1", q.strip(), re.I)
        for q in s.set_statements
    ), s.set_statements


def test_upgrade_check_on_the_newest_known_series_reports_instead_of_raising():
    res = tools.upgrade_check(make(MYSQL97))
    assert res["unsupported_target"] is True
    assert "9.0" in res["reason"]
    assert res["path"] == [] and res["findings"] == []
    assert res["server"]["version"] == "9.7.4"


def test_mysql_9_7_is_an_lts_series_and_the_other_9x_series_are_innovation():
    # The MySQL 9.7 manual ("MySQL Releases: Innovation and LTS") names 9.7 as the LTS after 8.4.
    from mcp_mysql_ops.compat import support_status

    def status(version: tuple[int, int, int]) -> str:
        raw = ".".join(str(v) for v in version)
        return support_status(ServerInfo("mysql", version, raw))["status"]

    assert status((9, 7, 4)) == "lts"
    assert status((9, 7, 0)) == "lts"
    assert status((9, 6, 0)) == "innovation"
    assert status((9, 0, 1)) == "innovation"
    assert status((9, 8, 0)) == "innovation"  # until the next LTS is named
    assert status((8, 4, 0)) == "lts"
