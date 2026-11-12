"""MYSQL_FINDINGS_FILE: suppression, threshold overrides, validation, unchanged defaults."""

from __future__ import annotations

import json

import pytest

from mcp_mysql_ops import advisor, findings_config, tools
from mcp_mysql_ops.db import ConfigError
from mcp_mysql_ops.findings_config import FindingsConfig
from mcp_mysql_ops.rules import schema as schema_rules
from mcp_mysql_ops.rules._core import apply_suppressions, make_finding

from .fakes import MYSQL84, FakeSession
from .test_tools_fake import PROCESS_DENIED, status_rows, var_rows


@pytest.fixture(autouse=True)
def _reset():
    yield
    findings_config.set_config(None)


def _f(code, severity="warning", title="t", detail="d"):
    return make_finding(code, severity, "area", title, detail, "fix")


def _result(*findings):
    from mcp_mysql_ops.rules._core import counts_by_severity

    return {
        "overall": "critical",
        "findings": list(findings),
        "counts_by_severity": counts_by_severity(findings),
    }


def test_no_rules_leaves_result_untouched():
    res = _result(_f("account_anonymous", "critical"))
    before = json.dumps(res, sort_keys=True)
    assert apply_suppressions(res, []) is res
    assert json.dumps(res, sort_keys=True) == before and "suppressed" not in res


def test_suppress_moves_finding_with_reason_and_recomputes_totals():
    res = _result(_f("account_anonymous", "critical"), _f("account_native_password", "info"))
    rules = [{"code": "account_anonymous", "target": None, "reason": "legacy"}]
    out = apply_suppressions(res, rules)
    assert [f["id"] for f in out["findings"]] == ["account_native_password"]
    assert out["suppressed"][0]["id"] == "account_anonymous"
    assert out["suppressed"][0]["suppressed_reason"] == "legacy"
    assert out["counts_by_severity"] == {"critical": 0, "warning": 0, "info": 1}
    assert out["overall"] == "ok"
    again = apply_suppressions(out, rules)  # idempotent
    assert len(again["suppressed"]) == 1


def test_target_limits_the_match_and_digest_suffix_is_ignored():
    a = _f("fk_type_mismatch", title="shop.orders fk", detail="x")
    b = _f("fk_type_mismatch", title="shop.items fk", detail="x")
    out = apply_suppressions(
        _result(a, b), [{"code": "fk_type_mismatch", "target": "shop.orders", "reason": "r"}]
    )
    assert out["findings"] == [b] and len(out["suppressed"]) == 1
    q = _f("account_anonymous:abc123")
    out = apply_suppressions(_result(q), [{"code": "account_anonymous", "reason": "r"}])
    assert out["findings"] == []


def test_non_finding_lists_are_ignored():
    res = {"findings": {"a": [1]}}
    assert apply_suppressions(res, [{"code": "account_anonymous", "reason": "r"}]) == res


def test_threshold_override_changes_auto_increment_and_resets():
    rows = [
        {
            "TABLE_SCHEMA": "a",
            "TABLE_NAME": "t",
            "COLUMN_NAME": "id",
            "COLUMN_TYPE": "int(11)",
            "AUTO_INCREMENT": 1_932_735_283,  # 90% of a signed int
        }
    ]
    assert len(schema_rules.auto_increment_risks(rows)) == 1
    findings_config.set_config(
        findings_config.parse({"thresholds": {"auto_increment_threshold_pct": 95}})
    )
    assert schema_rules.auto_increment_risks(rows) == []
    findings_config.set_config(None)
    assert len(schema_rules.auto_increment_risks(rows)) == 1


def test_threshold_override_changes_connection_headroom():
    status = {"Threads_connected": "85"}
    variables = {"max_connections": "100"}
    assert advisor.conn_saturation_findings(status, variables)
    findings_config.set_config(
        findings_config.parse({"thresholds": {"conn_headroom_warn_pct": 90}})
    )
    assert not advisor.conn_saturation_findings(status, variables)


def test_health_check_honors_suppress_and_default_is_unchanged():
    def session():
        return FakeSession(
            MYSQL84,
            [
                ("SHOW GLOBAL STATUS", status_rows(Uptime=100, Threads_connected=99)),
                ("SHOW GLOBAL VARIABLES", var_rows(max_connections=100)),
                (".", PROCESS_DENIED),
            ],
        )

    base = tools.health_check(session())
    assert "conn_headroom_low" in {f["id"] for f in base["findings"]}
    assert "suppressed" not in base

    findings_config.set_config(
        findings_config.parse(
            {"suppress": [{"code": "conn_headroom_low", "reason": "pool sized on purpose"}]}
        )
    )
    out = tools.health_check(session())
    assert "conn_headroom_low" not in {f["id"] for f in out["findings"]}
    assert [f["id"] for f in out["suppressed"]] == ["conn_headroom_low"]
    assert out["suppressed"][0]["suppressed_reason"] == "pool sized on purpose"
    assert sum(out["counts_by_severity"].values()) == sum(base["counts_by_severity"].values()) - 1


@pytest.mark.parametrize(
    ("raw", "text"),
    [
        ({"suppress": [{"code": "no_such_code", "reason": "r"}]}, "not a finding code"),
        ({"suppress": [{"code": "account_anonymous"}]}, "reason"),
        ({"suppress": [{"code": 5, "reason": "r"}]}, "code must be"),
        ({"suppress": "x"}, "must be a list"),
        ({"suppress": [{"code": "account_anonymous", "reason": "r", "x": 1}]}, "unknown key"),
        ({"thresholds": {"nope": 1}}, "unknown threshold"),
        ({"thresholds": {"auto_increment_threshold_pct": "90"}}, "must be a number"),
        ({"thresholds": {"auto_increment_threshold_pct": True}}, "must be a number"),
        ({"thresholds": {"auto_increment_threshold_pct": 150}}, "between 0 and 100"),
        ({"thresholds": {"conn_errors_crit_count": 1.5}}, "whole number"),
        ({"other": 1}, "unknown section"),
        ([], "must contain an object"),
    ],
)
def test_bad_config_is_a_clear_error(raw, text):
    with pytest.raises(ConfigError, match=text) as exc:
        findings_config.parse(raw)
    assert "MYSQL_FINDINGS_FILE" in str(exc.value)


def test_load_json_toml_and_errors(tmp_path):
    j = tmp_path / "f.json"
    j.write_text(json.dumps({"suppress": [{"code": "account_anonymous", "reason": "r"}]}))
    assert findings_config.load(str(j)).suppress[0]["code"] == "account_anonymous"
    t = tmp_path / "f.toml"
    t.write_text("[thresholds]\nconn_headroom_warn_pct = 90\n")
    try:
        import tomllib  # noqa: F401
    except ImportError:
        pytest.skip("tomllib needs Python 3.11")
    assert findings_config.load(str(t)).thresholds == {"conn_headroom_warn_pct": 90.0}
    bad = tmp_path / "bad.json"
    bad.write_text("{not json secret-value")
    with pytest.raises(ConfigError, match="not valid JSON") as exc:
        findings_config.load(str(bad))
    assert "secret-value" not in str(exc.value)
    with pytest.raises(ConfigError, match="could not be read"):
        findings_config.load(str(tmp_path / "missing.json"))


def test_get_reads_env_var_and_defaults_to_empty(tmp_path):
    assert findings_config.get({}) == FindingsConfig()
    findings_config.set_config(None)
    p = tmp_path / "f.json"
    p.write_text(json.dumps({"thresholds": {"rollback_warn_pct": 30}}))
    assert findings_config.get({"MYSQL_FINDINGS_FILE": str(p)}).thresholds == {
        "rollback_warn_pct": 30.0
    }
