"""TLS server posture rules: certificate expiry, legacy protocols, TLS not configured."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from mcp_mysql_ops import advisor, findings_config, tools
from mcp_mysql_ops.collectors import tls
from mcp_mysql_ops.compat import ServerInfo
from mcp_mysql_ops.rules import config as config_rules
from tests.fakes import MARIADB118, MYSQL57, MYSQL84, FakeSession

MARIADB106 = ServerInfo("mariadb", (10, 6, 18), "10.6.18-MariaDB")


def _date(days: float) -> str:
    when = datetime.now(timezone.utc) + timedelta(days=days)
    return f"{when:%b} {when.day:2d} {when:%H:%M:%S %Y} GMT"  # OpenSSL style, padded day


def _run(variables, status, info=MYSQL84, platform=None):
    findings, checked = advisor.run_config_rules(variables, status, info, None, None, platform)
    return {f["id"]: f for f in findings if f["id"].startswith("tls_")}, checked


GOOD = {"tls_version": "TLSv1.2,TLSv1.3", "have_ssl": "YES", "ssl_cipher": "", "bind_address": "*"}


def test_parse_openssl_date_with_padded_day():
    got = tls.parse_cert_date("Jan  5 03:04:05 2030 GMT")
    assert got == datetime(2030, 1, 5, 3, 4, 5, tzinfo=timezone.utc)
    assert tls.parse_cert_date("") is None
    assert tls.parse_cert_date("garbage") is None


def test_expired_is_critical_and_not_also_expiring():
    found, checked = _run(GOOD, {"Ssl_server_not_after": _date(-3)})
    assert found["tls_cert_expired"]["severity"] == "critical"
    assert "tls_cert_expiring" not in found
    assert {"tls_cert_expired", "tls_cert_expiring"} <= set(checked)


def test_expiring_within_30_days_is_warning():
    found, _ = _run(GOOD, {"Ssl_server_not_after": _date(10)})
    assert found["tls_cert_expiring"]["severity"] == "warning"
    assert "tls_cert_expired" not in found


def test_far_expiry_is_quiet():
    found, _ = _run(GOOD, {"Ssl_server_not_after": _date(365)})
    assert found == {}


def test_threshold_is_overridable(monkeypatch):
    status = {"Ssl_server_not_after": _date(60)}
    assert _run(GOOD, status)[0] == {}
    monkeypatch.setattr(config_rules, "TLS_CERT_EXPIRY_WARN_DAYS", 90)
    assert "tls_cert_expiring" in _run(GOOD, status)[0]


def test_threshold_key_is_allowed_in_findings_file():
    assert "tls_cert_expiry_warn_days" in findings_config.THRESHOLDS
    cfg = findings_config.parse({"thresholds": {"tls_cert_expiry_warn_days": 45}})
    assert cfg.thresholds["tls_cert_expiry_warn_days"] == 45


@pytest.mark.parametrize("status", [{}, {"Ssl_server_not_after": ""}])
def test_absent_or_empty_date_is_fail_soft(status):
    found, checked = _run({"tls_version": "TLSv1.3"}, status)  # RDS, or TLS off
    assert found == {}
    assert "tls_cert_expired" not in checked  # skipped, not evaluated


def test_legacy_protocols_mysql57_and_mariadb106():
    found, _ = _run({**GOOD, "tls_version": "TLSv1,TLSv1.1,TLSv1.2"}, {}, MYSQL57)
    assert found["tls_legacy_protocols"]["severity"] == "warning"
    assert "TLSv1, TLSv1.1" in found["tls_legacy_protocols"]["detail"]
    found, _ = _run({**GOOD, "tls_version": "TLSv1.1,TLSv1.2,TLSv1.3"}, {}, MARIADB106)
    assert "TLSv1.1" in found["tls_legacy_protocols"]["detail"]


def test_modern_protocols_and_missing_variable():
    assert _run(GOOD, {})[0] == {}
    found, checked = _run({"have_ssl": "YES"}, {})
    assert found == {} and "tls_legacy_protocols" not in checked


def test_not_configured_when_have_ssl_disabled():
    v = {"tls_version": "", "have_ssl": "DISABLED", "ssl_cipher": "", "bind_address": "0.0.0.0"}
    found, _ = _run(v, {"Ssl_server_not_after": ""}, MARIADB118)
    assert found["tls_not_configured"]["severity"] == "info"


def test_not_configured_84_needs_empty_cert_counter():
    v = {"ssl_cipher": "", "bind_address": "*"}  # 8.4 has no have_ssl
    assert "tls_not_configured" in _run(v, {"Ssl_server_not_after": ""})[0]
    assert _run(v, {})[0] == {}  # counter unknown (managed service): no guess
    assert _run(v, {"Ssl_server_not_after": _date(400)})[0] == {}  # auto-generated certs work


def test_not_configured_skipped_on_loopback():
    v = {"have_ssl": "DISABLED", "ssl_cipher": "", "bind_address": "127.0.0.1"}
    assert _run(v, {})[0] == {}


def test_hints_are_text_only():
    status = {"Ssl_server_not_after": _date(-1)}
    v = {"tls_version": "TLSv1", "have_ssl": "DISABLED", "ssl_cipher": "", "bind_address": "*"}
    for info in (MYSQL57, MYSQL84, MARIADB106):
        found, _ = _run(v, status, info)
        assert set(found) == {"tls_cert_expired", "tls_legacy_protocols", "tls_not_configured"}
        for f in found.values():
            assert "PERSIST" not in f["recommendation"].upper()
            assert "SET " not in f["recommendation"]


def _session(info, variables, status):
    def show(table):
        def answer(sql, args):
            wanted = {str(a).lower() for a in (args or ())}
            return [
                {"Variable_name": k, "Value": v}
                for k, v in table.items()
                if not wanted or k.lower() in wanted
            ]

        return answer

    return FakeSession(
        info,
        [
            (r"^\s*SHOW\s+GLOBAL\s+VARIABLES", show(variables)),
            (r"^\s*SHOW\s+GLOBAL\s+STATUS", show(status)),
            (r"^\s*SELECT\s+VERSION\(\)", [{"v": "x"}]),
            (r"^\s*SHOW\s+(ALL\s+)?(SLAVES?|REPLICAS?)\s+STATUS", []),
            (r".", []),
        ],
    )


@pytest.mark.parametrize("info", [MYSQL57, MYSQL84, MARIADB106], ids=["5.7", "8.4", "mariadb-10.6"])
def test_config_review_and_health_check_report_tls(info):
    variables = {
        "tls_version": "TLSv1,TLSv1.1,TLSv1.2" if info is MYSQL57 else "TLSv1.2,TLSv1.3",
        "have_ssl": "YES",
        "ssl_cipher": "",
        "bind_address": "*",
    }
    status = {"Uptime": "864000", "Ssl_server_not_after": _date(5)}
    s = _session(info, variables, status)
    ids = {f["id"] for f in tools.config_review(s)["findings"]}
    assert "tls_cert_expiring" in ids
    assert ("tls_legacy_protocols" in ids) is (info is MYSQL57)
    health = {f["id"] for f in tools.health_check(_session(info, variables, status))["findings"]}
    assert "tls_cert_expiring" in health
    # no extra SQL: the certificate date comes from status counters already fetched
    assert not [q for q, _ in s.queries if "Ssl_server_not" in q and "LIKE" in q.upper()]
