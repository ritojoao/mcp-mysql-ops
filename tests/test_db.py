"""Connection settings: TLS modes, password file, config errors (no server needed)."""

from __future__ import annotations

import pymysql
import pytest

from mcp_mysql_ops import db, server
from mcp_mysql_ops.db import ConfigError, Settings


def captured_kwargs(monkeypatch, env):
    got: dict = {}
    monkeypatch.setattr(pymysql, "connect", lambda **kw: got.update(kw) or object())
    db.connect(Settings.from_env(env))
    return got


def test_defaults_no_tls(monkeypatch):
    kw = captured_kwargs(monkeypatch, {})
    assert "ssl" not in kw and kw["port"] == 3306 and kw["password"] == ""


def test_ca_only_verifies_identity_by_default(monkeypatch):
    kw = captured_kwargs(monkeypatch, {"MYSQL_SSL_CA": "/ca.pem"})
    assert kw["ssl"] == {"ca": "/ca.pem", "check_hostname": True}


def test_ca_verify_identity_false(monkeypatch):
    env = {"MYSQL_SSL_CA": "/ca.pem", "MYSQL_SSL_VERIFY_IDENTITY": "false"}
    assert captured_kwargs(monkeypatch, env)["ssl"]["check_hostname"] is False


def test_client_cert_and_key(monkeypatch):
    env = {"MYSQL_SSL_CA": "/ca.pem", "MYSQL_SSL_CERT": "/c.pem", "MYSQL_SSL_KEY": "/k.pem"}
    assert captured_kwargs(monkeypatch, env)["ssl"] == {
        "ca": "/ca.pem",
        "cert": "/c.pem",
        "key": "/k.pem",
        "check_hostname": True,
    }


def test_cert_without_key_is_error():
    with pytest.raises(ConfigError, match="MYSQL_SSL_CERT and MYSQL_SSL_KEY"):
        Settings.from_env({"MYSQL_SSL_CERT": "/c.pem"})


def test_verify_identity_mode_with_ca(monkeypatch):
    env = {"MYSQL_SSL_MODE": "VERIFY_IDENTITY", "MYSQL_SSL_CA": "/ca.pem"}
    ssl = captured_kwargs(monkeypatch, env)["ssl"]
    assert ssl["check_hostname"] is True and ssl["ca"] == "/ca.pem"


def test_verify_ca_mode_skips_hostname(monkeypatch):
    env = {"MYSQL_SSL_MODE": "verify_ca", "MYSQL_SSL_CA": "/ca.pem"}
    ssl = captured_kwargs(monkeypatch, env)["ssl"]
    assert ssl["check_hostname"] is False and "verify_mode" not in ssl


@pytest.mark.parametrize("mode", ["VERIFY_CA", "VERIFY_IDENTITY"])
def test_verify_modes_need_ca(mode):
    with pytest.raises(ConfigError, match="MYSQL_SSL_CA"):
        Settings.from_env({"MYSQL_SSL_MODE": mode})


def test_required_without_ca_still_encrypts(monkeypatch):
    kw = captured_kwargs(monkeypatch, {"MYSQL_SSL_MODE": "REQUIRED"})
    assert kw["ssl"]  # non-empty dict: PyMySQL treats an empty one as "no TLS options"
    assert kw["ssl"]["check_hostname"] is False and kw["ssl_verify_cert"] is False


def test_required_with_ca_does_not_verify(monkeypatch):
    kw = captured_kwargs(monkeypatch, {"MYSQL_SSL_MODE": "REQUIRED", "MYSQL_SSL_CA": "/ca.pem"})
    assert kw["ssl"]["ca"] == "/ca.pem" and kw["ssl"]["verify_mode"] is False


def test_disabled_overrides_ca(monkeypatch):
    kw = captured_kwargs(monkeypatch, {"MYSQL_SSL_MODE": "DISABLED", "MYSQL_SSL_CA": "/ca.pem"})
    assert "ssl" not in kw


def test_preferred_without_material_is_plain(monkeypatch):
    assert "ssl" not in captured_kwargs(monkeypatch, {"MYSQL_SSL_MODE": "PREFERRED"})


def test_unknown_mode():
    with pytest.raises(ConfigError, match="MYSQL_SSL_MODE"):
        Settings.from_env({"MYSQL_SSL_MODE": "SOMETIMES"})


def test_password_file_strips_one_newline(tmp_path):
    f = tmp_path / "pw"
    f.write_bytes(b"s3cret\n\n")
    assert Settings.from_env({"MYSQL_PASSWORD_FILE": str(f)}).password == "s3cret\n"
    f.write_bytes(b"s3cret\r\n")
    assert Settings.from_env({"MYSQL_PASSWORD_FILE": str(f)}).password == "s3cret"
    f.write_bytes(b"s3cret")
    assert Settings.from_env({"MYSQL_PASSWORD_FILE": str(f)}).password == "s3cret"


def test_password_file_reaches_connect(monkeypatch, tmp_path):
    f = tmp_path / "pw"
    f.write_text("fromfile\n")
    assert captured_kwargs(monkeypatch, {"MYSQL_PASSWORD_FILE": str(f)})["password"] == "fromfile"


def test_password_and_file_conflict(tmp_path):
    f = tmp_path / "pw"
    f.write_text("x")
    with pytest.raises(ConfigError, match="only one of"):
        Settings.from_env({"MYSQL_PASSWORD": "a", "MYSQL_PASSWORD_FILE": str(f)})


def test_missing_password_file_message_has_no_secret(tmp_path):
    with pytest.raises(ConfigError, match="MYSQL_PASSWORD_FILE could not be read"):
        Settings.from_env({"MYSQL_PASSWORD_FILE": str(tmp_path / "nope")})


@pytest.mark.parametrize("var", ["MYSQL_PORT", "MYSQL_CONNECT_TIMEOUT", "MYSQL_QUERY_TIMEOUT"])
def test_bad_int_names_variable(var):
    with pytest.raises(ValueError, match=var):
        Settings.from_env({var: "abc"})


def test_password_not_in_repr():
    assert "hunter2" not in repr(Settings(password="hunter2"))


def test_main_prints_one_line_and_exits_2(monkeypatch, capsys):
    monkeypatch.setattr(server, "_settings", None)
    monkeypatch.setenv("MYSQL_PORT", "abc")
    with pytest.raises(SystemExit) as exc:
        server.main(["--transport", "stdio"])
    assert exc.value.code == 2
    err = capsys.readouterr().err.strip()
    assert "MYSQL_PORT" in err and "\n" not in err and "Traceback" not in err
