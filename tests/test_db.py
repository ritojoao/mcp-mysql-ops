"""Connection settings: TLS modes, password file, config errors (no server needed)."""

from __future__ import annotations

import ssl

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


# --- connection retry ---------------------------------------------------------


class _Cur:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql):
        pass

    def fetchone(self):
        return ("8.4.0", "MySQL Community Server")


class _Conn:
    closed = False

    def cursor(self):
        return _Cur()

    def close(self):
        self.closed = True


def flaky(monkeypatch, errors):
    calls: list[int] = []

    def fake(**kw):
        calls.append(1)
        if len(calls) <= len(errors):
            raise errors[len(calls) - 1]
        return _Conn()

    monkeypatch.setattr(pymysql, "connect", fake)
    return calls


def test_retry_then_success_waits_half_then_one_second(monkeypatch):
    calls = flaky(
        monkeypatch,
        [pymysql.err.OperationalError(2003, "refused"), pymysql.err.OperationalError(2013, "lost")],
    )
    sleeps: list[float] = []
    with db.open_session(Settings(), sleep=sleeps.append) as s:
        assert s.info.flavor == "mysql"
    assert len(calls) == 3 and sleeps == [0.5, 1.0]


def test_retry_gives_up_with_attempt_count(monkeypatch):
    calls = flaky(monkeypatch, [pymysql.err.OperationalError(2003, "refused")] * 5)
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError) as exc:
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 3 and sleeps == [0.5, 1.0] and exc.value.mcp_attempts == 3


def test_oserror_is_retried(monkeypatch):
    calls = flaky(monkeypatch, [ConnectionResetError("reset")])
    with db.open_session(Settings(), sleep=lambda _w: None):
        pass
    assert len(calls) == 2


@pytest.mark.parametrize("code", [1045, 1040])
def test_auth_and_too_many_connections_never_retried(monkeypatch, code):
    calls = flaky(monkeypatch, [pymysql.err.OperationalError(code, "no")] * 5)
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 1 and sleeps == []


def test_no_retry_after_first_query(monkeypatch):
    calls = flaky(monkeypatch, [])
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=sleeps.append):
            raise pymysql.err.OperationalError(2013, "lost during query")
    assert len(calls) == 1 and sleeps == []


def test_retries_zero_disables(monkeypatch):
    calls = flaky(monkeypatch, [pymysql.err.OperationalError(2003, "refused")] * 5)
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(connect_retries=0), sleep=lambda _w: None):
            pass
    assert len(calls) == 1


def test_connect_retries_env():
    assert Settings.from_env({}).connect_retries == 2
    assert Settings.from_env({"MYSQL_CONNECT_RETRIES": "0"}).connect_retries == 0
    with pytest.raises(ValueError, match="MYSQL_CONNECT_RETRIES"):
        Settings.from_env({"MYSQL_CONNECT_RETRIES": "abc"})
    with pytest.raises(ValueError, match="MYSQL_CONNECT_RETRIES"):
        Settings.from_env({"MYSQL_CONNECT_RETRIES": "99"})


@pytest.mark.parametrize(
    ("name", "value"),
    [
        ("MYSQL_CONNECT_TIMEOUT", "0"),
        ("MYSQL_CONNECT_TIMEOUT", "-3"),
        ("MYSQL_PORT", "0"),
        ("MYSQL_PORT", "70000"),
    ],
)
def test_connect_timeout_and_port_are_range_checked_at_startup(name, value):
    with pytest.raises(ConfigError, match=name):
        Settings.from_env({name: value})
    assert Settings.from_env({"MYSQL_CONNECT_TIMEOUT": "1", "MYSQL_PORT": "65535"}).port == 65535


def _wrapped(code, cause):
    err = pymysql.err.OperationalError(code, "Can't connect")
    err.__cause__ = cause
    return err


@pytest.mark.parametrize(
    "error",
    [
        ssl.SSLCertVerificationError("certificate verify failed"),
        FileNotFoundError(2, "No such file or directory"),
        PermissionError(13, "Permission denied"),
        _wrapped(2003, ssl.SSLError("CERTIFICATE_VERIFY_FAILED")),
        _wrapped(2003, FileNotFoundError(2, "No such file or directory")),
        _wrapped(2003, PermissionError(13, "Permission denied")),
    ],
    ids=["ssl", "no-file", "perm", "wrapped-ssl", "wrapped-no-file", "wrapped-perm"],
)
def test_tls_config_errors_are_not_retried(monkeypatch, error):
    calls = flaky(monkeypatch, [error] * 5)
    sleeps: list[float] = []
    with pytest.raises(type(error)) as exc:
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 1 and sleeps == [] and exc.value.mcp_attempts == 1


def test_context_ssl_error_is_not_retried(monkeypatch):
    err = pymysql.err.OperationalError(2003, "Can't connect")
    err.__context__ = ssl.SSLError("bad")
    calls = flaky(monkeypatch, [err] * 5)
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=lambda _w: None):
            pass
    assert len(calls) == 1


def test_2003_without_ssl_cause_still_retried(monkeypatch):
    calls = flaky(monkeypatch, [_wrapped(2003, ConnectionRefusedError("refused"))] * 5)
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 3 and sleeps == [0.5, 1.0]


def test_missing_unix_socket_is_still_retried(monkeypatch):
    err = _wrapped(2002, FileNotFoundError(2, "No such file or directory"))
    calls = flaky(monkeypatch, [err])
    with db.open_session(Settings(unix_socket="/run/mysqld.sock"), sleep=lambda _w: None):
        pass
    assert len(calls) == 2


@pytest.mark.parametrize(
    "error",
    [
        ssl.SSLEOFError(8, "EOF occurred in violation of protocol"),
        ssl.SSLZeroReturnError(6, "TLS/SSL connection has been closed"),
        _wrapped(2013, ssl.SSLEOFError(8, "EOF occurred in violation of protocol")),
        _wrapped(2013, ssl.SSLZeroReturnError(6, "TLS/SSL connection has been closed")),
    ],
    ids=["eof", "zero-return", "wrapped-eof", "wrapped-zero-return"],
)
def test_tls_handshake_reset_is_retried(monkeypatch, error):
    calls = flaky(monkeypatch, [error] * 5)
    sleeps: list[float] = []
    with pytest.raises(type(error)) as exc:
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 3 and sleeps == [0.5, 1.0] and exc.value.mcp_attempts == 3


def test_context_ssl_eof_is_retried(monkeypatch):
    err = pymysql.err.OperationalError(2013, "Lost connection")
    err.__context__ = ssl.SSLEOFError(8, "EOF occurred in violation of protocol")
    calls = flaky(monkeypatch, [err] * 5)
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 3 and sleeps == [0.5, 1.0]


def test_cert_verification_error_wrapped_in_2013_is_not_retried(monkeypatch):
    calls = flaky(monkeypatch, [_wrapped(2013, ssl.SSLCertVerificationError("bad cert"))] * 5)
    sleeps: list[float] = []
    with pytest.raises(pymysql.err.OperationalError):
        with db.open_session(Settings(), sleep=sleeps.append):
            pass
    assert len(calls) == 1 and sleeps == []
