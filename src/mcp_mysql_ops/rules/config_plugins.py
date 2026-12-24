"""Advisor rules: config plugins and encryption. Pure functions; no I/O."""

from __future__ import annotations

from typing import Any

from ._core import _SKIP, Rule, _Ctx, _is_on, make_finding

# ---------------------------------------------------------------------------
# Plugin and component rules (need the plugin_review inventory; text-only advice)

_AUDIT_NAMES = ("audit_log", "server_audit", "audit_log_filter")
_MYSQL_PWD_NAMES = ("validate_password",)
_MARIADB_PWD_NAMES = ("simple_password_check", "cracklib_password_check")
_PLUGIN_MAX_LISTED = 12
# Named like a keyring but stores no keys; the proxy is built in and ACTIVE on MySQL 8.0.24+.
_NOT_KEY_PROVIDERS = frozenset({"daemon_keyring_proxy_plugin", "keyring_udf"})


def _plugin_names(c: _Ctx) -> set[str]:
    plugins = c.plugins or {}
    names = {
        str(p["name"]).lower() for p in plugins.get("plugins", []) if p.get("status") == "ACTIVE"
    }
    names |= {str(u).lower() for u in (plugins.get("components") or [])}
    return names


def _have_any(names: set[str], wanted: tuple[str, ...]) -> bool:
    return any(w in n for n in names for w in wanted)


def _plugins_ready(c: _Ctx) -> bool:
    return bool(c.plugins and c.plugins.get("available"))


def _components_unreadable(c: _Ctx) -> bool:
    return (
        not c.info.is_mariadb
        and c.info.at_least(8, 0)
        and (c.plugins or {}).get("components") is None
    )


def _audit_missing(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    remote = c.plugins.get("remote_superusers")
    if not remote:
        return None
    if _have_any(_plugin_names(c), _AUDIT_NAMES):
        return None
    if _components_unreadable(c):
        return _SKIP  # the audit log may be a component that could not be read
    return make_finding(
        "audit_plugin_missing",
        "warning" if remote >= 3 else "info",
        "security",
        "No audit plugin while remote superuser accounts exist",
        f"{remote} account(s) with SUPER can connect from outside localhost and no audit plugin "
        "or component is active, so their activity leaves no trail.",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS WHERE "
        "PLUGIN_NAME LIKE '%audit%'. Install the audit plugin for your flavor (MySQL Enterprise "
        "audit_log or audit_log_filter, Percona audit_log, MariaDB server_audit) following its "
        "manual, or restrict the superuser accounts to localhost.",
    )


def _password_validation_missing(c: _Ctx) -> Any:
    if not _plugins_ready(c):
        return _SKIP
    names = _plugin_names(c)
    if c.info.is_mariadb:
        if _have_any(names, _MARIADB_PWD_NAMES):
            return None
        advice = "simple_password_check or cracklib_password_check"
    else:
        if _components_unreadable(c):
            return _SKIP
        if _have_any(names, _MYSQL_PWD_NAMES):
            return None
        advice = "the validate_password component (8.0+) or plugin (5.7)"
    return make_finding(
        "password_validation_missing",
        "info",
        "security",
        "No password validation is active",
        "Nothing checks password strength when accounts are created or changed.",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS. Enable "
        f"{advice} following the manual for your version.",
    )


def _plugin_deprecated(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    active = {str(p["name"]).lower() for p in c.plugins["plugins"] if p.get("status") == "ACTIVE"}
    hits: list[str] = []
    if c.info.is_mariadb:
        if "mysql_old_password" in active:
            hits.append("mysql_old_password (insecure pre-4.1 hash)")
        if "query_cache_info" in active:
            hits.append("QUERY_CACHE_INFO (the query cache is deprecated)")
    elif c.info.at_least(8, 4) and "mysql_native_password" in active:
        hits.append("mysql_native_password (deprecated in 8.4, removed in 9.0)")
    if not hits:
        return None
    advice: list[str] = []
    if any(h.startswith(("mysql_native_password", "mysql_old_password")) for h in hits):
        advice.append(
            "Move accounts to caching_sha2_password (MySQL) or ed25519/unix_socket (MariaDB), "
            "and stop loading the plugin once nothing depends on it."
        )
    if any(h.startswith("QUERY_CACHE_INFO") for h in hits):
        advice.append(
            "Once no monitoring reads information_schema.QUERY_CACHE_INFO, remove the "
            "query_cache_info load line from the server config or UNINSTALL the plugin."
        )
    return make_finding(
        "plugin_deprecated",
        "info",
        "configuration",
        "Deprecated plugin still active",
        "; ".join(hits) + ".",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS FROM information_schema.PLUGINS. "
        + " ".join(advice),
    )


def _plugin_not_active(c: _Ctx) -> Any:
    if not _plugins_ready(c) or c.plugins is None:
        return _SKIP
    bad = [
        f"{p['name']} ({p['status']})"
        for p in c.plugins["plugins"]
        if p.get("library") and p.get("status") != "ACTIVE"
    ]
    if not bad:
        return None
    shown = ", ".join(bad[:_PLUGIN_MAX_LISTED])
    more = len(bad) - _PLUGIN_MAX_LISTED
    return make_finding(
        "plugin_not_active",
        "warning",
        "configuration",
        f"{len(bad)} loaded plugin(s) are not ACTIVE",
        shown
        + (f" and {more} more" if more > 0 else "")
        + ". A plugin that is installed but failed to initialise or was disabled does not do "
        "its job (audit, password checks, authentication).",
        "Check: SELECT PLUGIN_NAME, PLUGIN_STATUS, LOAD_OPTION FROM information_schema.PLUGINS "
        "WHERE PLUGIN_LIBRARY IS NOT NULL AND PLUGIN_STATUS <> 'ACTIVE', then read the error log "
        "from startup.",
    )


PLUGIN_RULES: tuple[tuple[str, Rule], ...] = (
    ("audit_plugin_missing", _audit_missing),
    ("password_validation_missing", _password_validation_missing),
    ("plugin_deprecated", _plugin_deprecated),
    ("plugin_not_active", _plugin_not_active),
)


# ---------------------------------------------------------------------------
# Encryption at rest and keyring posture (policy advice: info or warning, never critical)
#
# Version gates (a rule is skipped, not guessed, where the variable does not exist):
#   MySQL   default_table_encryption 8.0.16+; binlog_encryption 8.0.14+;
#           innodb_redo_log_encrypt and innodb_undo_log_encrypt 8.0.1+; keyring plugin 5.7.11+
#   MariaDB innodb_encrypt_tables, innodb_encrypt_log, encrypt_binlog and a key management plugin
#           (file_key_management and others) on every supported 10.x and 11.x release
# The plugin inventory (config_review only) and the encrypted table count are needed; without them
# the rules are skipped, so health_check, which collects neither, is unchanged.

_MYSQL_LOG_ENCRYPT_VARS = (
    ("binlog_encryption", (8, 0, 14), "log_bin"),
    ("innodb_redo_log_encrypt", (8, 0, 1), None),
    ("innodb_undo_log_encrypt", (8, 0, 1), None),
)
_MARIADB_LOG_ENCRYPT_VARS = (
    ("innodb_encrypt_log", (10, 1, 0), None),
    ("encrypt_binlog", (10, 1, 3), "log_bin"),
)
_MARIADB_KEY_PLUGINS = (
    "file_key_management",
    "aws_key_management",
    "hashicorp_key_management",
    "simple_key_management",
)
_FILE_KEY_PROVIDERS = ("keyring_file", "keyring_encrypted_file", "file_key_management")


def _keyring_loaded(c: _Ctx) -> bool | None:
    """True/False when the plugin inventory is readable, None when it is not."""
    if c.managed or not _plugins_ready(c):
        return None  # managed services hide the keyring; storage encryption is theirs
    names = _plugin_names(c) - _NOT_KEY_PROVIDERS
    wanted = _MARIADB_KEY_PLUGINS if c.info.is_mariadb else ("keyring",)
    if _have_any(names, wanted):
        return True
    if not c.info.is_mariadb and _components_unreadable(c):
        return None  # a keyring component may be loaded; mysql.component was not readable
    return False


def _encrypted_count(c: _Ctx) -> int | None:
    enc = c.encryption
    if not enc or not enc.get("available"):
        return None
    return int(enc.get("count") or 0)


def _enc_default_off(c: _Ctx) -> Any:
    if c.info.is_mariadb:
        name = "innodb_encrypt_tables"
    elif c.info.at_least(8, 0, 16):
        name = "default_table_encryption"
    else:
        return _SKIP
    if not c.has(name):
        return _SKIP
    loaded = _keyring_loaded(c)
    if loaded is None:
        return _SKIP
    if not loaded or str(c.v[name]).strip().upper() not in ("OFF", "0", "FALSE"):
        return None
    where = "key management plugin" if c.info.is_mariadb else "keyring"
    return make_finding(
        "encryption_default_off_with_keyring",
        "info",
        "security",
        "A keyring is loaded but new tables are not encrypted by default",
        f"{name} is OFF while a {where} is available, so tables are created unencrypted unless "
        "each CREATE TABLE asks for encryption.",
        f"If policy requires encryption at rest, set {name} = ON (MariaDB: ON or FORCE) in the "
        "server config; existing tables stay as they are until rebuilt. Skip it if "
        "encryption is handled at the volume level.",
    )


def _enc_logs_off(c: _Ctx) -> Any:
    specs = _MARIADB_LOG_ENCRYPT_VARS if c.info.is_mariadb else _MYSQL_LOG_ENCRYPT_VARS
    if not c.info.is_mariadb and not c.info.at_least(8, 0, 1):
        return _SKIP  # 5.7 can encrypt tables only
    present = [(n, gate, dep) for n, gate, dep in specs if c.has(n) and c.info.at_least(*gate)]
    if not present:
        return _SKIP
    loaded = _keyring_loaded(c)
    count = _encrypted_count(c)
    if loaded is None and count is None:
        return _SKIP
    if not loaded and not count:
        return None  # encryption at rest is not in use here; nothing to complete
    off = [
        n
        for n, _gate, dep in present
        if not _is_on(c.v[n]) and (dep is None or _is_on(c.v.get(dep)))
    ]
    if not off:
        return None
    severity = "warning" if count else "info"
    return make_finding(
        "encryption_logs_unencrypted",
        severity,
        "security",
        "Encryption at rest is in use but server logs are not encrypted",
        f"{', '.join(off)} is OFF while a keyring is loaded or encrypted tables exist, so row "
        "data can still reach disk in the binary log, redo log or undo log in clear text.",
        "Enable them as a planned change (binlog_encryption and the log variables need the "
        "keyring working first; some are static and need a restart). Skip them if volume-level "
        "encryption covers the log files.",
    )


def _enc_keyring_missing(c: _Ctx) -> Any:
    count = _encrypted_count(c)
    loaded = _keyring_loaded(c)
    if count is None or loaded is None:
        return _SKIP
    if not count or loaded:
        return None
    return make_finding(
        "encryption_keyring_missing",
        "warning",
        "security",
        "Encrypted tables exist but no keyring or key management plugin is loaded",
        f"{count} encrypted table(s) or tablespace(s) were found and the plugin inventory shows "
        "no keyring plugin, keyring component or key management plugin. After a restart the "
        "tables may not open and the keys may be gone.",
        "Confirm which plugin or component provides the keys (SHOW PLUGINS; mysql.component) "
        "and load it in the server config before the next restart. Back up the key file or "
        "key server together with the data.",
    )


def _enc_key_in_file(c: _Ctx) -> Any:
    if c.managed or not _plugins_ready(c):
        return _SKIP
    names = _plugin_names(c)
    found = sorted(n for n in names if any(k in n for k in _FILE_KEY_PROVIDERS))
    if not found:
        return None
    return make_finding(
        "encryption_key_in_file",
        "info",
        "security",
        "Encryption keys are kept in a file on the database host",
        f"Key provider(s) {', '.join(found)} read keys from a file on the same host as the data, "
        "so anyone who copies the data directory and that file can read the data.",
        "Keep the key file on a separate protected path, back it up apart from the data, and "
        "consider a key server provider (keyring_okv, keyring_aws, HashiCorp or AWS key "
        "management plugin).",
    )


ENCRYPTION_RULES: tuple[tuple[str, Rule], ...] = (
    ("encryption_default_off_with_keyring", _enc_default_off),
    ("encryption_logs_unencrypted", _enc_logs_off),
    ("encryption_keyring_missing", _enc_keyring_missing),
    ("encryption_key_in_file", _enc_key_in_file),
)
