"""Server flavor/version detection and the SQL that differs between versions.

Everything here is pure (no I/O) so it can be unit tested against version
strings for servers that are not available locally.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


@dataclass(frozen=True)
class ServerInfo:
    flavor: str  # "mysql" or "mariadb"
    version: tuple[int, int, int]
    raw: str

    @property
    def is_mariadb(self) -> bool:
        return self.flavor == "mariadb"

    @property
    def version_str(self) -> str:
        return ".".join(str(p) for p in self.version)

    def at_least(self, major: int, minor: int = 0, patch: int = 0) -> bool:
        return self.version >= (major, minor, patch)

    # --- replication -----------------------------------------------------

    def replica_status_sql(self) -> list[str]:
        """Statements to try, newest syntax first.

        MariaDB: plain SHOW REPLICA STATUS only returns the default connection, so the
        ``SHOW ALL ... STATUS`` form (one row per named multi-source connection) goes first.
        """
        if self.is_mariadb:
            if self.at_least(10, 5, 1):
                return [
                    "SHOW ALL REPLICAS STATUS",
                    "SHOW ALL SLAVES STATUS",
                    "SHOW REPLICA STATUS",
                    "SHOW SLAVE STATUS",
                ]
            return ["SHOW ALL SLAVES STATUS", "SHOW SLAVE STATUS"]
        new = self.at_least(8, 0, 22)
        return ["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"] if new else ["SHOW SLAVE STATUS"]

    @property
    def has_applier_tables(self) -> bool:
        """MySQL 8.0+ exposes per-worker applier state in performance_schema."""
        return not self.is_mariadb and self.at_least(8, 0, 1)

    def replica_hosts_sql(self) -> list[str]:
        if self.is_mariadb:
            return (
                ["SHOW REPLICA HOSTS", "SHOW SLAVE HOSTS"]
                if self.at_least(10, 5, 1)
                else ["SHOW SLAVE HOSTS"]
            )
        return (
            ["SHOW REPLICAS", "SHOW SLAVE HOSTS"]
            if self.at_least(8, 0, 22)
            else ["SHOW SLAVE HOSTS"]
        )

    def binlog_status_sql(self) -> list[str]:
        if self.is_mariadb:
            return (
                ["SHOW BINLOG STATUS", "SHOW MASTER STATUS"]
                if self.at_least(10, 5, 2)
                else ["SHOW MASTER STATUS"]
            )
        # SHOW MASTER STATUS was removed in 8.4.
        return (
            ["SHOW BINARY LOG STATUS", "SHOW MASTER STATUS"]
            if self.at_least(8, 2, 0)
            else ["SHOW MASTER STATUS"]
        )

    # --- locks -----------------------------------------------------------

    @property
    def lock_waits_source(self) -> str:
        """MySQL 8.0 moved InnoDB lock views to performance_schema.data_lock*.

        MySQL 5.7 and MariaDB (all versions) keep information_schema.INNODB_LOCK*.
        """
        if not self.is_mariadb and self.at_least(8, 0, 0):
            return "performance_schema"
        return "information_schema"

    @property
    def has_error_log_table(self) -> bool:
        """performance_schema.error_log: MySQL 8.0.22+ only (MariaDB has no SQL error log)."""
        return not self.is_mariadb and self.at_least(8, 0, 22)

    @property
    def processlist_source(self) -> str:
        """information_schema.PROCESSLIST is deprecated in MySQL 8.0.22+ and takes the global
        LOCK_thd_list mutex; performance_schema.processlist does not (it needs
        performance_schema ON, which the caller checks). MariaDB and 5.7 only have the
        information_schema view."""
        if not self.is_mariadb and self.at_least(8, 0, 22):
            return "performance_schema.processlist"
        return "information_schema.PROCESSLIST"

    # --- session guards --------------------------------------------------

    def statement_timeout_sql(self, seconds: int) -> str | None:
        if seconds <= 0:
            return None
        if self.is_mariadb:
            if self.at_least(10, 1, 1):
                return f"SET SESSION max_statement_time = {int(seconds)}"
            return None
        if self.at_least(5, 7, 8):
            return f"SET SESSION max_execution_time = {int(seconds) * 1000}"
        return None

    @property
    def has_stats_expiry(self) -> bool:
        """MySQL 8.0 caches information_schema.TABLES stats (information_schema_stats_expiry)."""
        return not self.is_mariadb and self.at_least(8, 0, 3)

    @property
    def has_super_read_only(self) -> bool:
        return not self.is_mariadb and self.at_least(5, 7, 8)


def parse_version(version: str, version_comment: str = "") -> ServerInfo:
    """Parse ``SELECT VERSION()`` output.

    Examples: ``8.4.3``, ``5.7.44-log``, ``8.0.36-28`` (Percona),
    ``11.8.2-MariaDB-ubu2404``, ``5.5.5-10.6.18-MariaDB`` (replication prefix).
    """
    raw = version.strip()
    text = f"{raw} {version_comment}".lower()
    flavor = "mariadb" if "mariadb" in text else "mysql"
    candidate = raw
    if flavor == "mariadb" and candidate.startswith("5.5.5-"):
        candidate = candidate[len("5.5.5-") :]
    m = _VERSION_RE.search(candidate)
    if not m:
        raise ValueError(f"unrecognised server version: {version!r}")
    major, minor, patch = (int(g) for g in m.groups())
    return ServerInfo(flavor=flavor, version=(major, minor, patch), raw=raw)


# --- version lifecycle ---------------------------------------------------------------------------

# (major, minor) -> status. Static and deliberately small; MySQL 9.x series not listed here are
# innovation releases, handled by major version. Dates move, so the table only encodes the state.
_MYSQL_SUPPORT = {(5, 7): "eol", (8, 0): "eol", (8, 4): "lts", (9, 7): "lts"}
_MARIADB_LTS = {(10, 6), (10, 11), (11, 4), (11, 8)}
_STATUS_NOTES = {
    "lts": "long-term support series",
    "innovation": "innovation or short-term series; short support window, not meant for long-lived "
    "production unless you upgrade with every release",
    "eol": "end of life: no security fixes",
    "unknown": "series not in the lifecycle table",
}


def support_status(info: ServerInfo) -> dict[str, str]:
    """Lifecycle of the server series: ``lts``, ``innovation``, ``eol`` or ``unknown``. Pure.

    MySQL: 5.7 and 8.0 are EOL, 8.4 and 9.7 are LTS, other 9.x series are innovation.
    MariaDB: 10.5 and older are EOL,
    10.6, 10.11, 11.4 and 11.8 are LTS, other 11.x series are short-term (innovation).
    """
    major, minor = info.version[0], info.version[1]
    series = f"{major}.{minor}"
    status = "unknown"
    if info.is_mariadb:
        if (major, minor) in _MARIADB_LTS:
            status = "lts"
        elif major <= 10:
            status = "eol"  # 10.5 and older, plus the short-term 10.7-10.10 releases
        else:
            status = "innovation"  # 11.x short-term series and anything newer
    elif (major, minor) in _MYSQL_SUPPORT:
        status = _MYSQL_SUPPORT[(major, minor)]
    elif major >= 9:
        status = "innovation"
    elif major < 5 or (major == 5 and minor < 7):
        status = "eol"
    return {"status": status, "series": series, "note": _STATUS_NOTES[status]}


def normalize_replication_key(key: str) -> str:
    """Map legacy column names (Master/Slave) to the current ones (Source/Replica).

    MySQL < 8.0.22 and MariaDB return ``Slave_IO_Running``,
    ``Seconds_Behind_Master`` and so on; newer MySQL returns
    ``Replica_IO_Running``/``Seconds_Behind_Source``. Normalising lets callers
    read one set of names regardless of version.
    """
    return key.replace("Master", "Source").replace("Slave", "Replica")


# --- managed platforms ---------------------------------------------------------------------------

# Variables the detection reads; all are plain SHOW GLOBAL VARIABLES names.
PLATFORM_VARIABLES = (
    "basedir",
    "aurora_version",
    "version_comment",
    "hostname",
    "innodb_data_home_dir",
    "aad_auth_only",
)

PLATFORM_LABELS = {
    "aurora": "Amazon Aurora MySQL",
    "rds": "Amazon RDS",
    "cloud_sql": "Google Cloud SQL",
    "azure": "Azure Database for MySQL",
}


def detect_platform(variables: dict[str, object] | None) -> dict[str, object]:
    """Detect a managed service from variables already fetched. Pure; never raises.

    Returns ``{"name": str | None, "managed": bool, "signals": [...]}``. ``name`` is one of
    ``aurora``, ``rds``, ``cloud_sql``, ``azure`` or None (self-managed or unknown).
    """
    v = {str(k).lower(): ("" if val is None else str(val)) for k, val in (variables or {}).items()}
    basedir = v.get("basedir", "").lower()
    comment = v.get("version_comment", "").lower()
    host = v.get("hostname", "").lower()
    data_dir = v.get("innodb_data_home_dir", "").lower()
    signals: list[str] = []
    name: str | None = None
    if v.get("aurora_version"):
        name = "aurora"
        signals.append("aurora_version is set")
    if basedir.startswith("/rdsdbbin"):
        signals.append("basedir starts with /rdsdbbin")
        name = name or "rds"
    if name is None and ("cloudsql" in basedir or "cloudsql" in data_dir or "(google)" in comment):
        name = "cloud_sql"
        signals.append("Cloud SQL basedir/data dir/version_comment")
    if name is None and (
        "aad_auth_only" in v or "azure" in comment or host.endswith(".mysql.database.azure.com")
    ):
        name = "azure"
        signals.append("Azure variable, version_comment or hostname")
    if name is None and "source distribution" not in comment and "rds" in comment.split():
        name = "rds"
        signals.append("version_comment mentions rds")
    return {"name": name, "managed": name is not None, "signals": signals}


def is_managed(platform: dict[str, object] | None) -> bool:
    return bool(platform and platform.get("managed"))
