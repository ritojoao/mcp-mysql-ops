import pytest

from mcp_mysql_ops.compat import normalize_replication_key, parse_version


@pytest.mark.parametrize(
    "raw, comment, flavor, version",
    [
        ("5.7.44-log", "MySQL Community Server (GPL)", "mysql", (5, 7, 44)),
        ("8.0.21", "", "mysql", (8, 0, 21)),
        ("8.0.36-28", "Percona Server (GPL)", "mysql", (8, 0, 36)),
        ("8.4.3", "MySQL Community Server - GPL", "mysql", (8, 4, 3)),
        ("10.4.34-MariaDB", "mariadb.org binary distribution", "mariadb", (10, 4, 34)),
        ("5.5.5-10.6.18-MariaDB", "", "mariadb", (10, 6, 18)),
        ("11.8.2-MariaDB-ubu2404", "", "mariadb", (11, 8, 2)),
    ],
)
def test_parse_version(raw, comment, flavor, version):
    info = parse_version(raw, comment)
    assert info.flavor == flavor
    assert info.version == version


def test_parse_version_rejects_garbage():
    with pytest.raises(ValueError):
        parse_version("unknown")


@pytest.mark.parametrize(
    "raw, statements",
    [
        ("5.7.44", ["SHOW SLAVE STATUS"]),
        ("8.0.21", ["SHOW SLAVE STATUS"]),
        ("8.0.22", ["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"]),
        ("8.4.3", ["SHOW REPLICA STATUS", "SHOW SLAVE STATUS"]),
        ("10.4.34-MariaDB", ["SHOW ALL SLAVES STATUS", "SHOW SLAVE STATUS"]),
        (
            "10.5.1-MariaDB",
            [
                "SHOW ALL REPLICAS STATUS",
                "SHOW ALL SLAVES STATUS",
                "SHOW REPLICA STATUS",
                "SHOW SLAVE STATUS",
            ],
        ),
        (
            "11.8.2-MariaDB",
            [
                "SHOW ALL REPLICAS STATUS",
                "SHOW ALL SLAVES STATUS",
                "SHOW REPLICA STATUS",
                "SHOW SLAVE STATUS",
            ],
        ),
    ],
)
def test_replica_status_sql(raw, statements):
    assert parse_version(raw).replica_status_sql() == statements


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("5.7.44", False),
        ("8.0.0", False),
        ("8.0.36", True),
        ("8.4.3", True),
        ("11.8.2-MariaDB", False),
    ],
)
def test_has_applier_tables(raw, expected):
    assert parse_version(raw).has_applier_tables is expected


@pytest.mark.parametrize(
    "raw, first",
    [
        ("5.7.44", "SHOW MASTER STATUS"),
        ("8.0.36", "SHOW MASTER STATUS"),
        ("8.2.0", "SHOW BINARY LOG STATUS"),
        ("8.4.3", "SHOW BINARY LOG STATUS"),
        ("10.4.34-MariaDB", "SHOW MASTER STATUS"),
        ("10.5.2-MariaDB", "SHOW BINLOG STATUS"),
    ],
)
def test_binlog_status_sql(raw, first):
    assert parse_version(raw).binlog_status_sql()[0] == first


def test_replica_hosts_sql():
    assert parse_version("8.4.3").replica_hosts_sql()[0] == "SHOW REPLICAS"
    assert parse_version("5.7.44").replica_hosts_sql() == ["SHOW SLAVE HOSTS"]
    assert parse_version("11.4.1-MariaDB").replica_hosts_sql()[0] == "SHOW REPLICA HOSTS"


@pytest.mark.parametrize(
    "raw, source",
    [
        ("5.7.44", "information_schema"),
        ("8.0.11", "performance_schema"),
        ("8.4.3", "performance_schema"),
        ("10.11.6-MariaDB", "information_schema"),
    ],
)
def test_lock_waits_source(raw, source):
    assert parse_version(raw).lock_waits_source == source


def test_statement_timeout():
    assert (
        parse_version("8.4.3").statement_timeout_sql(30) == "SET SESSION max_execution_time = 30000"
    )
    assert parse_version("11.8.2-MariaDB").statement_timeout_sql(30) == (
        "SET SESSION max_statement_time = 30"
    )
    assert parse_version("5.7.7").statement_timeout_sql(30) is None
    assert parse_version("8.4.3").statement_timeout_sql(0) is None


def test_stats_expiry_only_mysql8():
    assert parse_version("8.0.36").has_stats_expiry
    assert not parse_version("5.7.44").has_stats_expiry
    assert not parse_version("11.8.2-MariaDB").has_stats_expiry


@pytest.mark.parametrize(
    "old, new",
    [
        ("Slave_IO_Running", "Replica_IO_Running"),
        ("Seconds_Behind_Master", "Seconds_Behind_Source"),
        ("Master_Host", "Source_Host"),
        ("Relay_Master_Log_File", "Relay_Source_Log_File"),
        ("Replica_SQL_Running", "Replica_SQL_Running"),
        ("Executed_Gtid_Set", "Executed_Gtid_Set"),
    ],
)
def test_normalize_replication_key(old, new):
    assert normalize_replication_key(old) == new


@pytest.mark.parametrize(
    "raw, comment, source",
    [
        ("8.4.3", "", "performance_schema.processlist"),
        ("8.0.22", "", "performance_schema.processlist"),
        ("8.0.21", "", "information_schema.PROCESSLIST"),
        ("5.7.44", "", "information_schema.PROCESSLIST"),
        ("11.8.2-MariaDB", "", "information_schema.PROCESSLIST"),
        ("10.6.18-MariaDB", "", "information_schema.PROCESSLIST"),
    ],
)
def test_processlist_source(raw, comment, source):
    assert parse_version(raw, comment).processlist_source == source


def test_detect_platform_signals():
    from mcp_mysql_ops.compat import detect_platform

    assert detect_platform({"basedir": "/rdsdbbin/mysql/"})["name"] == "rds"
    assert (
        detect_platform({"basedir": "/rdsdbbin/mysql/", "aurora_version": "3.05.2"})["name"]
        == "aurora"
    )
    assert detect_platform({"version_comment": "(Google)"})["name"] == "cloud_sql"
    assert detect_platform({"hostname": "x.mysql.database.azure.com"})["name"] == "azure"
    assert detect_platform({"aad_auth_only": "OFF"})["name"] == "azure"
    plain = detect_platform({"basedir": "/usr/", "version_comment": "MySQL Community Server"})
    assert plain == {"name": None, "managed": False, "signals": []}
    assert detect_platform(None)["managed"] is False
    assert detect_platform({"basedir": None, "hostname": None})["managed"] is False


def test_provider_accounts_and_binlog_hint_on_managed_platform():
    from mcp_mysql_ops import advisor

    platform = {"name": "rds", "managed": True, "signals": []}
    users = {
        "accounts": [
            {"User": "rdsadmin", "Host": "localhost", "flags": ["remote_superuser"]},
            {"User": "anon", "Host": "%", "flags": ["empty_password"]},
        ]
    }
    skipped: list = []
    ids = {f["id"] for f in advisor._account_findings(users, skipped, None, platform)}
    assert "account_remote_superuser" not in ids and "account_empty_password" in ids
    assert any(
        i["check"] == "users.provider_accounts" and "managed platform" in i["reason"]
        for i in skipped
    )
    rep = {"binlog_files": {"available": True, "total_bytes": 100 * 1024**3, "count": 5}}
    (f,) = [x for x in advisor.binlog_findings(rep, platform) if x["id"] == "binlog_disk_usage"]
    assert "rds_set_configuration" in f["recommendation"]
    assert "PURGE BINARY LOGS only" not in f["recommendation"]
