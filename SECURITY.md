# Security policy

## Supported versions

Only the latest released minor version (see `CHANGELOG.md`) receives security fixes.

## Reporting a vulnerability

Use GitHub private vulnerability reporting: open the repository's **Security** tab, choose
**Report a vulnerability**, and describe the issue. Please do not open a public issue or pull request for it.
Include the version (`mcp-mysql-ops --version`), the database flavor and version, the tool involved and the
steps to reproduce.

## Scope

In scope:

- Any way to make the server execute a statement that is not read-only, or to run free-form SQL
  (the allow-list in `src/mcp_mysql_ops/db.py`).
- Literals or secrets leaking in tool output despite `MYSQL_REDACT_SQL`, or passwords appearing in logs or errors.
- Authentication bypass of the HTTP transport (`MCP_AUTH_TOKEN`).
- Dependency or packaging problems that ship malicious or unintended code.

Out of scope:

- Damage done by a monitoring account that was granted more than the minimal privileges listed in the README
  "Security model" section (the server reports this as `access_excess_privileges`).
- Running HTTP on a non-loopback address with `--allow-unauthenticated`.
- Vulnerabilities in MySQL, MariaDB or MCP clients themselves.
