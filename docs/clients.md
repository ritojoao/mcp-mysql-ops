# MCP client configuration

Copy-paste stdio snippets for common MCP clients. Every value in angle brackets or under `/path/to` is a
placeholder: replace it with your own. Keep the password in a file (`MYSQL_PASSWORD_FILE`), never in the client
config. All variables are listed in [configuration.md](configuration.md#environment).

The account should be the read-only monitoring account from the
[minimum privileges](../README.md#minimum-privileges) block.

## Claude Desktop

`claude_desktop_config.json`, one instance:

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mcp-mysql-ops"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_PORT": "3306",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password"
      }
    }
  }
}
```

Several instances: add `MYSQL_TARGETS_FILE` (the format is in
[configuration.md](configuration.md#multiple-instances)); every tool then takes a `target` argument.

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mcp-mysql-ops"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password",
        "MYSQL_TARGETS_FILE": "/path/to/targets.json"
      }
    }
  }
}
```

## Claude Code

```bash
claude mcp add mysql-ops \
  -e MYSQL_HOST=<db-host> -e MYSQL_USER=<monitor-user> \
  -e MYSQL_PASSWORD_FILE=/path/to/mysql_monitor_password \
  -e MYSQL_TARGETS_FILE=/path/to/targets.json \
  -- uvx mcp-mysql-ops
```

Drop the `MYSQL_TARGETS_FILE` line for a single instance. Add `--scope project` to write a shared `.mcp.json`
(paths only, no secrets).

## Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "mysql-ops": {
      "command": "uvx",
      "args": ["mcp-mysql-ops"],
      "env": {
        "MYSQL_HOST": "<db-host>",
        "MYSQL_USER": "<monitor-user>",
        "MYSQL_PASSWORD_FILE": "/path/to/mysql_monitor_password",
        "MYSQL_TARGETS_FILE": "/path/to/targets.json"
      }
    }
  }
}
```

## Notes

- `uvx` needs [uv](https://docs.astral.sh/uv/); `pipx run mcp-mysql-ops` works too.
- Python 3.10 or newer is required.
- On Windows use full paths with forward slashes or doubled backslashes in JSON.
- For HTTP transport and the token a non-loopback bind needs, see
  [HTTP authentication](configuration.md#http-authentication).
